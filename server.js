const express = require('express');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1); // Render stoi przed aplikacją; używamy req.ip.
app.use(express.json({ limit: '16kb', strict: true }));

const PRIVATE_KEY = (process.env.PRIVATE_KEY || '').replace(/\\n/g, '\n');
const ADMIN_SECRET = process.env.ADMIN_SECRET || '';

if (!PRIVATE_KEY.includes('BEGIN PRIVATE KEY')) {
    console.error('BRAK lub nieprawidłowy PRIVATE_KEY w Environment Variables.');
}
if (!ADMIN_SECRET) {
    console.error('BRAK ADMIN_SECRET w Environment Variables.');
}
if (!process.env.DATABASE_URL) {
    console.error('BRAK DATABASE_URL w Environment Variables.');
}

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    // Zachowane ustawienie zgodne z dotychczasową konfiguracją Render.
    // Jeśli dostawca bazy udostępnia CA, lepiej przejść na weryfikację certyfikatu.
    ssl: { rejectUnauthorized: false },
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000
});

const RATE_WINDOW_MS = 60_000;
const RATE_MAX = 15;
const rateMap = new Map();
let lastNonceCleanup = 0;

function safeEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const aa = Buffer.from(a, 'utf8');
    const bb = Buffer.from(b, 'utf8');
    return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function requireAdmin(req, res, next) {
    const header = req.get('authorization') || '';
    const match = /^Bearer\s+(.+)$/i.exec(header);
    if (!match || !ADMIN_SECRET || !safeEqual(match[1], ADMIN_SECRET)) {
        return res.status(403).json({ status: 'forbidden' });
    }
    next();
}

function validInput(key, hwid, nonce) {
    return typeof key === 'string' &&
        key.length >= 4 && key.length <= 64 &&
        typeof hwid === 'string' &&
        hwid.length >= 8 && hwid.length <= 256 &&
        typeof nonce === 'string' &&
        /^[a-f0-9]{64}$/.test(nonce);
}

function isRateLimited(ip) {
    const now = Date.now();
    const previous = rateMap.get(ip) || [];
    const recent = previous.filter(t => now - t < RATE_WINDOW_MS);
    recent.push(now);
    rateMap.set(ip, recent);

    // Ogranicza wzrost Map przy dużej liczbie różnych adresów IP.
    if (rateMap.size > 10000) {
        for (const [address, times] of rateMap) {
            if (!times.length || now - times[times.length - 1] > RATE_WINDOW_MS) {
                rateMap.delete(address);
            }
        }
    }
    return recent.length > RATE_MAX;
}

function signPayload(payloadObject) {
    if (!PRIVATE_KEY.includes('BEGIN PRIVATE KEY')) {
        throw new Error('Signing key is not configured');
    }

    const payloadJson = JSON.stringify(payloadObject);
    const payload = Buffer.from(payloadJson, 'utf8').toString('base64');

    const signature = crypto.sign('sha256', Buffer.from(payload, 'utf8'), {
        key: PRIVATE_KEY,
        padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: 32
    }).toString('base64');

    return { payload, signature };
}

function signedReply(res, status, nonce, hwid, exp = 0, keyExp = null) {
    const now = Math.floor(Date.now() / 1000);
    const signed = signPayload({
        v: 2,
        status,
        nonce,
        hwid,
        iat: now,
        exp,
        key_exp: keyExp
    });

    return res.status(200).json(signed);
}

function getClientIp(req) {
    return req.ip || req.socket.remoteAddress || 'unknown';
}

async function rememberNonce(nonce) {
    const result = await pool.query(
        `INSERT INTO license_nonces (nonce)
         VALUES ($1)
         ON CONFLICT (nonce) DO NOTHING
         RETURNING nonce`,
        [nonce]
    );
    return result.rowCount === 1;
}

async function cleanupNonces() {
    const now = Date.now();
    if (now - lastNonceCleanup < 5 * 60 * 1000) return;
    lastNonceCleanup = now;
    await pool.query(
        `DELETE FROM license_nonces
         WHERE created_at < now() - interval '15 minutes'`
    );
}

async function activate(req, res) {
    const { key, hwid, nonce } = req.body || {};

    if (!validInput(key, hwid, nonce)) {
        return res.status(400).json({ status: 'bad_request' });
    }

    try {
        await cleanupNonces();

        // Nonce zużywany przed rate-limit i przed sprawdzeniem licencji.
        // Ponowne wysłanie tego samego żądania nie utworzy nowej sesji.
        const freshNonce = await rememberNonce(nonce);
        if (!freshNonce) {
            return signedReply(res, 'replayed', nonce, hwid);
        }

        if (isRateLimited(getClientIp(req))) {
            return signedReply(res, 'rate_limited', nonce, hwid);
        }

        const selected = await pool.query(
            `SELECT license_key, hwid, bound_at, duration_seconds
             FROM license_keys
             WHERE license_key = $1
             LIMIT 1`,
            [key]
        );

        if (selected.rowCount === 0) {
            return signedReply(res, 'invalid', nonce, hwid);
        }

        let row = selected.rows[0];

        if (row.hwid && row.hwid !== hwid) {
            return signedReply(res, 'invalid', nonce, hwid);
        }

        // Atomowe przypisanie HWID — dwa urządzenia nie mogą jednocześnie
        // wygrać pierwszego przypisania tej samej licencji.
        if (!row.hwid) {
            const bound = await pool.query(
                `UPDATE license_keys
                 SET hwid = $1, bound_at = now()
                 WHERE license_key = $2 AND hwid IS NULL
                 RETURNING license_key, hwid, bound_at, duration_seconds`,
                [hwid, key]
            );

            if (bound.rowCount === 1) {
                row = bound.rows[0];
            } else {
                const reread = await pool.query(
                    `SELECT license_key, hwid, bound_at, duration_seconds
                     FROM license_keys
                     WHERE license_key = $1
                     LIMIT 1`,
                    [key]
                );

                if (reread.rowCount === 0 || reread.rows[0].hwid !== hwid) {
                    return signedReply(res, 'invalid', nonce, hwid);
                }
                row = reread.rows[0];
            }
        }

        const now = Math.floor(Date.now() / 1000);
        let keyExpiresAt = null;

        if (row.duration_seconds !== null && row.duration_seconds !== undefined) {
            if (!row.bound_at) {
                return signedReply(res, 'invalid', nonce, hwid);
            }

            const boundAt = Math.floor(new Date(row.bound_at).getTime() / 1000);
            keyExpiresAt = boundAt + Number(row.duration_seconds);

            if (!Number.isSafeInteger(keyExpiresAt) || now >= keyExpiresAt) {
                return signedReply(res, 'expired', nonce, hwid, 0, keyExpiresAt);
            }
        }

        // Krótkotrwała sesja — heartbeat odświeża ją tym samym endpointem.
        const sessionExp = keyExpiresAt
            ? Math.min(now + 2 * 60 * 60, keyExpiresAt)
            : now + 2 * 60 * 60;

        return signedReply(res, 'valid', nonce, hwid, sessionExp, keyExpiresAt);
    } catch (err) {
        console.error('Activation error:', err);
        // Przy błędzie DB nie podpisujemy statusu "valid".
        try {
            return signedReply(res, 'error', nonce, hwid);
        } catch (signErr) {
            console.error('Signing error:', signErr);
            return res.status(503).json({ status: 'unavailable' });
        }
    }
}

app.post(['/activate', '/verify'], activate);

// Admin: wszystkie endpointy wymagają Authorization: Bearer ADMIN_SECRET.
// Sekret nie jest już przesyłany w URL ani w treści żądania.
app.post('/admin/add-key', requireAdmin, async (req, res) => {
    const { key, durationSeconds } = req.body || {};

    if (typeof key !== 'string' || key.length < 4 || key.length > 64) {
        return res.status(400).json({ status: 'error', message: 'Bad key format' });
    }

    let duration = null;
    if (durationSeconds !== null && durationSeconds !== undefined) {
        const n = Number(durationSeconds);
        if (!Number.isSafeInteger(Math.floor(n)) || n <= 0 ||
            n > 10 * 365 * 24 * 3600) {
            return res.status(400).json({ status: 'error', message: 'Bad durationSeconds' });
        }
        duration = Math.floor(n);
    }

    try {
        const inserted = await pool.query(
            `INSERT INTO license_keys (license_key, duration_seconds)
             VALUES ($1, $2)
             ON CONFLICT (license_key) DO NOTHING
             RETURNING license_key`,
            [key, duration]
        );
        return res.json({ status: 'ok', created: inserted.rowCount === 1 });
    } catch (err) {
        console.error('Add key error:', err);
        return res.status(500).json({ status: 'error' });
    }
});

app.post('/admin/delete-key', requireAdmin, async (req, res) => {
    const { key } = req.body || {};
    if (typeof key !== 'string' || key.length < 1 || key.length > 64) {
        return res.status(400).json({ status: 'error', message: 'Bad key' });
    }

    try {
        const deleted = await pool.query(
            'DELETE FROM license_keys WHERE license_key = $1',
            [key]
        );
        return res.json({ status: 'ok', deleted: deleted.rowCount > 0 });
    } catch (err) {
        console.error('Delete key error:', err);
        return res.status(500).json({ status: 'error' });
    }
});

app.get('/admin/list-keys', requireAdmin, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT license_key, hwid, created_at, bound_at, duration_seconds
             FROM license_keys
             ORDER BY created_at DESC`
        );
        return res.json({ status: 'ok', keys: result.rows });
    } catch (err) {
        console.error('List keys error:', err);
        return res.status(500).json({ status: 'error' });
    }
});

app.get('/', (_req, res) => res.status(200).send('OK'));

const PORT = Number(process.env.PORT || 3000);

async function initDb() {
    await pool.query(`
        CREATE TABLE IF NOT EXISTS license_keys (
            id SERIAL PRIMARY KEY,
            license_key TEXT UNIQUE NOT NULL,
            hwid TEXT,
            created_at TIMESTAMPTZ DEFAULT now(),
            bound_at TIMESTAMPTZ,
            duration_seconds BIGINT
        )
    `);

    await pool.query(`
        ALTER TABLE license_keys
        ADD COLUMN IF NOT EXISTS duration_seconds BIGINT
    `);

    // Dodatkowa tabela do jednorazowego używania nonce.
    // Istniejące licencje i ich HWID pozostają bez zmian.
    await pool.query(`
        CREATE TABLE IF NOT EXISTS license_nonces (
            nonce TEXT PRIMARY KEY,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    `);

    console.log('Baza gotowa.');
}

initDb()
    .then(() => {
        app.listen(PORT, () => console.log(`License server running on port ${PORT}`));
    })
    .catch(err => {
        console.error('Nie udalo sie zainicjowac bazy:', err);
        process.exit(1);
    });

process.on('SIGTERM', async () => {
    await pool.end().catch(() => {});
    process.exit(0);
});
