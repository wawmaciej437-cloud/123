const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();

app.use(cors({
    origin: '*',
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json());

const PRIVATE_KEY = (process.env.PRIVATE_KEY || '').replace(/\\n/g, '\n');
const ADMIN_SECRET = process.env.ADMIN_SECRET || '';

if (!PRIVATE_KEY.includes('BEGIN PRIVATE KEY')) {
    console.error('BRAK PRIVATE_KEY w Environment Variables!');
}
if (!ADMIN_SECRET) {
    console.error('BRAK ADMIN_SECRET w Environment Variables!');
}

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false }
});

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

    // Bezpieczna migracja jeśli tabela już istniała bez duration_seconds
    await pool.query(`
        ALTER TABLE license_keys
        ADD COLUMN IF NOT EXISTS duration_seconds BIGINT
    `);

    console.log('Baza gotowa.');
}

// --- Rate limiting per IP ---
const RATE_WINDOW_MS = 60_000;
const RATE_MAX = 15;
const rateMap = new Map();

function isRateLimited(ip) {
    const now = Date.now();
    const arr = (rateMap.get(ip) || []).filter(t => now - t < RATE_WINDOW_MS);
    arr.push(now);
    rateMap.set(ip, arr);
    return arr.length > RATE_MAX;
}

function signPayload(payloadObj) {
    const payloadJson = JSON.stringify(payloadObj);
    const payloadB64 = Buffer.from(payloadJson, 'utf8').toString('base64');

    const signer = crypto.createSign('RSA-SHA256');
    signer.update(payloadB64);
    signer.end();
    const signature = signer.sign(PRIVATE_KEY).toString('base64');

    return { payload: payloadB64, signature };
}

function validateInput(key, hwid) {
    if (typeof key !== 'string' || typeof hwid !== 'string') return false;
    if (key.length < 4 || key.length > 64) return false;
    if (hwid.length < 8 || hwid.length > 256) return false;
    return true;
}

function getClientIp(req) {
    return req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown';
}

// --- Aktywacja / heartbeat ---
app.post(['/activate', '/verify'], async (req, res) => {
    const ip = getClientIp(req);
    if (isRateLimited(ip)) {
        return res.status(429).json({ status: 'rate_limited' });
    }

    const { key, hwid } = req.body || {};
    if (!validateInput(key, hwid)) {
        return res.status(400).json({ status: 'error' });
    }

    try {
        const result = await pool.query(
            'SELECT license_key, hwid, bound_at, duration_seconds FROM license_keys WHERE license_key = $1',
            [key]
        );

        if (result.rows.length === 0) {
            return res.status(403).json({ status: 'invalid' });
        }

        let row = result.rows[0];

        if (row.hwid && row.hwid !== hwid) {
            return res.status(403).json({ status: 'invalid' });
        }

        if (!row.hwid) {
            const upd = await pool.query(
                'UPDATE license_keys SET hwid = $1, bound_at = now() WHERE license_key = $2 RETURNING license_key, hwid, bound_at, duration_seconds',
                [hwid, key]
            );
            row = upd.rows[0];
        }

        const nowSec = Math.floor(Date.now() / 1000);
        let keyExpiresAt = null;

        if (row.duration_seconds !== null && row.duration_seconds !== undefined) {
            const boundSec = Math.floor(new Date(row.bound_at).getTime() / 1000);
            keyExpiresAt = boundSec + Number(row.duration_seconds);

            if (nowSec >= keyExpiresAt) {
                return res.status(403).json({ status: 'expired', expires_at: keyExpiresAt });
            }
        }

        // Token sesyjny ważny 2h, ale nie dłużej niż sam klucz
        const sessionExp = keyExpiresAt ? Math.min(nowSec + 2 * 60 * 60, keyExpiresAt) : nowSec + 2 * 60 * 60;
        const signed = signPayload({ hwid, exp: sessionExp, key_exp: keyExpiresAt });

        return res.json({
            status: 'valid',
            expires_at: keyExpiresAt,
            payload: signed.payload,
            signature: signed.signature
        });
    } catch (err) {
        console.error('DB error:', err);
        return res.status(500).json({ status: 'error' });
    }
});

// --- Panel admina: dodawanie nowego klucza ---
// body: { "secret": "...", "key": "...", "durationSeconds": 86400 | null }
app.post('/admin/add-key', async (req, res) => {
    const { secret, key, durationSeconds } = req.body || {};

    if (!ADMIN_SECRET || secret !== ADMIN_SECRET) {
        return res.status(403).json({ status: 'forbidden' });
    }
    if (typeof key !== 'string' || key.length < 4 || key.length > 64) {
        return res.status(400).json({ status: 'error', message: 'Bad key format' });
    }

    let validDuration = null;
    if (durationSeconds !== null && durationSeconds !== undefined) {
        const num = Number(durationSeconds);
        if (!Number.isFinite(num) || num <= 0 || num > 10 * 365 * 24 * 3600) {
            return res.status(400).json({ status: 'error', message: 'Bad durationSeconds' });
        }
        validDuration = Math.floor(num);
    }

    try {
        await pool.query(
            'INSERT INTO license_keys (license_key, duration_seconds) VALUES ($1, $2) ON CONFLICT DO NOTHING',
            [key, validDuration]
        );
        return res.json({ status: 'ok', key, duration_seconds: validDuration });
    } catch (err) {
        console.error('DB error:', err);
        return res.status(500).json({ status: 'error' });
    }
});

// --- Panel admina: usuwanie klucza ---
app.post('/admin/delete-key', async (req, res) => {
    const { secret, key } = req.body || {};

    if (!ADMIN_SECRET || secret !== ADMIN_SECRET) {
        return res.status(403).json({ status: 'forbidden' });
    }
    if (typeof key !== 'string' || key.length < 1) {
        return res.status(400).json({ status: 'error', message: 'Bad key' });
    }

    try {
        const result = await pool.query(
            'DELETE FROM license_keys WHERE license_key = $1',
            [key]
        );
        return res.json({ status: 'ok', deleted: result.rowCount > 0 });
    } catch (err) {
        console.error('DB error:', err);
        return res.status(500).json({ status: 'error' });
    }
});

// --- Panel admina: lista kluczy ---
app.get('/admin/list-keys', async (req, res) => {
    if (!ADMIN_SECRET || req.query.secret !== ADMIN_SECRET) {
        return res.status(403).json({ status: 'forbidden' });
    }

    try {
        const result = await pool.query(
            'SELECT license_key, hwid, created_at, bound_at, duration_seconds FROM license_keys ORDER BY created_at DESC'
        );
        return res.json({ status: 'ok', keys: result.rows });
    } catch (err) {
        console.error('DB error:', err);
        return res.status(500).json({ status: 'error' });
    }
});

app.get('/', (req, res) => res.send('OK'));

const PORT = process.env.PORT || 3000;

initDb()
    .then(() => {
        app.listen(PORT, () => console.log(`License server running on port ${PORT}`));
    })
    .catch(err => {
        console.error('Nie udalo sie zainicjowac bazy:', err);
        process.exit(1);
    });
