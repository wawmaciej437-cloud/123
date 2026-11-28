'use strict';

const express = require('express');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1); // Render: jeden zaufany reverse proxy przed aplikacją.
app.use(express.json({ limit: '16kb', strict: true, type: 'application/json' }));

// -----------------------------------------------------------------------------
// Konfiguracja — sekrety wyłącznie w Environment Variables, nigdy w repo.
// Wymagane: PRIVATE_KEY, ADMIN_SECRET, DATABASE_URL.
// Opcjonalne: PGSSL_CA, PGSSL_REJECT_UNAUTHORIZED=false (tylko awaryjnie), PORT.
// -----------------------------------------------------------------------------
const PRIVATE_KEY = (process.env.PRIVATE_KEY || '').replace(/\\n/g, '\n').trim();
const ADMIN_SECRET = process.env.ADMIN_SECRET || '';
const DATABASE_URL = process.env.DATABASE_URL || '';
const PORT = Number.parseInt(process.env.PORT || '3000', 10);

const PROTOCOL_VERSION = 2;
const SESSION_SECONDS = 2 * 60 * 60;
const MAX_LICENSE_SECONDS = 10 * 365 * 24 * 60 * 60;
const NONCE_TTL_MINUTES = 15;
const RATE_WINDOW_SECONDS = 60;
const RATE_IP_MAX = 20;
const RATE_KEY_MAX = 8;
const MAX_RATE_ROWS = 100000;

if (!PRIVATE_KEY.includes('BEGIN PRIVATE KEY')) {
    console.error('FATAL: PRIVATE_KEY is missing or is not a PKCS#8 private key.');
    process.exit(1);
}
if (!ADMIN_SECRET || ADMIN_SECRET.length < 32) {
    console.error('FATAL: ADMIN_SECRET must be configured and contain at least 32 characters.');
    process.exit(1);
}
if (!DATABASE_URL) {
    console.error('FATAL: DATABASE_URL is missing.');
    process.exit(1);
}
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
    console.error('FATAL: Invalid PORT.');
    process.exit(1);
}

let signingKey;
try {
    signingKey = crypto.createPrivateKey(PRIVATE_KEY);
    if (signingKey.asymmetricKeyType !== 'rsa' ||
        !signingKey.asymmetricKeyDetails ||
        signingKey.asymmetricKeyDetails.modulusLength < 2048) {
        throw new Error('RSA key must be at least 2048 bits.');
    }
} catch (error) {
    console.error('FATAL: PRIVATE_KEY validation failed:', error.message);
    process.exit(1);
}

let dbSsl;
if (process.env.PGSSL_CA) {
    dbSsl = { ca: process.env.PGSSL_CA.replace(/\\n/g, '\n'), rejectUnauthorized: true };
} else if (process.env.PGSSL_REJECT_UNAUTHORIZED === 'false') {
    // Tylko kompatybilność ze środowiskiem, które nie udostępnia CA.
    console.warn('WARNING: PostgreSQL TLS certificate verification is DISABLED.');
    dbSsl = { rejectUnauthorized: false };
} else {
    dbSsl = { rejectUnauthorized: true };
}

const pool = new Pool({
    connectionString: DATABASE_URL,
    ssl: dbSsl,
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000,
    statement_timeout: 10000,
    query_timeout: 12000,
    application_name: 'forfun-license-server'
});

pool.on('error', (error) => {
    console.error('Unexpected PostgreSQL pool error:', error.message);
});

// -----------------------------------------------------------------------------
// Nagłówki i ograniczenia HTTP.
// -----------------------------------------------------------------------------
app.use((req, res, next) => {
    res.set({
        'Cache-Control': 'no-store, no-cache, must-revalidate, private',
        'Pragma': 'no-cache',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'Cross-Origin-Resource-Policy': 'same-origin'
    });
    next();
});

// CORS - potrzebne, zeby panel admina (plik HTML otwierany lokalnie, albo
// hostowany gdzie indziej) mogl wysylac zapytania do tego serwera z przegladarki.
// Przegladarka najpierw wysyla OPTIONS (preflight) dla zadan JSON/Authorization -
// musi dostac odpowiedz z naglowkami CORS zanim wyslemy wlasciwy POST/GET.
app.use((req, res, next) => {
    res.set({
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
        'Access-Control-Max-Age': '600'
    });
    if (req.method === 'OPTIONS') {
        return res.status(204).end();
    }
    next();
});

app.use((req, res, next) => {
    if (req.method !== 'GET' && req.method !== 'POST') {
        return res.status(405).set('Allow', 'GET, POST').json({ status: 'method_not_allowed' });
    }
    next();
});

function safeEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const aa = Buffer.from(a, 'utf8');
    const bb = Buffer.from(b, 'utf8');
    return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function requireAdmin(req, res, next) {
    const header = req.get('authorization') || '';
    const match = /^Bearer\s+([^\s]+)$/i.exec(header);
    if (!match || !safeEqual(match[1], ADMIN_SECRET)) {
        // Nie ujawniamy, czy sekret był pusty, błędny, czy brakował.
        return res.status(403).json({ status: 'forbidden' });
    }
    next();
}

function sha256Hex(value) {
    return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function validLicenseKey(key) {
    return typeof key === 'string' && key.length >= 4 && key.length <= 64 &&
        !/[\u0000-\u0020\u007f]/.test(key);
}

function validHwid(hwid) {
    return typeof hwid === 'string' && hwid.length >= 8 && hwid.length <= 256 &&
        !/[\u0000-\u001f\u007f]/.test(hwid);
}

function validNonce(nonce) {
    return typeof nonce === 'string' && /^[a-f0-9]{64}$/.test(nonce);
}

function validActivationBody(body) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) return false;
    const allowed = new Set(['key', 'hwid', 'nonce', 'key_hash']);
    if (Object.keys(body).some((field) => !allowed.has(field))) return false;
    if (!validLicenseKey(body.key) || !validHwid(body.hwid) || !validNonce(body.nonce)) return false;
    if (typeof body.key_hash !== 'string' || !/^[a-f0-9]{64}$/.test(body.key_hash)) return false;
    return safeEqual(body.key_hash, sha256Hex(body.key));
}

function signPayload(payloadObject) {
    const payloadJson = JSON.stringify(payloadObject);
    const payload = Buffer.from(payloadJson, 'utf8').toString('base64');
    const signature = crypto.sign('sha256', Buffer.from(payload, 'utf8'), {
        key: signingKey,
        padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: 32
    }).toString('base64');
    return { payload, signature };
}

function signedReply(res, status, context, exp = 0, keyExp = null) {
    const now = Math.floor(Date.now() / 1000);
    const signed = signPayload({
        v: PROTOCOL_VERSION,
        status,
        nonce: context.nonce,
        hwid: context.hwid,
        key_hash: context.keyHash,
        iat: now,
        exp,
        key_exp: keyExp
    });
    return res.status(200).json(signed);
}

function getClientIp(req) {
    // req.ip jest poprawne tylko przy prawidłowej konfiguracji zaufanego proxy.
    return req.ip || req.socket.remoteAddress || 'unknown';
}

function rateBucketId(kind, value) {
    // W bazie nie przechowujemy jawnych IP ani kluczy licencyjnych.
    return `${kind}:${sha256Hex(value)}`;
}

async function consumeRateLimits(ip, keyHash) {
    const now = Math.floor(Date.now() / 1000);
    const windowStart = Math.floor(now / RATE_WINDOW_SECONDS) * RATE_WINDOW_SECONDS;
    const buckets = [
        { id: rateBucketId('ip', ip), max: RATE_IP_MAX },
        { id: rateBucketId('key', keyHash), max: RATE_KEY_MAX }
    ];

    const result = await pool.query(
        `INSERT INTO license_rate_limits (bucket_id, window_start, hit_count)
         SELECT x.bucket_id, to_timestamp($2), 1
         FROM unnest($1::text[]) AS x(bucket_id)
         ON CONFLICT (bucket_id) DO UPDATE
         SET window_start = CASE
                 WHEN license_rate_limits.window_start < to_timestamp($2)
                 THEN to_timestamp($2)
                 ELSE license_rate_limits.window_start
             END,
             hit_count = CASE
                 WHEN license_rate_limits.window_start < to_timestamp($2)
                 THEN 1
                 ELSE license_rate_limits.hit_count + 1
             END
         RETURNING bucket_id, hit_count`,
        [buckets.map((b) => b.id), windowStart]
    );

    const counts = new Map(result.rows.map((row) => [row.bucket_id, Number(row.hit_count)]));
    return buckets.some((bucket) => (counts.get(bucket.id) || 0) > bucket.max);
}

async function rememberNonce(nonce) {
    const result = await pool.query(
        `INSERT INTO license_nonces (nonce) VALUES ($1)
         ON CONFLICT (nonce) DO NOTHING RETURNING nonce`,
        [nonce]
    );
    return result.rowCount === 1;
}

let lastCleanupAt = 0;
async function cleanupExpiredRows() {
    const now = Date.now();
    if (now - lastCleanupAt < 5 * 60 * 1000) return;
    lastCleanupAt = now;
    await pool.query(
        `DELETE FROM license_nonces WHERE created_at < now() - ($1::text || ' minutes')::interval`,
        [String(NONCE_TTL_MINUTES)]
    );
    await pool.query(
        `DELETE FROM license_rate_limits WHERE window_start < now() - interval '10 minutes'`
    );
}

async function withTransaction(callback) {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const value = await callback(client);
        await client.query('COMMIT');
        return value;
    } catch (error) {
        await client.query('ROLLBACK').catch(() => { });
        throw error;
    } finally {
        client.release();
    }
}

async function activate(req, res) {
    const body = req.body;
    if (!validActivationBody(body)) {
        return res.status(400).json({ status: 'bad_request' });
    }

    const context = {
        nonce: body.nonce,
        hwid: body.hwid,
        keyHash: sha256Hex(body.key)
    };

    try {
        await cleanupExpiredRows();

        const limited = await consumeRateLimits(getClientIp(req), context.keyHash);
        if (limited) return signedReply(res, 'rate_limited', context);

        const freshNonce = await rememberNonce(context.nonce);
        if (!freshNonce) return signedReply(res, 'replayed', context);

        const result = await withTransaction(async (client) => {
            const selected = await client.query(
                `SELECT license_key, hwid, bound_at, duration_seconds
                 FROM license_keys
                 WHERE license_key = $1
                 FOR UPDATE`,
                [body.key]
            );

            if (selected.rowCount !== 1) return { status: 'invalid' };
            let row = selected.rows[0];

            if (row.hwid && row.hwid !== body.hwid) return { status: 'invalid' };

            if (!row.hwid) {
                const bound = await client.query(
                    `UPDATE license_keys
                     SET hwid = $1, bound_at = COALESCE(bound_at, now())
                     WHERE license_key = $2 AND hwid IS NULL
                     RETURNING license_key, hwid, bound_at, duration_seconds`,
                    [body.hwid, body.key]
                );
                if (bound.rowCount !== 1) return { status: 'invalid' };
                row = bound.rows[0];
            }

            const now = Math.floor(Date.now() / 1000);
            let keyExpiresAt = null;
            if (row.duration_seconds !== null && row.duration_seconds !== undefined) {
                if (!row.bound_at) return { status: 'invalid' };
                const duration = Number(row.duration_seconds);
                const boundAt = Math.floor(new Date(row.bound_at).getTime() / 1000);
                if (!Number.isSafeInteger(duration) || duration <= 0 || duration > MAX_LICENSE_SECONDS ||
                    !Number.isSafeInteger(boundAt) || boundAt <= 0) {
                    return { status: 'invalid' };
                }
                keyExpiresAt = boundAt + duration;
                if (!Number.isSafeInteger(keyExpiresAt) || now >= keyExpiresAt) {
                    return { status: 'expired', keyExp: Number.isSafeInteger(keyExpiresAt) ? keyExpiresAt : null };
                }
            }

            const sessionExp = keyExpiresAt === null
                ? now + SESSION_SECONDS
                : Math.min(now + SESSION_SECONDS, keyExpiresAt);
            return { status: 'valid', exp: sessionExp, keyExp: keyExpiresAt };
        });

        return signedReply(res, result.status, context, result.exp || 0,
            Object.prototype.hasOwnProperty.call(result, 'keyExp') ? result.keyExp : null);
    } catch (error) {
        console.error('Activation failure:', error.message);
        // Klient wymaga podpisu także dla błędu; brak podpisu kończy się fail-closed.
        try {
            return signedReply(res, 'error', context);
        } catch (signError) {
            console.error('Signing failure:', signError.message);
            return res.status(503).json({ status: 'unavailable' });
        }
    }
}

app.post(['/activate', '/verify'], activate);

// -----------------------------------------------------------------------------
// Administracja — token Bearer, brak sekretu w URL i w body.
// -----------------------------------------------------------------------------
app.post('/admin/add-key', requireAdmin, async (req, res) => {
    const { key, durationSeconds } = req.body || {};
    if (!validLicenseKey(key)) {
        return res.status(400).json({ status: 'error', message: 'Bad key format' });
    }

    let duration = null;
    if (durationSeconds !== null && durationSeconds !== undefined) {
        const value = Number(durationSeconds);
        if (!Number.isSafeInteger(value) || value <= 0 || value > MAX_LICENSE_SECONDS) {
            return res.status(400).json({ status: 'error', message: 'Bad durationSeconds' });
        }
        duration = value;
    }

    try {
        const inserted = await pool.query(
            `INSERT INTO license_keys (license_key, duration_seconds)
             VALUES ($1, $2)
             ON CONFLICT (license_key) DO NOTHING
             RETURNING id`,
            [key, duration]
        );
        return res.json({ status: 'ok', created: inserted.rowCount === 1 });
    } catch (error) {
        console.error('Add key failure:', error.message);
        return res.status(500).json({ status: 'error' });
    }
});

app.post('/admin/delete-key', requireAdmin, async (req, res) => {
    const { key } = req.body || {};
    if (!validLicenseKey(key)) {
        return res.status(400).json({ status: 'error', message: 'Bad key' });
    }
    try {
        const deleted = await pool.query('DELETE FROM license_keys WHERE license_key = $1', [key]);
        return res.json({ status: 'ok', deleted: deleted.rowCount > 0 });
    } catch (error) {
        console.error('Delete key failure:', error.message);
        return res.status(500).json({ status: 'error' });
    }
});

app.get('/admin/list-keys', requireAdmin, async (_req, res) => {
    try {
        const result = await pool.query(
            `SELECT id, license_key, hwid, created_at, bound_at, duration_seconds
             FROM license_keys ORDER BY created_at DESC LIMIT 1000`
        );
        // Nie zwracamy pełnych kluczy w panelu/listingu — ogranicza wyciek przez logi/UI.
        const keys = result.rows.map((row) => ({
            id: row.id,
            license_key: `${row.license_key.slice(0, 3)}…${row.license_key.slice(-3)}`,
            hwid: row.hwid,
            created_at: row.created_at,
            bound_at: row.bound_at,
            duration_seconds: row.duration_seconds
        }));
        return res.json({ status: 'ok', keys });
    } catch (error) {
        console.error('List keys failure:', error.message);
        return res.status(500).json({ status: 'error' });
    }
});

app.get('/', (_req, res) => res.status(200).type('text/plain').send('OK'));

// Odpowiedzi dla nieprawidłowego JSON i nieobsłużonych ścieżek.
app.use((error, _req, res, _next) => {
    if (error && (error.type === 'entity.too.large' || error.status === 413)) {
        return res.status(413).json({ status: 'payload_too_large' });
    }
    if (error instanceof SyntaxError && error.status === 400 && 'body' in error) {
        return res.status(400).json({ status: 'bad_json' });
    }
    console.error('HTTP middleware failure:', error && error.message);
    return res.status(500).json({ status: 'error' });
});

app.use((_req, res) => res.status(404).json({ status: 'not_found' }));

async function initDb() {
    await pool.query(`
        CREATE TABLE IF NOT EXISTS license_keys (
            id SERIAL PRIMARY KEY,
            license_key TEXT UNIQUE NOT NULL,
            hwid TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            bound_at TIMESTAMPTZ,
            duration_seconds BIGINT
        )
    `);
    await pool.query(`ALTER TABLE license_keys ADD COLUMN IF NOT EXISTS duration_seconds BIGINT`);
    await pool.query(`CREATE INDEX IF NOT EXISTS idx_license_keys_created_at ON license_keys (created_at DESC)`);

    await pool.query(`
        CREATE TABLE IF NOT EXISTS license_nonces (
            nonce TEXT PRIMARY KEY,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    `);
    await pool.query(`CREATE INDEX IF NOT EXISTS idx_license_nonces_created_at ON license_nonces (created_at)`);

    await pool.query(`
        CREATE TABLE IF NOT EXISTS license_rate_limits (
            bucket_id TEXT PRIMARY KEY,
            window_start TIMESTAMPTZ NOT NULL,
            hit_count INTEGER NOT NULL CHECK (hit_count >= 0)
        )
    `);
    await pool.query(`CREATE INDEX IF NOT EXISTS idx_license_rate_limits_window ON license_rate_limits (window_start)`);

    console.log('Database schema ready.');
}

let server;
async function shutdown(signal) {
    console.log(`${signal} received; shutting down.`);
    if (server) {
        await new Promise((resolve) => server.close(resolve));
    }
    await pool.end().catch(() => { });
    process.exit(0);
}

process.once('SIGTERM', () => shutdown('SIGTERM'));
process.once('SIGINT', () => shutdown('SIGINT'));

initDb()
    .then(() => {
        server = app.listen(PORT, '0.0.0.0', () => {
            console.log(`License server listening on port ${PORT}`);
        });
        server.requestTimeout = 15000;
        server.headersTimeout = 10000;
        server.keepAliveTimeout = 5000;
    })
    .catch((error) => {
        console.error('Database initialization failed:', error.message);
        process.exit(1);
    });
