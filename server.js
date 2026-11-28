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
// Opcjonalne: PGSSL_CA, PGSSL_REJECT_UNAUTHORIZED=false (tylko awaryjnie), PORT,
//             ADMIN_PANEL_ORIGIN (origin panelu admina, do CORS - patrz niżej).
// -----------------------------------------------------------------------------
const PRIVATE_KEY = (process.env.PRIVATE_KEY || '').replace(/\\n/g, '\n').trim();
const ADMIN_SECRET = process.env.ADMIN_SECRET || '';
const DATABASE_URL = process.env.DATABASE_URL || '';
const PORT = Number.parseInt(process.env.PORT || '3000', 10);

const PROTOCOL_VERSION = 2;
const SESSION_SECONDS = 15 * 60; // krótka sesja: heartbeat co 300s w kliencie
                                  // odnawia ją, ale revoke/expire działa szybko
const MAX_LICENSE_SECONDS = 10 * 365 * 24 * 60 * 60;
const NONCE_TTL_MINUTES = 15;
const RATE_WINDOW_SECONDS = 60;
const RATE_IP_MAX = 20;
const RATE_KEY_MAX = 8;
const ADMIN_RATE_WINDOW_SECONDS = 15 * 60;
const ADMIN_RATE_IP_MAX = 5;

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
        'Cross-Origin-Resource-Policy': 'same-origin',
        'Strict-Transport-Security': 'max-age=31536000; includeSubDomains'
    });
    next();
});

// CORS - potrzebne WYŁĄCZNIE dla panelu admina (przeglądarka wysyła
// Authorization: Bearer <ADMIN_SECRET> i musi przejść preflight OPTIONS).
// Klient C++ (/activate, /verify) łączy się przez WinHTTP, nie przez
// przeglądarkę, więc nie potrzebuje i NIE DOSTAJE nagłówków CORS -
// dzięki temu żadna strona w internecie nie może nawet spróbować
// uderzyć w ten endpoint z poziomu cudzej przeglądarki z sensownym originem.
//
// Ustaw ADMIN_PANEL_ORIGIN na dokładny origin, z którego serwujesz/otwierasz
// admin-panel.html. Można podać kilka, rozdzielonych przecinkiem, np.:
//   ADMIN_PANEL_ORIGIN=null,https://twoja-domena.pl
// "null" (dosłownie ten string) to origin, który przeglądarki wysyłają dla
// stron otwieranych lokalnie z dysku (file://) - to najczęstszy przypadek
// przy otwieraniu panelu dwuklikiem.
const ADMIN_PANEL_ORIGINS = (process.env.ADMIN_PANEL_ORIGIN || '')
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);

if (ADMIN_PANEL_ORIGINS.length === 0) {
    console.warn('WARNING: ADMIN_PANEL_ORIGIN is not set - /admin/* will reject ' +
        'all browser (CORS) requests from admin-panel.html until it is configured.');
}

app.use((req, res, next) => {
    if (req.path.startsWith('/admin/')) {
        const origin = req.get('origin');
        if (origin && ADMIN_PANEL_ORIGINS.includes(origin)) {
            res.set({
                'Access-Control-Allow-Origin': origin,
                'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
                'Access-Control-Allow-Headers': 'Content-Type, Authorization',
                'Access-Control-Max-Age': '600',
                'Vary': 'Origin'
            });
        } else if (origin) {
            console.warn(`CORS: rejected admin request from origin "${origin}" ` +
                `(not in ADMIN_PANEL_ORIGIN allowlist)`);
        }
        if (req.method === 'OPTIONS') {
            return res.status(204).end();
        }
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

async function requireAdmin(req, res, next) {
    try {
        const ip = getClientIp(req);
        const bucketId = rateBucketId('admin_login', ip);

        // Najpierw tylko SPRAWDZAMY (bez zwiększania licznika) - jeśli to IP
        // ma już za sobą zbyt wiele BŁĘDNYCH prób, odrzucamy od razu, bez
        // dotykania sekretu, nawet jeśli akurat jest poprawny.
        const alreadyLimited = await peekNamedRateLimit(
            bucketId, ADMIN_RATE_WINDOW_SECONDS, ADMIN_RATE_IP_MAX);
        if (alreadyLimited) {
            return res.status(403).json({ status: 'forbidden' });
        }

        const header = req.get('authorization') || '';
        const match = /^Bearer\s+([^\s]+)$/i.exec(header);
        if (match && safeEqual(match[1], ADMIN_SECRET)) {
            // Poprawny sekret - NIE zużywa limitu. Normalne odświeżanie
            // panelu (list-keys co kilka sekund) nigdy nie wpadnie w ścianę.
            return next();
        }

        // Błędny/brakujący sekret - to jedyny przypadek, który liczy się
        // do limitu prób logowania.
        await consumeNamedRateLimit(bucketId, ADMIN_RATE_WINDOW_SECONDS, ADMIN_RATE_IP_MAX);
        return res.status(403).json({ status: 'forbidden' });
    } catch (error) {
        console.error('Admin auth failure:', error.message);
        return res.status(403).json({ status: 'forbidden' });
    }
}

function sha256Hex(value) {
    return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

const KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 znaki, bez mylących I/O/0/1

function secureRandomLicenseKey(prefix) {
    const cleanPrefix = String(prefix || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8);
    const groups = cleanPrefix ? [cleanPrefix] : [];
    const groupCount = cleanPrefix ? 5 : 6; // min. 5 grup x 5 znaków = 25 znaków, >125 bitów entropii
    for (let g = 0; g < groupCount; g++) {
        let group = '';
        for (let i = 0; i < 5; i++) {
            group += KEY_ALPHABET[crypto.randomInt(KEY_ALPHABET.length)];
        }
        groups.push(group);
    }
    return groups.join('-');
}

// Minimalna długość dla kluczy wpisywanych RĘCZNIE przez admina (żeby nie dało
// się wpisać czegoś w stylu "TEST-1234"). Klucze wygenerowane automatycznie
// przez /admin/generate-key zawsze są dłuższe, więc to ich nie dotyczy.
function validManualLicenseKey(key) {
    return validLicenseKey(key) && key.length >= 20;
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

async function peekNamedRateLimit(bucketId, windowSeconds, max) {
    const result = await pool.query(
        `SELECT hit_count, window_start FROM license_rate_limits WHERE bucket_id = $1`,
        [bucketId]
    );
    if (result.rowCount !== 1) return false;

    const now = Math.floor(Date.now() / 1000);
    const windowStart = Math.floor(now / windowSeconds) * windowSeconds;
    const row = result.rows[0];
    const rowWindowStart = Math.floor(new Date(row.window_start).getTime() / 1000);
    if (rowWindowStart < windowStart) return false; // stare okno, już nie obowiązuje

    return Number(row.hit_count) > max;
}

async function consumeNamedRateLimit(bucketId, windowSeconds, max) {
    const now = Math.floor(Date.now() / 1000);
    const windowStart = Math.floor(now / windowSeconds) * windowSeconds;
    const result = await pool.query(
        `INSERT INTO license_rate_limits (bucket_id, window_start, hit_count)
         VALUES ($1, to_timestamp($2), 1)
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
         RETURNING hit_count`,
        [bucketId, windowStart]
    );
    const count = result.rows[0] ? Number(result.rows[0].hit_count) : 1;
    return count > max;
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
                `SELECT license_key, hwid, bound_at, duration_seconds, revoked
                 FROM license_keys
                 WHERE license_key = $1
                 FOR UPDATE`,
                [body.key]
            );

            if (selected.rowCount !== 1) return { status: 'invalid' };
            let row = selected.rows[0];

            if (row.revoked) return { status: 'revoked' };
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
function parseDuration(durationSeconds) {
    if (durationSeconds === null || durationSeconds === undefined) return { ok: true, value: null };
    const value = Number(durationSeconds);
    if (!Number.isSafeInteger(value) || value <= 0 || value > MAX_LICENSE_SECONDS) {
        return { ok: false };
    }
    return { ok: true, value };
}

// Klucze losowane PRZEZ SERWER (crypto.randomInt) - zalecane. Admin nie wymyśla
// kluczy, więc nie da się ich zgadnąć ani powtórzyć między klientami.
app.post('/admin/generate-key', requireAdmin, async (req, res) => {
    const { prefix, durationSeconds } = req.body || {};
    const parsedDuration = parseDuration(durationSeconds);
    if (!parsedDuration.ok) {
        return res.status(400).json({ status: 'error', message: 'Bad durationSeconds' });
    }
    if (prefix !== undefined && typeof prefix !== 'string') {
        return res.status(400).json({ status: 'error', message: 'Bad prefix' });
    }

    for (let attempt = 0; attempt < 5; attempt++) {
        const key = secureRandomLicenseKey(prefix);
        if (!validLicenseKey(key)) continue; // nie powinno się zdarzyć, ale sprawdzamy
        try {
            const inserted = await pool.query(
                `INSERT INTO license_keys (license_key, duration_seconds)
                 VALUES ($1, $2)
                 ON CONFLICT (license_key) DO NOTHING
                 RETURNING id`,
                [key, parsedDuration.value]
            );
            if (inserted.rowCount === 1) {
                return res.json({ status: 'ok', key, created: true });
            }
            // Kolizja (astronomicznie mało prawdopodobna) - spróbuj ponownie.
        } catch (error) {
            console.error('Generate key failure:', error.message);
            return res.status(500).json({ status: 'error' });
        }
    }
    return res.status(500).json({ status: 'error', message: 'Could not generate a unique key' });
});

// Ręczne dodawanie konkretnego klucza - zostawione dla zgodności, ale wymaga
// min. 20 znaków, żeby ktoś nie wpisał czegoś łatwego do odgadnięcia.
// Dla nowych kluczy zalecane jest /admin/generate-key.
app.post('/admin/add-key', requireAdmin, async (req, res) => {
    const { key, durationSeconds } = req.body || {};
    if (!validManualLicenseKey(key)) {
        return res.status(400).json({ status: 'error', message: 'Key must be at least 20 characters' });
    }

    const parsedDuration = parseDuration(durationSeconds);
    if (!parsedDuration.ok) {
        return res.status(400).json({ status: 'error', message: 'Bad durationSeconds' });
    }

    try {
        const inserted = await pool.query(
            `INSERT INTO license_keys (license_key, duration_seconds)
             VALUES ($1, $2)
             ON CONFLICT (license_key) DO NOTHING
             RETURNING id`,
            [key, parsedDuration.value]
        );
        return res.json({ status: 'ok', created: inserted.rowCount === 1 });
    } catch (error) {
        console.error('Add key failure:', error.message);
        return res.status(500).json({ status: 'error' });
    }
});

// Revoke: klucz zostaje w bazie (historia, statystyki), ale przestaje działać
// natychmiast przy następnym heartbeacie (sesja wygasa w maks. SESSION_SECONDS).
// Preferowane nad twardym usuwaniem.
app.post('/admin/revoke-key', requireAdmin, async (req, res) => {
    const { key } = req.body || {};
    if (!validLicenseKey(key)) {
        return res.status(400).json({ status: 'error', message: 'Bad key' });
    }
    try {
        const updated = await pool.query(
            'UPDATE license_keys SET revoked = true WHERE license_key = $1',
            [key]
        );
        return res.json({ status: 'ok', revoked: updated.rowCount > 0 });
    } catch (error) {
        console.error('Revoke key failure:', error.message);
        return res.status(500).json({ status: 'error' });
    }
});

app.post('/admin/unrevoke-key', requireAdmin, async (req, res) => {
    const { key } = req.body || {};
    if (!validLicenseKey(key)) {
        return res.status(400).json({ status: 'error', message: 'Bad key' });
    }
    try {
        const updated = await pool.query(
            'UPDATE license_keys SET revoked = false WHERE license_key = $1',
            [key]
        );
        return res.json({ status: 'ok', unrevoked: updated.rowCount > 0 });
    } catch (error) {
        console.error('Unrevoke key failure:', error.message);
        return res.status(500).json({ status: 'error' });
    }
});

// Twarde usunięcie - zostawione, ale revoke-key jest zalecane, bo zachowuje
// historię i nie pozwala przypadkiem ponownie wydać tego samego klucza.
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
            `SELECT id, license_key, hwid, created_at, bound_at, duration_seconds, revoked
             FROM license_keys
             ORDER BY created_at DESC
             LIMIT 1000`
        );

        const keys = result.rows.map((row) => ({
            id: row.id,
            license_key: row.license_key,
            hwid: row.hwid,
            created_at: row.created_at,
            bound_at: row.bound_at,
            duration_seconds: row.duration_seconds,
            revoked: row.revoked
        }));

        res.set('Cache-Control', 'no-store');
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
    await pool.query(`ALTER TABLE license_keys ADD COLUMN IF NOT EXISTS revoked BOOLEAN NOT NULL DEFAULT false`);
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

process.on('unhandledRejection', (reason) => {
    console.error('Unhandled rejection:', reason && reason.message ? reason.message : reason);
});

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
