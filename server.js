'use strict';

const express = require('express');
const crypto = require('crypto');
const path = require('path');
const { promisify } = require('util');
const { Pool } = require('pg');

const app = express();
const scryptAsync = promisify(crypto.scrypt);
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
const ACCOUNT_PORTAL_ORIGINS = (process.env.ACCOUNT_PORTAL_ORIGIN || '')
    .split(',').map((value) => value.trim()).filter(Boolean);
const PORTAL_FILE = path.join(__dirname, 'public', 'account.html');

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

// Minimal account request telemetry: no username, password, license key, or token is logged.
app.use((req, res, next) => {
    if (!req.path.startsWith('/account/')) return next();
    const requestId = crypto.randomUUID();
    const startedAt = Date.now();
    req.accountRequestId = requestId;
    res.set('X-Request-ID', requestId);
    res.on('finish', () => {
        const outcome = res.locals.accountOutcome ? ` result=${res.locals.accountOutcome}` : '';
        console.info('[account-api]', requestId, req.method, req.path, res.statusCode, Date.now() - startedAt + 'ms');
        console.info('[account-api]', requestId, req.method, req.path, res.statusCode, Date.now() - startedAt + 'ms' + outcome);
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
    if (req.path.startsWith('/account/')) {
        const origin = req.get('origin');
        if (origin && ACCOUNT_PORTAL_ORIGINS.includes(origin)) {
            res.set({
                'Access-Control-Allow-Origin': origin,
                'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
                'Access-Control-Allow-Headers': 'Content-Type, Authorization',
                'Access-Control-Max-Age': '600',
                'Vary': 'Origin'
            });
        }
        if (req.method === 'OPTIONS') return res.status(204).end();
    }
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

function validUsername(value) {
    return typeof value === 'string' && value.length >= 3 && value.length <= 32 &&
        /^[A-Za-z0-9._-]+$/.test(value);
}

function validPassword(value) {
    return typeof value === 'string' && value.length >= 10 && value.length <= 128 &&
        !/[\u0000-\u001f\u007f]/.test(value);
}

function authBearer(req) {
    const match = /^Bearer\s+([A-Za-z0-9_-]{40,100})$/i.exec(req.get('authorization') || '');
    return match ? match[1] : null;
}

// Express 4 does not forward rejected promises from async route handlers to
// error middleware. Wrap account handlers so unexpected DB/runtime failures
// produce a logged JSON 500 instead of leaving the client waiting to time out.
function asyncRoute(handler) {
    return (req, res, next) => {
        Promise.resolve().then(() => handler(req, res, next)).catch(next);
    };
}

async function hashPassword(password, salt = crypto.randomBytes(16)) {
    const derived = await scryptAsync(password, salt, 32, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
    return { salt, hash: Buffer.from(derived) };
}

function passwordMatches(supplied, stored) {
    return Buffer.isBuffer(supplied) && Buffer.isBuffer(stored) &&
        supplied.length === stored.length && crypto.timingSafeEqual(supplied, stored);
}

function secretToken() { return crypto.randomBytes(32).toString('base64url'); }

async function createAccountSession(accountId, kind, hwid = null) {
    const token = secretToken();
    const expiresAt = new Date(Date.now() + (kind === 'app' ? SESSION_SECONDS : 12 * 60 * 60) * 1000);
    await pool.query(
        `INSERT INTO account_sessions (token_hash, account_id, session_type, hwid, expires_at)
         VALUES ($1, $2, $3, $4, $5)`,
        [sha256Hex(token), accountId, kind, hwid, expiresAt]
    );
    return { token, expiresAt };
}

async function findAccountSession(req, kind) {
    const token = authBearer(req);
    if (!token) return null;
    const result = await pool.query(
        `SELECT s.token_hash, s.account_id, s.session_type, s.hwid, a.username, a.password_salt,
                a.password_hash, l.license_key, l.hwid AS license_hwid, l.bound_at,
                l.duration_seconds, l.revoked
         FROM account_sessions s
         JOIN license_accounts a ON a.id = s.account_id
         JOIN license_keys l ON l.license_key = a.license_key
         WHERE s.token_hash = $1 AND s.session_type = $2 AND s.expires_at > now()`,
        [sha256Hex(token), kind]
    );
    return result.rowCount === 1 ? { ...result.rows[0], bearer: token } : null;
}

function accountAuthReply(res, status, extra = {}) {
    return res.status(status).set('Cache-Control', 'no-store').json({ status: 'ok', ...extra });
}

async function consumeAccountAuthLimits(req, identity) {
    const ipBlocked = await consumeNamedRateLimit(
        rateBucketId('account_auth_ip', getClientIp(req)), 15 * 60, 12);
    const identityBlocked = await consumeNamedRateLimit(
        rateBucketId('account_auth_user', String(identity).toLowerCase()), 15 * 60, 8);
    return ipBlocked || identityBlocked;
}

function signedAccountReply(res, status, nonce, hwid, keyHash, exp = 0, keyExp = null, extra = {}) {
    const signed = signPayload({
        v: PROTOCOL_VERSION, status, nonce, hwid, key_hash: keyHash,
        iat: Math.floor(Date.now() / 1000), exp, key_exp: keyExp
    });
    // Safe diagnostic only: this value contains no username, password, key, or token.
    res.locals.accountOutcome = status;
    return res.status(200).set('Cache-Control', 'no-store').json({ ...signed, ...extra });
}

function getLicenseExpiry(row) {
    if (row.duration_seconds === null || row.duration_seconds === undefined) return null;
    const duration = Number(row.duration_seconds);
    const boundAt = row.bound_at ? Math.floor(new Date(row.bound_at).getTime() / 1000) : 0;
    if (!Number.isSafeInteger(duration) || duration <= 0 || duration > MAX_LICENSE_SECONDS || !boundAt)
        return 0;
    return boundAt + duration;
}

async function accountRegister(req, res) {
    const body = req.body;
    if (!body || Object.keys(body).some((key) => !['username', 'password', 'password_confirm', 'license_key'].includes(key)) ||
        !validUsername(body.username) || !validPassword(body.password) || body.password !== body.password_confirm ||
        !validLicenseKey(body.license_key)) return res.status(400).json({ status: 'invalid_input' });
    if (await consumeAccountAuthLimits(req, body.username)) return res.status(429).json({ status: 'rate_limited' });

    let derived;
    try {
        derived = await hashPassword(body.password);
        const account = await withTransaction(async (client) => {
            const license = await client.query(
                `SELECT license_key, hwid, bound_at, duration_seconds, revoked
                 FROM license_keys WHERE license_key = $1 FOR UPDATE`, [body.license_key.trim()]);
            if (license.rowCount !== 1 || license.rows[0].revoked)
                return { failure: 'license_unavailable' };
            const row = license.rows[0];
            // A duration starts on first device binding; an unbound key has no bound_at yet.
            if (row.bound_at) {
                const keyExp = getLicenseExpiry(row);
                if (keyExp === 0 || keyExp !== null && keyExp <= Math.floor(Date.now() / 1000))
                    return { failure: 'license_unavailable' };
            }
            const inserted = await client.query(
                `INSERT INTO license_accounts (username, license_key, password_salt, password_hash)
                 VALUES ($1, $2, $3, $4) RETURNING id, username`,
                [body.username, row.license_key, derived.salt, derived.hash]);
            return inserted.rows[0];
        });
        if (account.failure) return res.status(409).json({ status: account.failure });
        const session = await createAccountSession(account.id, 'web');
        return accountAuthReply(res, 201, { session_token: session.token, username: account.username });
    } catch (error) {
        if (error.code === '23505') return res.status(409).json({ status: 'account_or_license_exists' });
        console.error('Account registration failure:', error.message);
        return res.status(500).json({ status: 'error' });
    } finally {
        if (derived) { derived.hash.fill(0); derived.salt.fill(0); }
    }
}

async function accountLogin(req, res) {
    const body = req.body;
    if (!body || Object.keys(body).some((key) => !['username', 'password'].includes(key)) ||
        !validUsername(body.username) || !validPassword(body.password))
        return res.status(400).json({ status: 'invalid_input' });
    if (await consumeAccountAuthLimits(req, body.username)) return res.status(429).json({ status: 'rate_limited' });
    try {
        const result = await pool.query(
            `SELECT id, username, password_salt, password_hash FROM license_accounts WHERE username_ci = $1`,
            [body.username.toLowerCase()]);
        if (result.rowCount !== 1) {
            const fake = await hashPassword(body.password);
            fake.hash.fill(0); fake.salt.fill(0);
            return res.status(401).json({ status: 'invalid_credentials' });
        }
        const account = result.rows[0];
        const derived = await hashPassword(body.password, account.password_salt);
        const accepted = passwordMatches(derived.hash, account.password_hash);
        derived.hash.fill(0);
        if (!accepted) return res.status(401).json({ status: 'invalid_credentials' });
        const session = await createAccountSession(account.id, 'web');
        return accountAuthReply(res, 200, { session_token: session.token, username: account.username });
    } catch (error) {
        console.error('Account login failure:', error.message);
        return res.status(500).json({ status: 'error' });
    }
}

async function accountMe(req, res) {
    try {
        const session = await findAccountSession(req, 'web');
        if (!session) return res.status(401).json({ status: 'unauthorized' });
        const keyExp = getLicenseExpiry(session);
        const expired = keyExp !== null && (keyExp === 0 || keyExp <= Math.floor(Date.now() / 1000));
        return accountAuthReply(res, 200, { username: session.username,
            license: { status: session.revoked ? 'revoked' : expired ? 'expired' : 'active',
                masked: session.license_key.slice(0, 4) + '••••' + session.license_key.slice(-4),
                bound: Boolean(session.license_hwid), expires_at: keyExp ? new Date(keyExp * 1000).toISOString() : null } });
    } catch (error) {
        console.error('Account profile failure:', error.message);
        return res.status(500).json({ status: 'error' });
    }
}

async function accountChangePassword(req, res) {
    const body = req.body;
    if (!body || Object.keys(body).some((key) => !['current_password', 'new_password', 'new_password_confirm'].includes(key)) ||
        !validPassword(body.current_password) || !validPassword(body.new_password) ||
        body.new_password !== body.new_password_confirm) return res.status(400).json({ status: 'invalid_input' });
    let nextPassword;
    try {
        const session = await findAccountSession(req, 'web');
        if (!session) return res.status(401).json({ status: 'unauthorized' });
        const current = await hashPassword(body.current_password, session.password_salt);
        const accepted = passwordMatches(current.hash, session.password_hash);
        current.hash.fill(0);
        if (!accepted) return res.status(401).json({ status: 'invalid_credentials' });
        nextPassword = await hashPassword(body.new_password);
        await withTransaction(async (client) => {
            await client.query(`UPDATE license_accounts SET password_salt = $1, password_hash = $2 WHERE id = $3`,
                [nextPassword.salt, nextPassword.hash, session.account_id]);
            await client.query(`DELETE FROM account_sessions WHERE account_id = $1`, [session.account_id]);
        });
        return res.status(200).json({ status: 'password_changed' });
    } catch (error) {
        console.error('Password change failure:', error.message);
        return res.status(500).json({ status: 'error' });
    } finally {
        if (nextPassword) { nextPassword.hash.fill(0); nextPassword.salt.fill(0); }
    }
}

async function accountLogout(req, res) {
    const token = authBearer(req);
    if (token) await pool.query(`DELETE FROM account_sessions WHERE token_hash = $1`, [sha256Hex(token)]).catch(() => { });
    return res.status(200).json({ status: 'ok' });
}

async function accountAppLogin(req, res) {
    const body = req.body;
    if (!body || Object.keys(body).some((key) => !['username', 'password', 'hwid', 'nonce'].includes(key)) ||
        !validUsername(body.username) || !validPassword(body.password) || !validHwid(body.hwid) || !validNonce(body.nonce))
        !validUsername(body.username) || !validPassword(body.password) || !validHwid(body.hwid) || !validNonce(body.nonce)) {
        res.locals.accountOutcome = 'invalid_input';
        return res.status(400).json({ status: 'invalid_input' });
    if (await consumeAccountAuthLimits(req, body.username)) return res.status(429).json({ status: 'rate_limited' });
    }
    if (await consumeAccountAuthLimits(req, body.username)) {
        res.locals.accountOutcome = 'rate_limited';
        return res.status(429).json({ status: 'rate_limited' });
    }
    try {
        const found = await pool.query(
            `SELECT id, username, license_key, password_salt, password_hash FROM license_accounts WHERE username_ci = $1`,
            [body.username.toLowerCase()]);
        if (found.rowCount !== 1) {
            const fake = await hashPassword(body.password); fake.hash.fill(0); fake.salt.fill(0);
            res.locals.accountOutcome = 'invalid_credentials';
            return res.status(401).json({ status: 'invalid_credentials' });
        }
        const account = found.rows[0];
        const check = await hashPassword(body.password, account.password_salt);
        const passwordOk = passwordMatches(check.hash, account.password_hash); check.hash.fill(0);
        if (!passwordOk) {
            res.locals.accountOutcome = 'invalid_credentials';
        if (!passwordOk) return res.status(401).json({ status: 'invalid_credentials' });
            return res.status(401).json({ status: 'invalid_credentials' });
        }
        const freshNonce = await rememberNonce(body.nonce);
        if (!freshNonce) {
            res.locals.accountOutcome = 'replayed';
        if (!freshNonce) return res.status(400).json({ status: 'replayed' });
            return res.status(400).json({ status: 'replayed' });
        }

        const result = await withTransaction(async (client) => {
            const selected = await client.query(
                `SELECT l.license_key, l.hwid, l.bound_at, l.duration_seconds, l.revoked
                 FROM license_accounts a JOIN license_keys l ON l.license_key = a.license_key
                 WHERE a.id = $1 FOR UPDATE OF l`, [account.id]);
            if (selected.rowCount !== 1) return { status: 'invalid' };
            let row = selected.rows[0];
            if (row.revoked) return { status: 'revoked' };
            if (row.hwid && row.hwid !== body.hwid) return { status: 'invalid' };
            if (!row.hwid) {
                const bound = await client.query(
                    `UPDATE license_keys SET hwid = $1, bound_at = COALESCE(bound_at, now())
                     WHERE license_key = $2 AND hwid IS NULL
                     RETURNING license_key, hwid, bound_at, duration_seconds, revoked`, [body.hwid, row.license_key]);
                if (bound.rowCount !== 1) return { status: 'invalid' };
                row = bound.rows[0];
            }
            const keyExp = getLicenseExpiry(row);
            const now = Math.floor(Date.now() / 1000);
            if (keyExp === 0 || keyExp !== null && now >= keyExp)
                return { status: 'expired', keyExp: keyExp || null };
            return { status: 'valid', exp: keyExp === null ? now + SESSION_SECONDS : Math.min(now + SESSION_SECONDS, keyExp), keyExp };
        });
        if (result.status !== 'valid')
            return signedAccountReply(res, result.status, body.nonce, body.hwid,
                sha256Hex(account.license_key), result.exp || 0, result.keyExp ?? null);
        const session = await createAccountSession(account.id, 'app', body.hwid);
        return signedAccountReply(res, 'valid', body.nonce, body.hwid, sha256Hex(account.license_key),
            result.exp, result.keyExp, { session_token: session.token });
    } catch (error) {
        res.locals.accountOutcome = 'error';
        console.error('Account app login failure:', error.message);
        console.error('Account app login failure:', req.accountRequestId || '-', error.message);
        return res.status(500).json({ status: 'error' });
    }
}

async function accountAppHeartbeat(req, res) {
    const body = req.body;
    if (!body || Object.keys(body).some((key) => !['hwid', 'nonce'].includes(key)) ||
        !validHwid(body.hwid) || !validNonce(body.nonce)) return res.status(400).json({ status: 'invalid_input' });
    const session = await findAccountSession(req, 'app');
    if (!session || session.hwid !== body.hwid || session.license_hwid !== body.hwid)
        return res.status(401).json({ status: 'unauthorized' });
    if (!await rememberNonce(body.nonce)) return res.status(400).json({ status: 'replayed' });
    try {
        if (session.revoked) return signedAccountReply(res, 'revoked', body.nonce, body.hwid, sha256Hex(session.license_key));
        const keyExp = getLicenseExpiry(session);
        const now = Math.floor(Date.now() / 1000);
        if (keyExp === 0 || keyExp !== null && now >= keyExp)
            return signedAccountReply(res, 'expired', body.nonce, body.hwid, sha256Hex(session.license_key), 0, keyExp || null);
        const exp = keyExp === null ? now + SESSION_SECONDS : Math.min(now + SESSION_SECONDS, keyExp);
        await pool.query(`UPDATE account_sessions SET expires_at = to_timestamp($1) WHERE token_hash = $2`,
            [exp, sha256Hex(session.bearer)]);
        return signedAccountReply(res, 'valid', body.nonce, body.hwid, sha256Hex(session.license_key), exp, keyExp);
    } catch (error) {
        console.error('Account app heartbeat failure:', error.message);
        return res.status(500).json({ status: 'error' });
    }
}

app.post('/account/register', accountRegister);
app.post('/account/login', accountLogin);
app.get('/account/me', accountMe);
app.post('/account/change-password', accountChangePassword);
app.post('/account/logout', accountLogout);
app.post('/account/app-login', accountAppLogin);
app.post('/account/app-heartbeat', accountAppHeartbeat);
app.post('/account/register', asyncRoute(accountRegister));
app.post('/account/login', asyncRoute(accountLogin));
app.get('/account/me', asyncRoute(accountMe));
app.post('/account/change-password', asyncRoute(accountChangePassword));
app.post('/account/logout', asyncRoute(accountLogout));
app.post('/account/app-login', asyncRoute(accountAppLogin));
app.post('/account/app-heartbeat', asyncRoute(accountAppHeartbeat));
app.get('/account', (_req, res) => {
    try {
        const page = require('fs').readFileSync(PORTAL_FILE, 'utf8');
        const style = /<style>([\s\S]*?)<\/style>/.exec(page)?.[1];
        const script = /<script>([\s\S]*?)<\/script>/.exec(page)?.[1];
        if (style === undefined || script === undefined) throw new Error('Inline assets missing');
        const hash = (value) => "'sha256-" + crypto.createHash('sha256').update(value, 'utf8').digest('base64') + "'";
        res.set('Content-Security-Policy', "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; img-src 'self' data:; font-src 'self'; connect-src 'self' https://license-server-zzfr.onrender.com http://localhost:3000; style-src " + hash(style) + "; script-src " + hash(script));
        return res.type('html').send(page);
    } catch (error) {
        console.error('Account portal read failure:', error.message);
        return res.status(503).type('text/plain').send('Account portal unavailable');
    }
});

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
                `SELECT license_key, hwid, bound_at, duration_seconds, revoked,
                        EXISTS (SELECT 1 FROM license_accounts a WHERE a.license_key = license_keys.license_key) AS account_linked
                 FROM license_keys
                 WHERE license_key = $1
                 FOR UPDATE`,
                [body.key]
            );

            if (selected.rowCount !== 1) return { status: 'invalid' };
            let row = selected.rows[0];

            // Once linked to an account, a key can only authorize through account sign-in.
            if (row.account_linked) return { status: 'account_required' };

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
app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    if (error && (error.type === 'entity.too.large' || error.status === 413)) {
        if (res.locals) res.locals.accountOutcome = 'payload_too_large';
        return res.status(413).json({ status: 'payload_too_large' });
    }
    if (error instanceof SyntaxError && error.status === 400 && 'body' in error) {
        if (res.locals) res.locals.accountOutcome = 'bad_json';
        return res.status(400).json({ status: 'bad_json' });
    }
    if (res.locals) res.locals.accountOutcome = 'unhandled_error';
    console.error('HTTP middleware failure:', error && error.message);
    console.error('HTTP middleware failure:', req.accountRequestId || '-', error && error.message);
    return res.status(500).json({ status: 'error' });
});

app.get('/accounts', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'account.html'));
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
        CREATE TABLE IF NOT EXISTS license_accounts (
            id BIGSERIAL PRIMARY KEY,
            username TEXT NOT NULL,
            username_ci TEXT GENERATED ALWAYS AS (lower(username)) STORED UNIQUE,
            license_key TEXT NOT NULL UNIQUE REFERENCES license_keys(license_key) ON DELETE CASCADE,
            password_salt BYTEA NOT NULL CHECK (octet_length(password_salt) = 16),
            password_hash BYTEA NOT NULL CHECK (octet_length(password_hash) = 32),
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    `);
    await pool.query(`CREATE INDEX IF NOT EXISTS idx_license_accounts_license ON license_accounts (license_key)`);

    await pool.query(`
        CREATE TABLE IF NOT EXISTS account_sessions (
            token_hash TEXT PRIMARY KEY CHECK (token_hash ~ '^[a-f0-9]{64}$'),
            account_id BIGINT NOT NULL REFERENCES license_accounts(id) ON DELETE CASCADE,
            session_type TEXT NOT NULL CHECK (session_type IN ('web', 'app')),
            hwid TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            expires_at TIMESTAMPTZ NOT NULL,
            CHECK ((session_type = 'web' AND hwid IS NULL) OR (session_type = 'app' AND hwid IS NOT NULL))
        )
    `);
    await pool.query(`CREATE INDEX IF NOT EXISTS idx_account_sessions_expiry ON account_sessions (expires_at)`);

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
    await pool.query(`DELETE FROM account_sessions WHERE expires_at <= now()`);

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
    });
