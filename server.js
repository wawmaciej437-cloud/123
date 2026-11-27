const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json());

// Prywatny klucz RSA — w Render jako zmienna środowiskowa PRIVATE_KEY
// (wklejona z prawdziwymi znakami nowej linii, Render to obsługuje)
const PRIVATE_KEY = (process.env.PRIVATE_KEY || '').replace(/\\n/g, '\n');

if (!PRIVATE_KEY.includes('BEGIN PRIVATE KEY')) {
    console.error('BRAK PRIVATE_KEY w Environment Variables! Serwer nie wystartuje poprawnie.');
}

// --- Klucze licencyjne (na razie w pamięci, docelowo Postgres) ---
const validKeys = new Set([
    'AAAA-BBBB-CCCC-DDDD',
    '1111-2222-3333-4444'
]);

// klucz -> hwid (pierwsza aktywacja wiąże klucz z maszyną)
const keyBindings = new Map();

// --- Prosty rate limiting per IP ---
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

// --- Podpis RSA-SHA256 ---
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

// Wspólna logika dla aktywacji i weryfikacji (heartbeat)
function handleLicenseRequest(req, res) {
    const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown';

    if (isRateLimited(ip)) {
        return res.status(429).json({ status: 'rate_limited' });
    }

    const { key, hwid } = req.body || {};

    if (!validateInput(key, hwid)) {
        return res.status(400).json({ status: 'error' });
    }

    if (!validKeys.has(key)) {
        return res.status(403).json({ status: 'invalid' });
    }

    const bound = keyBindings.get(key);
    if (bound && bound !== hwid) {
        return res.status(403).json({ status: 'invalid' });
    }
    if (!bound) {
        keyBindings.set(key, hwid);
    }

    // Token ważny 2 godziny — klient musi regularnie odświeżać
    const exp = Math.floor(Date.now() / 1000) + (2 * 60 * 60);
    const signed = signPayload({ hwid, exp });

    return res.json({
        status: 'valid',
        payload: signed.payload,
        signature: signed.signature
    });
}

app.post('/activate', handleLicenseRequest);
app.post('/verify', handleLicenseRequest); // heartbeat używa tej samej logiki

app.get('/', (req, res) => res.send('OK'));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`License server running on port ${PORT}`));
