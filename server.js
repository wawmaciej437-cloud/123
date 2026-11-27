const express = require('express');
const crypto = require('crypto');
const app = express();
app.use(express.json());

const SECRET = "ZMIEN_TO_NA_LOSOWY_STRING_32_ZNAKI";

// Baza kluczy (później zastąpisz Postgresem)
const validKeys = new Set([
    "AAAA-BBBB-CCCC-DDDD",
    "1111-2222-3333-4444"
]);

// Przypisanie klucz → HWID (po pierwszej aktywacji)
const keyBindings = new Map();

function generateToken(hwid, key, timestamp) {
    const payload = `${hwid}:${key}:${timestamp}`;
    const hmac = crypto.createHmac('sha256', SECRET);
    hmac.update(payload);
    const signature = hmac.digest('hex');
    
    // Token = base64(payload) + "." + signature
    const b64 = Buffer.from(payload).toString('base64');
    return `${b64}.${signature}`;
}

app.post('/activate', (req, res) => {
    const { key, hwid } = req.body;

    // Walidacja wejścia
    if (!key || !hwid) {
        return res.status(400).json({ status: 'error', message: 'Missing fields' });
    }

    // Sprawdź czy klucz istnieje
    if (!validKeys.has(key)) {
        return res.status(403).json({ status: 'invalid', message: 'Bad key' });
    }

    // Sprawdź binding HWID
    if (keyBindings.has(key)) {
        if (keyBindings.get(key) !== hwid) {
            return res.status(403).json({ 
                status: 'invalid', 
                message: 'Key used on different machine' 
            });
        }
    } else {
        // Pierwsza aktywacja - przywiąż klucz do HWID
        keyBindings.set(key, hwid);
    }

    // Generuj token ważny 24h
    const timestamp = Math.floor(Date.now() / 1000) + (24 * 60 * 60);
    const token = generateToken(hwid, key, timestamp);

    return res.json({ 
        status: 'valid', 
        token: token,
        expires: timestamp
    });
});

app.post('/verify', (req, res) => {
    const { token, hwid } = req.body;

    if (!token || !hwid) {
        return res.status(400).json({ status: 'error' });
    }

    try {
        const [b64, signature] = token.split('.');
        const payload = Buffer.from(b64, 'base64').toString('utf8');
        const [tokenHwid, tokenKey, timestamp] = payload.split(':');

        // Sprawdź HWID
        if (tokenHwid !== hwid) {
            return res.status(403).json({ status: 'invalid' });
        }

        // Sprawdź timestamp
        const now = Math.floor(Date.now() / 1000);
        if (now > parseInt(timestamp)) {
            return res.status(403).json({ status: 'expired' });
        }

        // Sprawdź podpis HMAC
        const expectedHmac = crypto.createHmac('sha256', SECRET);
        expectedHmac.update(payload);
        const expectedSig = expectedHmac.digest('hex');

        if (signature !== expectedSig) {
            return res.status(403).json({ status: 'invalid' });
        }

        return res.json({ status: 'valid' });

    } catch {
        return res.status(403).json({ status: 'invalid' });
    }
});

app.listen(3000, () => console.log('License server running on port 3000'));
