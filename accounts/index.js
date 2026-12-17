/*
 * aura-handoff — Cloudflare Worker
 * POST /handoff  con  Authorization: Bearer <Firebase ID token>
 * → verifica l'ID token e restituisce { token: <Firebase custom token> }
 */
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const CUSTOM_TOKEN_AUD = 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit';

let jwksCache = { keys: null, exp: 0 };

const b64urlToBytes = (s) => {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    return Uint8Array.from(atob(s), c => c.charCodeAt(0));
};
const bytesToB64url = (b) => btoa(String.fromCharCode(...new Uint8Array(b)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const strToB64url = (s) => bytesToB64url(new TextEncoder().encode(s));
const decodeJson = (part) => JSON.parse(new TextDecoder().decode(b64urlToBytes(part)));

async function getJwks() {
    if (jwksCache.keys && Date.now() < jwksCache.exp) return jwksCache.keys;
    const res = await fetch(JWKS_URL);
    const maxAge = Number((res.headers.get('cache-control') || '').match(/max-age=(\d+)/)?.[1] || 3600);
    jwksCache = { keys: (await res.json()).keys, exp: Date.now() + maxAge * 1000 };
    return jwksCache.keys;
}

async function verifyIdToken(idToken, projectId) {
    const parts = idToken.split('.');
    if (parts.length !== 3) throw new Error('formato token');
    const header = decodeJson(parts[0]);
    const payload = decodeJson(parts[1]);
    if (header.alg !== 'RS256') throw new Error('alg');

    const jwk = (await getJwks()).find(k => k.kid === header.kid);
    if (!jwk) throw new Error('kid');
    const key = await crypto.subtle.importKey('jwk', jwk,
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key,
        b64urlToBytes(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1]));
    if (!ok) throw new Error('firma');

    const now = Math.floor(Date.now() / 1000);
    if (payload.aud !== projectId) throw new Error('aud');
    if (payload.iss !== 'https://securetoken.google.com/' + projectId) throw new Error('iss');
    if (!(payload.exp > now) || !(payload.iat <= now + 60)) throw new Error('scaduto');
    if (!payload.sub) throw new Error('sub');
    return payload;
}

async function createCustomToken(uid, clientEmail, privateKeyPem) {
    const pem = privateKeyPem.replace(/\\n/g, '\n')
        .replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    const key = await crypto.subtle.importKey('pkcs8', b64urlToBytes(pem),
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
    const now = Math.floor(Date.now() / 1000);
    const unsigned = strToB64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' })) + '.' +
        strToB64url(JSON.stringify({
            iss: clientEmail, sub: clientEmail, aud: CUSTOM_TOKEN_AUD,
            iat: now, exp: now + 300, uid  // valido 5 minuti: serve solo al passaggio
        }));
    const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(unsigned));
    return unsigned + '.' + bytesToB64url(sig);
}

function corsHeaders(origin, env) {
    let allowed = false;
    try {
        const u = new URL(origin);
        allowed = (u.protocol === 'https:' &&
                   (u.hostname === env.ALLOWED_ROOT || u.hostname.endsWith('.' + env.ALLOWED_ROOT)))
               || ['localhost', '127.0.0.1'].includes(u.hostname); // sviluppo locale
    } catch (e) {}
    return allowed ? {
        'Access-Control-Allow-Origin': origin,
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Authorization, Content-Type',
        'Access-Control-Max-Age': '86400',
        'Vary': 'Origin'
    } : {};
}

// Valori fissi: funzionano anche se il Worker è pubblicato dalla dashboard senza variabili
const DEFAULTS = {
    FIREBASE_PROJECT_ID: 'myauraid-f03c6',
    ALLOWED_ROOT: 'aurastudioitalia.it'
};

export default {
    async fetch(request, rawEnv) {
        const env = { ...rawEnv,
            FIREBASE_PROJECT_ID: (rawEnv.FIREBASE_PROJECT_ID || DEFAULTS.FIREBASE_PROJECT_ID).trim(),
            ALLOWED_ROOT: (rawEnv.ALLOWED_ROOT || DEFAULTS.ALLOWED_ROOT).trim()
        };
        if (!env.FIREBASE_CLIENT_EMAIL || !env.FIREBASE_PRIVATE_KEY) {
            console.error('Segreti FIREBASE_CLIENT_EMAIL / FIREBASE_PRIVATE_KEY mancanti');
        }
        const cors = corsHeaders(request.headers.get('Origin') || '', env);
        const json = (body, status = 200) => new Response(JSON.stringify(body), {
            status, headers: { 'Content-Type': 'application/json', ...cors }
        });

        if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
        if (new URL(request.url).pathname !== '/handoff' || request.method !== 'POST') {
            return json({ error: 'not-found' }, 404);
        }

        const idToken = (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
        let claims;
        try {
            claims = await verifyIdToken(idToken, env.FIREBASE_PROJECT_ID);
        } catch (e) {
            return json({ error: 'unauthenticated' }, 401);
        }
        if (!claims.email_verified) return json({ error: 'email-not-verified' }, 403);

        try {
            const token = await createCustomToken(claims.sub, env.FIREBASE_CLIENT_EMAIL, env.FIREBASE_PRIVATE_KEY);
            return json({ token });
        } catch (e) {
            console.error('createCustomToken', e);
            return json({ error: 'internal' }, 500);
        }
    }
};
