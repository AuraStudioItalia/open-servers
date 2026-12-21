// ============================================================
// AuraVerse API — Cloudflare Worker
// Secret: FIREBASE_CLIENT_EMAIL, FIREBASE_PRIVATE_KEY
// Secret opzionale: ADMIN_UIDS (uid separati da virgola, per /admin/* e per eliminare post altrui)
// ============================================================

const PROJECT_ID = "myauraid-f03c6";
const DB_PATH = `projects/${PROJECT_ID}/databases/(default)/documents`;
const API_BASE = `https://firestore.googleapis.com/v1/${DB_PATH}`;
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const SECURETOKEN_JWKS_URL =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

const ALLOWED_ORIGINS = [
  "https://aurastudioitalia.it",
  "https://www.aurastudioitalia.it",
  "https://verse.aurastudioitalia.it",
  "http://127.0.0.1:5500", // solo test locali: rimuovere in produzione
];

const MAX_TEXT = 500;
const MAX_URL = 2048;
const MAX_REPLY_DEPTH = 20;
const POLL_MIN_OPTIONS = 2;
const POLL_MAX_OPTIONS = 4;
const POLL_MAX_OPTION_TEXT = 50;
const POLL_DAYS = [1, 3, 7];
const DAY_MS = 24 * 60 * 60 * 1000;
const ID = "([A-Za-z0-9_-]{1,128})";
const ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

const R = {
  me: /^\/me$/,
  posts: /^\/verse$/,
  post: new RegExp(`^/verse/${ID}$`),
  like: new RegExp(`^/verse/${ID}/like$`),
  repost: new RegExp(`^/verse/${ID}/repost$`),
  quote: new RegExp(`^/verse/${ID}/quote$`),
  view: new RegExp(`^/verse/${ID}/view$`),
  vote: new RegExp(`^/verse/${ID}/vote$`),
  comments: new RegExp(`^/verse/${ID}/comments$`),
  comment: new RegExp(`^/verse/${ID}/comments/${ID}$`),
  replies: new RegExp(`^/verse/${ID}/comments/${ID}/replies$`),
  reply: new RegExp(`^/verse/${ID}/comments/${ID}/replies/${ID}$`),
  follow: new RegExp(`^/users/${ID}/follow$`),
  adminPost: new RegExp(`^/admin/recount/${ID}$`),
  adminUser: new RegExp(`^/admin/recount-user/${ID}$`),
};

// ============================================================
// Base64url
// ============================================================

function b64urlEncode(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecodeToBytes(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  const bin = atob(str);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function b64urlDecodeToString(str) {
  return new TextDecoder().decode(b64urlDecodeToBytes(str));
}

// ============================================================
// Errori
// ============================================================

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// ============================================================
// Verifica ID token Firebase
// ============================================================

let jwksCache = { keys: null, expires: 0 };

async function getSecureTokenKeys() {
  if (jwksCache.keys && Date.now() < jwksCache.expires) return jwksCache.keys;
  const res = await fetch(SECURETOKEN_JWKS_URL);
  if (!res.ok) throw new Error("Impossibile scaricare le chiavi Firebase");
  const data = await res.json();
  const maxAge = /max-age=(\d+)/.exec(res.headers.get("cache-control") || "");
  const ttl = maxAge ? parseInt(maxAge[1], 10) * 1000 : 3600_000;
  jwksCache = { keys: data.keys, expires: Date.now() + ttl };
  return data.keys;
}

async function verifyFirebaseIdToken(idToken) {
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new Error("Token malformato");
  const [headerB64, payloadB64, sigB64] = parts;

  const header = JSON.parse(b64urlDecodeToString(headerB64));
  if (header.alg !== "RS256") throw new Error("Algoritmo non valido");

  const payload = JSON.parse(b64urlDecodeToString(payloadB64));
  const now = Math.floor(Date.now() / 1000);

  if (payload.aud !== PROJECT_ID) throw new Error("aud non valido");
  if (payload.iss !== `https://securetoken.google.com/${PROJECT_ID}`) throw new Error("iss non valido");
  if (!payload.sub || typeof payload.sub !== "string") throw new Error("sub mancante");
  if (typeof payload.exp !== "number" || payload.exp <= now) throw new Error("Token scaduto");
  if (typeof payload.iat !== "number" || payload.iat > now + 300) throw new Error("iat non valido");

  const keys = await getSecureTokenKeys();
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) throw new Error("kid sconosciuto");

  const cryptoKey = await crypto.subtle.importKey(
    "jwk",
    { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );

  const signedData = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const signature = b64urlDecodeToBytes(sigB64);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", cryptoKey, signature, signedData);
  if (!ok) throw new Error("Firma non valida");

  return payload;
}

async function requireUser(request) {
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) throw new HttpError(401, "Token mancante");
  try {
    const payload = await verifyFirebaseIdToken(auth.slice(7));
    return payload.sub;
  } catch (e) {
    throw new HttpError(401, "Token non valido");
  }
}

function adminList(env) {
  return (env.ADMIN_UIDS || "").split(",").map((s) => s.trim()).filter(Boolean);
}

async function requireAdmin(request, env) {
  const uid = await requireUser(request);
  if (!adminList(env).includes(uid)) throw new HttpError(403, "Non autorizzato");
  return uid;
}

// ============================================================
// Access token Google (service account)
// ============================================================

let accessTokenCache = { token: null, expires: 0 };

function pemToArrayBuffer(pem) {
  const clean = pem
    .replace(/-----BEGIN PRIVATE KEY-----/, "")
    .replace(/-----END PRIVATE KEY-----/, "")
    .replace(/\s+/g, "");
  const bin = atob(clean);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

async function getGoogleAccessToken(env) {
  if (accessTokenCache.token && Date.now() < accessTokenCache.expires) {
    return accessTokenCache.token;
  }

  const clientEmail = env.FIREBASE_CLIENT_EMAIL;
  const privateKey = (env.FIREBASE_PRIVATE_KEY || "").replace(/\\n/g, "\n");
  if (!clientEmail || !privateKey) {
    throw new Error("Mancano i secret FIREBASE_CLIENT_EMAIL o FIREBASE_PRIVATE_KEY");
  }

  const now = Math.floor(Date.now() / 1000);
  const header = b64urlEncode(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const claims = b64urlEncode(
    new TextEncoder().encode(
      JSON.stringify({
        iss: clientEmail,
        scope: "https://www.googleapis.com/auth/datastore",
        aud: GOOGLE_TOKEN_URL,
        iat: now,
        exp: now + 3600,
      })
    )
  );

  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(privateKey),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(`${header}.${claims}`)
  );
  const jwt = `${header}.${claims}.${b64urlEncode(new Uint8Array(sig))}`;

  const res = await fetch(GOOGLE_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: jwt,
    }),
  });
  if (!res.ok) throw new Error("Scambio token Google fallito: " + res.status);

  const data = await res.json();
  accessTokenCache = {
    token: data.access_token,
    expires: Date.now() + (data.expires_in - 600) * 1000,
  };
  return data.access_token;
}

// ============================================================
// Conversione valori Firestore <-> JS
// ============================================================

function fromFirestoreValue(v) {
  if ("stringValue" in v) return v.stringValue;
  if ("integerValue" in v) return Number(v.integerValue);
  if ("doubleValue" in v) return v.doubleValue;
  if ("booleanValue" in v) return v.booleanValue;
  if ("timestampValue" in v) return v.timestampValue;
  if ("nullValue" in v) return null;
  if ("arrayValue" in v) return (v.arrayValue.values || []).map(fromFirestoreValue);
  if ("mapValue" in v) {
    const out = {};
    for (const [k, val] of Object.entries(v.mapValue.fields || {})) out[k] = fromFirestoreValue(val);
    return out;
  }
  return null;
}

function toFirestoreValue(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === "string") return { stringValue: v };
  if (typeof v === "boolean") return { booleanValue: v };
  if (typeof v === "number") {
    return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  }
  if (v instanceof Date) return { timestampValue: v.toISOString() };
  if (Array.isArray(v)) return { arrayValue: { values: v.map(toFirestoreValue) } };
  if (typeof v === "object") return { mapValue: { fields: toFields(v) } };
  throw new Error("Tipo non supportato");
}

function toFields(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) out[k] = toFirestoreValue(v);
  return out;
}

// ============================================================
// Lettura Firestore
// ============================================================

// Restituisce l'oggetto del documento, oppure null se non esiste
async function firestoreGet(env, path, fieldMask) {
  const token = await getGoogleAccessToken(env);
  const mask = fieldMask ? "?" + fieldMask.map((f) => `mask.fieldPaths=${f}`).join("&") : "";
  const res = await fetch(`${API_BASE}/${path}${mask}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`Lettura Firestore fallita: ${res.status}`);
  const doc = await res.json();
  const out = {};
  for (const [k, v] of Object.entries(doc.fields || {})) out[k] = fromFirestoreValue(v);
  return out;
}

// Lista documenti grezzi di una collezione (paginata)
async function listDocs(env, collectionPath) {
  const token = await getGoogleAccessToken(env);
  const out = [];
  let pageToken = "";
  do {
    const q = `pageSize=300${pageToken ? "&pageToken=" + encodeURIComponent(pageToken) : ""}`;
    const res = await fetch(`${API_BASE}/${collectionPath}?${q}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (res.status === 404) return out;
    if (!res.ok) throw new Error("Lista fallita: " + res.status);
    const data = await res.json();
    out.push(...(data.documents || []));
    pageToken = data.nextPageToken || "";
  } while (pageToken);
  return out;
}

// Username dell'utente secondo /nicknames, che è l'unica fonte affidabile:
// users.username è modificabile liberamente dal client
async function usernameOf(env, uid) {
  const token = await getGoogleAccessToken(env);
  const res = await fetch(`${API_BASE}:runQuery`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId: "nicknames" }],
        where: { fieldFilter: { field: { fieldPath: "uid" }, op: "EQUAL", value: { stringValue: uid } } },
        limit: 1,
      },
    }),
  });
  if (!res.ok) throw new Error("Lettura username fallita: " + res.status);
  const rows = await res.json();
  const doc = rows.find((r) => r.document)?.document;
  return doc ? idOf(doc.name) : "";
}

// Lettura dentro una transazione (ottiene il lock sul documento)
async function txGetDoc(env, transaction, path) {
  const token = await getGoogleAccessToken(env);
  const res = await fetch(`${API_BASE}:batchGet`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ documents: [`${DB_PATH}/${path}`], transaction }),
  });
  if (!res.ok) throw new Error("batchGet fallito: " + res.status);
  const [entry] = await res.json();
  if (!entry || entry.missing) return null;
  const fields = {};
  for (const [k, v] of Object.entries(entry.found.fields || {})) fields[k] = fromFirestoreValue(v);
  return fields;
}

// ============================================================
// Transazioni e scritture
// ============================================================

async function runTransaction(env, fn) {
  const token = await getGoogleAccessToken(env);
  const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };

  const beginRes = await fetch(`${API_BASE}:beginTransaction`, {
    method: "POST",
    headers,
    body: JSON.stringify({ options: { readWrite: {} } }),
  });
  if (!beginRes.ok) throw new Error("beginTransaction fallito: " + beginRes.status);
  const { transaction } = await beginRes.json();

  let committed = false;
  try {
    const { writes, result } = await fn(transaction);
    if (!writes || writes.length === 0) return result;

    const commitRes = await fetch(`${API_BASE}:commit`, {
      method: "POST",
      headers,
      body: JSON.stringify({ writes, transaction }),
    });
    if (!commitRes.ok) {
      const body = await commitRes.text();
      throw new Error("commit fallito: " + commitRes.status + " " + body);
    }
    committed = true;
    return result;
  } finally {
    // Se non si è arrivati al commit (nessuna scrittura o errore), chiude la transazione
    // per non lasciare lock aperti sui documenti letti.
    if (!committed) {
      try {
        await fetch(`${API_BASE}:rollback`, {
          method: "POST",
          headers,
          body: JSON.stringify({ transaction }),
        });
      } catch {
        // ignora: la transazione scade comunque da sola
      }
    }
  }
}

// Ritenta solo i conflitti (409 / ABORTED): la transazione rilegge lo stato ogni volta
async function withRetry(fn, attempts = 4) {
  let lastErr;
  for (let i = 0; i < attempts; i++) {
    try {
      return await fn();
    } catch (e) {
      lastErr = e;
      const msg = String(e.message || "");
      const retryable = msg.includes("409") || msg.includes("ABORTED") || msg.includes("contention");
      if (!retryable || i === attempts - 1) throw e;
      const base = 50 * Math.pow(2, i);
      await new Promise((r) => setTimeout(r, base + Math.random() * base));
    }
  }
  throw lastErr;
}

// Scrittura non transazionale (per i ricalcoli e le eliminazioni a cascata)
async function commitWrites(env, writes) {
  const token = await getGoogleAccessToken(env);
  for (let i = 0; i < writes.length; i += 400) {
    const res = await fetch(`${API_BASE}:commit`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ writes: writes.slice(i, i + 400) }),
    });
    if (!res.ok) throw new Error("commit fallito: " + res.status + " " + (await res.text()));
  }
}

const docName = (path) => `${DB_PATH}/${path}`;

// Creazione: fallisce se il documento esiste già. serverTime = campi con timestamp del server
function createWrite(path, fields, serverTime = []) {
  const w = {
    update: { name: docName(path), fields: toFields(fields) },
    currentDocument: { exists: false },
  };
  if (serverTime.length) {
    w.updateTransforms = serverTime.map((f) => ({ fieldPath: f, setToServerValue: "REQUEST_TIME" }));
  }
  return w;
}

// Aggiornamento parziale: tocca solo i campi in mask
function updateWrite(path, fields, mask) {
  return {
    update: { name: docName(path), fields: toFields(fields) },
    updateMask: { fieldPaths: mask },
    currentDocument: { exists: true },
  };
}

function deleteWrite(path) {
  return { delete: docName(path), currentDocument: { exists: true } };
}

// Incrementi atomici. Chiavi: percorsi di campo, es. "poll.tally.`0`"
// (i segmenti numerici vanno tra backtick, vedi tallyPath)
function incrementWrite(path, increments) {
  return {
    transform: {
      document: docName(path),
      fieldTransforms: Object.entries(increments).map(([fieldPath, delta]) => ({
        fieldPath,
        increment: { integerValue: String(delta) },
      })),
    },
    currentDocument: { exists: true },
  };
}

// ============================================================
// Utilità
// ============================================================

function newId() {
  return crypto.randomUUID().replace(/-/g, "");
}

function idOf(fullName) {
  return String(fullName).split("/").pop();
}

function cleanText(v, allowEmpty = false) {
  if (typeof v !== "string") throw new HttpError(400, "Testo non valido");
  const t = v.trim();
  if (!t && !allowEmpty) throw new HttpError(400, "Testo vuoto");
  if (t.length > MAX_TEXT) throw new HttpError(400, `Massimo ${MAX_TEXT} caratteri`);
  return t;
}

// URL di un media: solo https e senza caratteri che possano uscire da un attributo
// HTML o da una stringa JS (le pagine lo inseriscono in un onclick)
function cleanMediaUrl(v, hostOk) {
  if (v === null || v === undefined || v === "") return null;
  if (typeof v !== "string" || v.length > MAX_URL || /[\s'"<>\\`]/.test(v)) {
    throw new HttpError(400, "URL non valido");
  }
  let url;
  try {
    url = new URL(v);
  } catch {
    throw new HttpError(400, "URL non valido");
  }
  if (url.protocol !== "https:" || url.username || url.password || !hostOk(url.hostname)) {
    throw new HttpError(400, "URL non valido");
  }
  return v;
}

const isPostImageHost = (h) => h === "verse-images-api.aurastudioitalia.it";
const isGiphyHost = (h) => h === "giphy.com" || h.endsWith(".giphy.com");

// Sondaggio: dal client arrivano solo opzioni e durata, il resto lo decide il server
function cleanPoll(poll) {
  if (poll === null || poll === undefined) return null;
  if (typeof poll !== "object" || !Array.isArray(poll.options)) throw new HttpError(400, "Sondaggio non valido");
  if (poll.options.length < POLL_MIN_OPTIONS || poll.options.length > POLL_MAX_OPTIONS) {
    throw new HttpError(400, `Il sondaggio deve avere da ${POLL_MIN_OPTIONS} a ${POLL_MAX_OPTIONS} opzioni`);
  }
  const options = poll.options.map((o) => {
    const t = typeof o === "string" ? o.trim() : "";
    if (!t || t.length > POLL_MAX_OPTION_TEXT) throw new HttpError(400, "Opzione del sondaggio non valida");
    return t;
  });
  if (!POLL_DAYS.includes(poll.days)) throw new HttpError(400, "Durata del sondaggio non valida");
  return { options, tally: {}, totalVotes: 0, expires: new Date(Date.now() + poll.days * DAY_MS) };
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}

// Dati pubblici dell'autore, letti dal server (mai dal client)
async function authorProfile(env, uid) {
  const [profile, username] = await Promise.all([
    firestoreGet(env, `users/${uid}`, ["nome", "cognome", "profileImage", "verified"]),
    usernameOf(env, uid),
  ]);
  const p = profile || {};
  const name = `${p.nome || ""} ${p.cognome || ""}`.trim() || "Utente Aura";
  return {
    authorName: name,
    username,
    authorAvatar: p.profileImage || "",
    authorVerified: p.verified === true,
  };
}

// Notifica creata dal server
function notifWrite(author, to, from, type, postId = "") {
  return createWrite(`notifications/${newId()}`, {
    to,
    from,
    fromName: author.authorName,
    fromAvatar: author.authorAvatar,
    type,
    post: postId,
  }, ["ts"]);
}

// ============================================================
// Like e repost (stessa logica, parametrizzata)
// ============================================================

const REACTIONS = {
  likes: { flag: "liked", counter: "likesCount", notify: "like" },
  reposts: { flag: "reposted", counter: "repostsCount", notify: null },
};

async function setReaction(env, uid, postId, kind, on) {
  const cfg = REACTIONS[kind];
  const postPath = `verse/${postId}`;
  const subPath = `${postPath}/${kind}/${uid}`;
  const author = on ? await authorProfile(env, uid) : null;

  return withRetry(() =>
    runTransaction(env, async (tx) => {
      const post = await txGetDoc(env, tx, postPath);
      if (!post) throw new HttpError(404, "Post non trovato");
      const existing = await txGetDoc(env, tx, subPath);
      const count = Number(post[cfg.counter] || 0);

      if (on === (existing !== null)) {
        return { writes: [], result: { [cfg.flag]: on, changed: false, [cfg.counter]: count } };
      }

      const delta = on ? 1 : -1;
      const writes = [
        on ? createWrite(subPath, { uid }, ["ts"]) : deleteWrite(subPath),
        incrementWrite(postPath, { [cfg.counter]: delta }),
      ];

      if (on && cfg.notify && post.proprietario !== uid) {
        writes.push(notifWrite(author, post.proprietario, uid, cfg.notify, postId));
      }

      return {
        writes,
        result: { [cfg.flag]: on, changed: true, [cfg.counter]: Math.max(0, count + delta) },
      };
    })
  );
}

// ============================================================
// Nuovo post. Autore, contatori e data li decide sempre il server.
// Le citazioni passano da /verse/{id}/quote, che aggiorna anche l'originale.
// ============================================================

async function createPost(env, uid, body) {
  if (!body || typeof body !== "object") throw new HttpError(400, "Richiesta non valida");
  const text = cleanText(body.contenuto ?? "", true);
  const gifUrl = cleanMediaUrl(body.gifUrl, isGiphyHost);
  const postImage = cleanMediaUrl(body.postImage, isPostImageHost);
  const poll = cleanPoll(body.poll);
  if (!text && !gifUrl && !postImage && !poll) throw new HttpError(400, "Post vuoto");

  const author = await authorProfile(env, uid);
  const id = newId();
  const post = {
    ...author,
    proprietario: uid,
    contenuto: text,
    likesCount: 0,
    commentsCount: 0,
    repostsCount: 0,
    views: 0,
    pinned: false,
    ...(gifUrl && { gifUrl }),
    ...(postImage && { postImage }),
    ...(poll && { poll }),
  };

  await commitWrites(env, [createWrite(`verse/${id}`, post, ["timestamp"])]);
  return { id };
}

// ============================================================
// Quote (nuovo post citato)
// ============================================================

async function createQuote(env, uid, postId, body) {
  const text = cleanText(body.contenuto ?? "", true);
  const author = await authorProfile(env, uid);
  const id = newId();
  const postPath = `verse/${postId}`;

  return withRetry(() =>
    runTransaction(env, async (tx) => {
      const original = await txGetDoc(env, tx, postPath);
      if (!original) throw new HttpError(404, "Post non trovato");
      return {
        writes: [
          createWrite(`verse/${id}`, {
            ...author,
            proprietario: uid,
            contenuto: text,
            likesCount: 0,
            commentsCount: 0,
            repostsCount: 0,
            views: 0,
            pinned: false,
            quoteOf: postId,
          }, ["timestamp"]),
          incrementWrite(postPath, { repostsCount: 1 }),
        ],
        result: { id, repostsCount: Number(original.repostsCount || 0) + 1 },
      };
    })
  );
}

// ============================================================
// Eliminazione post (proprietario o admin), con pulizia a cascata
// ============================================================

async function deletePost(env, uid, postId, isAdmin) {
  const postPath = `verse/${postId}`;
  const post = await firestoreGet(env, postPath);
  if (!post) throw new HttpError(404, "Post non trovato");
  if (post.proprietario !== uid && !isAdmin) throw new HttpError(403, "Non autorizzato");

  const [likes, reposts, votes, seen, comments] = await Promise.all([
    listDocs(env, `${postPath}/likes`),
    listDocs(env, `${postPath}/reposts`),
    listDocs(env, `${postPath}/voti`),
    listDocs(env, `${postPath}/viste`),
    listDocs(env, `${postPath}/commenti`),
  ]);

  const repliesPerComment = await Promise.all(
    comments.map((c) => listDocs(env, `${postPath}/commenti/${idOf(c.name)}/risposte`))
  );

  // Cancellazioni "morbide" (senza precondizione): i documenti potrebbero sparire nel frattempo
  const writes = [];
  for (const d of [...likes, ...reposts, ...votes, ...seen]) writes.push({ delete: d.name });
  for (const replies of repliesPerComment) for (const d of replies) writes.push({ delete: d.name });
  for (const d of comments) writes.push({ delete: d.name });

  // Se era una citazione, il post originale perde un repost
  if (typeof post.quoteOf === "string" && ID_RE.test(post.quoteOf)) {
    const origPath = `verse/${post.quoteOf}`;
    const orig = await firestoreGet(env, origPath, ["repostsCount"]);
    if (orig && Number(orig.repostsCount || 0) > 0) {
      writes.push(incrementWrite(origPath, { repostsCount: -1 }));
    }
  }

  // Il post per ultimo: se qualcosa fallisce prima, l'eliminazione si può ritentare
  writes.push({ delete: docName(postPath) });
  await commitWrites(env, writes);

  return { deleted: true };
}

// ============================================================
// Commenti e risposte
// ============================================================

async function createComment(env, uid, postId, body) {
  const text = cleanText(body.contenuto);
  const author = await authorProfile(env, uid);
  const id = newId();
  const postPath = `verse/${postId}`;
  const commentPath = `${postPath}/commenti/${id}`;

  return withRetry(() =>
    runTransaction(env, async (tx) => {
      const post = await txGetDoc(env, tx, postPath);
      if (!post) throw new HttpError(404, "Post non trovato");
      const writes = [
        createWrite(commentPath, { ...author, uid, contenuto: text }, ["timestamp"]),
        incrementWrite(postPath, { commentsCount: 1 }),
      ];
      if (post.proprietario !== uid) {
        writes.push(notifWrite(author, post.proprietario, uid, "comment", postId));
      }
      return {
        writes,
        result: { id, commentsCount: Number(post.commentsCount || 0) + 1 },
      };
    })
  );
}

async function deleteComment(env, uid, postId, commentId) {
  const postPath = `verse/${postId}`;
  const commentPath = `${postPath}/commenti/${commentId}`;

  const result = await withRetry(() =>
    runTransaction(env, async (tx) => {
      const post = await txGetDoc(env, tx, postPath);
      if (!post) throw new HttpError(404, "Post non trovato");
      const comment = await txGetDoc(env, tx, commentPath);
      if (!comment) throw new HttpError(404, "Commento non trovato");
      if (comment.uid !== uid && post.proprietario !== uid) {
        throw new HttpError(403, "Non autorizzato");
      }
      return {
        writes: [deleteWrite(commentPath), incrementWrite(postPath, { commentsCount: -1 })],
        result: { deleted: true, commentsCount: Math.max(0, Number(post.commentsCount || 0) - 1) },
      };
    })
  );

  // Pulizia delle risposte rimaste orfane (best effort)
  try {
    const replies = await listDocs(env, `${commentPath}/risposte`);
    if (replies.length) await commitWrites(env, replies.map((d) => ({ delete: d.name })));
  } catch (e) {
    console.error("Pulizia risposte fallita", e);
  }

  return result;
}

// Le risposte stanno tutte in commenti/{id}/risposte. L'annidamento è in "path": gli id
// delle risposte antenate, dalla più lontana al genitore diretto (vuoto = risponde al commento).
// Così il ramo resta ricostruibile anche se una risposta intermedia viene eliminata.
async function createReply(env, uid, postId, commentId, body) {
  const text = cleanText(body.contenuto);
  const parentId = body.parentId ?? null;
  if (parentId !== null && (typeof parentId !== "string" || !ID_RE.test(parentId))) {
    throw new HttpError(400, "Risposta non valida");
  }
  const author = await authorProfile(env, uid);
  const id = newId();
  const commentPath = `verse/${postId}/commenti/${commentId}`;
  const replyPath = `${commentPath}/risposte/${id}`;

  return withRetry(() =>
    runTransaction(env, async (tx) => {
      const comment = await txGetDoc(env, tx, commentPath);
      if (!comment) throw new HttpError(404, "Commento non trovato");
      let target = comment;
      let path = [];
      if (parentId !== null) {
        target = await txGetDoc(env, tx, `${commentPath}/risposte/${parentId}`);
        if (!target) throw new HttpError(404, "Risposta non trovata");
        const above = Array.isArray(target.path) ? target.path : [];
        // Oltre la profondità massima si resta allo stesso livello della risposta citata
        path = above.length < MAX_REPLY_DEPTH ? [...above, parentId] : above;
      }
      const writes = [createWrite(replyPath, { ...author, uid, contenuto: text, path }, ["timestamp"])];
      if (target.uid && target.uid !== uid) {
        writes.push(notifWrite(author, target.uid, uid, "reply", postId));
      }
      return { writes, result: { id, path } };
    })
  );
}

async function deleteReply(env, uid, postId, commentId, replyId) {
  const postPath = `verse/${postId}`;
  const replyPath = `${postPath}/commenti/${commentId}/risposte/${replyId}`;

  return withRetry(() =>
    runTransaction(env, async (tx) => {
      const post = await txGetDoc(env, tx, postPath);
      if (!post) throw new HttpError(404, "Post non trovato");
      const reply = await txGetDoc(env, tx, replyPath);
      if (!reply) throw new HttpError(404, "Risposta non trovata");
      if (reply.uid !== uid && post.proprietario !== uid) throw new HttpError(403, "Non autorizzato");
      return { writes: [deleteWrite(replyPath)], result: { deleted: true } };
    })
  );
}

// ============================================================
// Visualizzazioni (una per utente al giorno, non per il proprietario)
// ============================================================

async function countView(env, uid, postId) {
  const postPath = `verse/${postId}`;
  const day = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const seenPath = `${postPath}/viste/${uid}_${day}`;

  return withRetry(() =>
    runTransaction(env, async (tx) => {
      const post = await txGetDoc(env, tx, postPath);
      if (!post) throw new HttpError(404, "Post non trovato");
      const views = Number(post.views || 0);
      if (post.proprietario === uid) return { writes: [], result: { counted: false, views } };
      const seen = await txGetDoc(env, tx, seenPath);
      if (seen !== null) return { writes: [], result: { counted: false, views } };
      return {
        writes: [createWrite(seenPath, { uid, day }), incrementWrite(postPath, { views: 1 })],
        result: { counted: true, views: views + 1 },
      };
    })
  );
}

// ============================================================
// Follow
// ============================================================

async function setFollow(env, uid, target, on) {
  if (target === uid) throw new HttpError(400, "Non puoi seguire te stesso");
  const targetPath = `users/${target}`;
  const followerPath = `${targetPath}/followers/${uid}`;
  const followingPath = `users/${uid}/verse/${target}`;
  const blockedPath = `${targetPath}/blocked/${uid}`;
  const author = on ? await authorProfile(env, uid) : null;

  return withRetry(() =>
    runTransaction(env, async (tx) => {
      const targetDoc = await txGetDoc(env, tx, targetPath);
      if (!targetDoc) throw new HttpError(404, "Utente non trovato");
      const follower = await txGetDoc(env, tx, followerPath);
      const following = await txGetDoc(env, tx, followingPath);
      const isFollowing = follower !== null;
      const count = Number(targetDoc.followerCount || 0);

      if (on === isFollowing) {
        return { writes: [], result: { following: isFollowing, changed: false, followerCount: count } };
      }

      if (on) {
        const blocked = await txGetDoc(env, tx, blockedPath);
        if (blocked !== null) throw new HttpError(403, "Impossibile seguire questo utente");
        const writes = [
          createWrite(followerPath, { uid }, ["since"]),
          incrementWrite(targetPath, { followerCount: 1 }),
          notifWrite(author, target, uid, "follow", ""),
        ];
        if (following === null) writes.push(createWrite(followingPath, { type: "follow" }, ["since"]));
        return { writes, result: { following: true, changed: true, followerCount: count + 1 } };
      }

      const writes = [deleteWrite(followerPath), incrementWrite(targetPath, { followerCount: -1 })];
      if (following !== null) writes.push(deleteWrite(followingPath));
      return { writes, result: { following: false, changed: true, followerCount: Math.max(0, count - 1) } };
    })
  );
}

// ============================================================
// Sondaggi: voti in verse/{id}/voti/{uid}, conteggi in poll.tally
// ============================================================

// Le chiavi numeriche di una mappa vanno messe tra backtick nei percorsi di campo
// di Firestore ("poll.tally.0" è invalido, "poll.tally.`0`" è corretto).
const tallyPath = (i) => `poll.tally.\`${i}\``;

// Scadenza del sondaggio in millisecondi (Infinity se assente o non interpretabile)
function pollExpiryMs(expires) {
  if (expires === null || expires === undefined) return Infinity;
  if (typeof expires === "number") return expires < 1e12 ? expires * 1000 : expires;
  const t = Date.parse(expires);
  return Number.isNaN(t) ? Infinity : t;
}

// Accetta la scelta come numero o come stringa numerica
function parseChoice(body) {
  const raw = body.scelta ?? body.choice ?? body.option ?? body.index;
  if (typeof raw === "string" && raw.trim() !== "") return Number(raw);
  return raw;
}

async function setVote(env, uid, postId, scelta) {
  if (!Number.isInteger(scelta)) throw new HttpError(400, "Opzione non valida");
  const postPath = `verse/${postId}`;
  const votePath = `${postPath}/voti/${uid}`;

  return withRetry(() =>
    runTransaction(env, async (tx) => {
      const post = await txGetDoc(env, tx, postPath);
      if (!post) throw new HttpError(404, "Post non trovato");
      const poll = post.poll;
      if (!poll || !Array.isArray(poll.options)) throw new HttpError(400, "Nessun sondaggio");
      if (post.proprietario === uid) throw new HttpError(403, "Non puoi votare nel tuo sondaggio");
      if (pollExpiryMs(poll.expires) <= Date.now()) throw new HttpError(400, "Sondaggio chiuso");
      if (scelta < 0 || scelta >= poll.options.length) throw new HttpError(400, "Opzione non valida");

      const existing = await txGetDoc(env, tx, votePath);
      if (existing && existing.scelta === scelta) {
        return { writes: [], result: { voted: scelta, changed: false } };
      }

      let writes;
      if (existing) {
        const increments = { [tallyPath(scelta)]: 1 };
        if (Number.isInteger(existing.scelta)) increments[tallyPath(existing.scelta)] = -1;
        writes = [updateWrite(votePath, { scelta }, ["scelta"]), incrementWrite(postPath, increments)];
      } else {
        writes = [
          createWrite(votePath, { scelta }, ["ts"]),
          incrementWrite(postPath, {
            [tallyPath(scelta)]: 1,
            "poll.totalVotes": 1,
          }),
        ];
      }
      return { writes, result: { voted: scelta, changed: true } };
    })
  );
}

async function removeVote(env, uid, postId) {
  const postPath = `verse/${postId}`;
  const votePath = `${postPath}/voti/${uid}`;

  return withRetry(() =>
    runTransaction(env, async (tx) => {
      const post = await txGetDoc(env, tx, postPath);
      if (!post) throw new HttpError(404, "Post non trovato");
      const existing = await txGetDoc(env, tx, votePath);
      if (!existing) return { writes: [], result: { voted: null, changed: false } };

      const increments = { "poll.totalVotes": -1 };
      if (Number.isInteger(existing.scelta)) increments[tallyPath(existing.scelta)] = -1;
      return {
        writes: [deleteWrite(votePath), incrementWrite(postPath, increments)],
        result: { voted: null, changed: true },
      };
    })
  );
}

// ============================================================
// Admin: ricalcolo dei contatori (una tantum, per i dati esistenti)
// ============================================================

async function recountPost(env, postId) {
  const postPath = `verse/${postId}`;
  const post = await firestoreGet(env, postPath);
  if (!post) throw new HttpError(404, "Post non trovato");

  const [likes, reposts, comments, votes] = await Promise.all([
    listDocs(env, `${postPath}/likes`),
    listDocs(env, `${postPath}/reposts`),
    listDocs(env, `${postPath}/commenti`),
    listDocs(env, `${postPath}/voti`),
  ]);

  const writes = [];
  const tally = {};
  let total = 0;

  // Sondaggio vecchio formato: poll.votes = { uid: indice }
  const legacy = post.poll && post.poll.votes && typeof post.poll.votes === "object" ? post.poll.votes : null;

  if (legacy) {
    for (const [uid, choice] of Object.entries(legacy)) {
      const s = Number(choice);
      if (!Number.isInteger(s)) continue;
      tally[s] = (tally[s] || 0) + 1;
      total++;
      writes.push({
        update: { name: docName(`${postPath}/voti/${uid}`), fields: toFields({ scelta: s }) },
      });
    }
  } else if (post.poll) {
    for (const d of votes) {
      const s = fromFirestoreValue(d.fields?.scelta || { integerValue: "-1" });
      if (Number.isInteger(s) && s >= 0) {
        tally[s] = (tally[s] || 0) + 1;
        total++;
      }
    }
  }

  const fields = {
    likesCount: likes.length,
    repostsCount: reposts.length,
    commentsCount: comments.length,
  };
  const mask = ["likesCount", "repostsCount", "commentsCount"];

  if (post.poll) {
    fields.poll = { tally, totalVotes: total };
    mask.push("poll.tally", "poll.totalVotes");
    if (legacy) mask.push("poll.votes"); // non presente nei campi: viene rimosso
  }

  writes.push(updateWrite(postPath, fields, mask));
  await commitWrites(env, writes);

  return {
    likesCount: likes.length,
    repostsCount: reposts.length,
    commentsCount: comments.length,
    poll: post.poll ? { tally, totalVotes: total, migrated: !!legacy } : null,
  };
}

async function recountUser(env, uid) {
  const followers = await listDocs(env, `users/${uid}/followers`);
  await commitWrites(env, [updateWrite(`users/${uid}`, { followerCount: followers.length }, ["followerCount"])]);
  return { followerCount: followers.length };
}

// ============================================================
// CORS e risposte
// ============================================================

function corsHeaders(request) {
  const origin = request.headers.get("Origin");
  const h = {
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
  if (origin && ALLOWED_ORIGINS.includes(origin)) {
    h["Access-Control-Allow-Origin"] = origin;
  }
  return h;
}

function jsonWith(data, status, headers) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

// ============================================================
// Router
// ============================================================

export default {
  async fetch(request, env) {
    const cors = corsHeaders(request);
    const json = (data, status = 200) => jsonWith(data, status, cors);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }

    const url = new URL(request.url);
    const path = url.pathname;
    const m = request.method;
    let p;

    try {
      if (m === "GET" && R.me.test(path)) {
        const uid = await requireUser(request);
        const profile = await firestoreGet(env, `users/${uid}`, [
          "nome", "cognome", "username", "profileImage", "verified", "badge",
        ]);
        return json({ uid, profile });
      }

      if (m === "POST" && R.posts.test(path)) {
        const uid = await requireUser(request);
        return json(await createPost(env, uid, await readJson(request)));
      }

      if ((p = path.match(R.post)) && m === "DELETE") {
        const uid = await requireUser(request);
        return json(await deletePost(env, uid, p[1], adminList(env).includes(uid)));
      }

      if ((p = path.match(R.like)) && (m === "POST" || m === "DELETE")) {
        const uid = await requireUser(request);
        return json(await setReaction(env, uid, p[1], "likes", m === "POST"));
      }

      if ((p = path.match(R.repost)) && (m === "POST" || m === "DELETE")) {
        const uid = await requireUser(request);
        return json(await setReaction(env, uid, p[1], "reposts", m === "POST"));
      }

      if ((p = path.match(R.quote)) && m === "POST") {
        const uid = await requireUser(request);
        return json(await createQuote(env, uid, p[1], await readJson(request)));
      }

      if ((p = path.match(R.view)) && m === "POST") {
        const uid = await requireUser(request);
        return json(await countView(env, uid, p[1]));
      }

      if ((p = path.match(R.vote)) && m === "POST") {
        const uid = await requireUser(request);
        const body = await readJson(request);
        return json(await setVote(env, uid, p[1], parseChoice(body)));
      }

      if ((p = path.match(R.vote)) && m === "DELETE") {
        const uid = await requireUser(request);
        return json(await removeVote(env, uid, p[1]));
      }

      if ((p = path.match(R.comments)) && m === "POST") {
        const uid = await requireUser(request);
        return json(await createComment(env, uid, p[1], await readJson(request)));
      }

      if ((p = path.match(R.comment)) && m === "DELETE") {
        const uid = await requireUser(request);
        return json(await deleteComment(env, uid, p[1], p[2]));
      }

      if ((p = path.match(R.replies)) && m === "POST") {
        const uid = await requireUser(request);
        return json(await createReply(env, uid, p[1], p[2], await readJson(request)));
      }

      if ((p = path.match(R.reply)) && m === "DELETE") {
        const uid = await requireUser(request);
        return json(await deleteReply(env, uid, p[1], p[2], p[3]));
      }

      if ((p = path.match(R.follow)) && (m === "POST" || m === "DELETE")) {
        const uid = await requireUser(request);
        return json(await setFollow(env, uid, p[1], m === "POST"));
      }

      if ((p = path.match(R.adminPost)) && m === "POST") {
        await requireAdmin(request, env);
        return json(await recountPost(env, p[1]));
      }

      if ((p = path.match(R.adminUser)) && m === "POST") {
        await requireAdmin(request, env);
        return json(await recountUser(env, p[1]));
      }

      return json({ error: "Non trovato" }, 404);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status);
      console.error(e);
      return json({ error: "Errore interno" }, 500);
    }
  },
};