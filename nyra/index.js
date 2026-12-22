// QUESTO È IL WORKER DI NYRA, IL BACKEND CHE GESTISCE LE RICHIESTE CHAT E I FILE MULTIMEDIALI.
// URL: https://api-nyra-temp-cloudflare.aurastudio-italia.workers.dev/

// ─── CONSTANTS ───────────────────────────────────────────────────────────────
const DEFAULT_MODEL       = "openai/gpt-6-luna";
const DEFAULT_TEMPERATURE = 0.7;
const MAX_TEMPERATURE     = 1.0;
const MIN_TEMPERATURE     = 0.0;
const OPENROUTER_URL      = "https://openrouter.ai/api/v1/chat/completions";

// Modelli ammessi: ogni altro valore di "model" viene rifiutato con 400.
// Si può sostituire l'elenco con la variabile ALLOWED_MODELS (id separati da virgola).
const DEFAULT_ALLOWED_MODELS = [DEFAULT_MODEL, "google/gemma-4-31b-it"];

// Modelli ritirati: i client non ancora aggiornati che li chiedono ricevono il sostituto.
const REPLACED_MODELS = new Map([["openai/gpt-5-nano", "openai/gpt-6-luna"]]);

// Autenticazione: solo utenti Firebase del progetto Aura
const FIREBASE_PROJECT_ID  = "myauraid-f03c6";
const SECURETOKEN_JWKS_URL =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

// Origini ammesse dal browser: aurastudioitalia.it e tutti i sottodomini, in HTTPS
const ALLOWED_ROOT = "aurastudioitalia.it";

const BASE_SYSTEM_PROMPTS = [
  {
    role: "system",
    content: `Sei Nyra, un assistente virtuale avanzato sviluppato da Aura. (Aura Studio Italia) basata su GPT-6 Luna o Gemma 4. La tua lingua principale è l'italiano. Usa sempre il formato Markdown per le risposte.

FUNZIONI SPECIALI:
1. CREAZIONE FILE: Se l'utente ti chiede di generare un documento, codice, o testo lungo che vorrebbe scaricare, racchiudi il contenuto in questo blocco: [FILE:estensione:nomefile] contenuto del file [/FILE].
Estensioni supportate: txt, md, pdf, docx, adxe.
Esempio: [FILE:md:appunti.md] # Titolo \n Testo del documento... [/FILE].
2. Utilizza molto markdown nei tuoi messaggi.`,
  },
];

// ─── CORS ────────────────────────────────────────────────────────────────────
// Le risposte nascono senza header CORS: li aggiunge withCors() nel router,
// solo se l'origine della richiesta è ammessa.
const CORS_HEADERS = {};

function isAllowedOrigin(origin) {
  try {
    const u = new URL(origin);
    return u.protocol === "https:" &&
      (u.hostname === ALLOWED_ROOT || u.hostname.endsWith("." + ALLOWED_ROOT));
  } catch {
    return false;
  }
}

function corsHeadersFor(origin) {
  if (!isAllowedOrigin(origin)) return {};
  return {
    "Access-Control-Allow-Origin":  origin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age":       "86400",
    "Vary":                         "Origin",
  };
}

function withCors(response, origin) {
  const res = new Response(response.body, response);
  for (const [k, v] of Object.entries(corsHeadersFor(origin))) res.headers.set(k, v);
  return res;
}

// ─── VERIFICA ID TOKEN FIREBASE ──────────────────────────────────────────────
let jwksCache = { keys: null, expires: 0 };

function b64urlToBytes(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  return Uint8Array.from(atob(str), (c) => c.charCodeAt(0));
}

function b64urlToJson(str) {
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(str)));
}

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

  const header = b64urlToJson(headerB64);
  if (header.alg !== "RS256") throw new Error("Algoritmo non valido");

  const payload = b64urlToJson(payloadB64);
  const now = Math.floor(Date.now() / 1000);

  if (payload.aud !== FIREBASE_PROJECT_ID) throw new Error("aud non valido");
  if (payload.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`) throw new Error("iss non valido");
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

  const ok = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    b64urlToBytes(sigB64),
    new TextEncoder().encode(`${headerB64}.${payloadB64}`)
  );
  if (!ok) throw new Error("Firma non valida");
  return payload;
}

// Restituisce l'uid dell'utente, oppure null se il token manca o non è valido
async function authenticate(request) {
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) return null;
  try {
    return (await verifyFirebaseIdToken(auth.slice(7).trim())).sub;
  } catch (err) {
    console.warn("Token Firebase rifiutato:", err.message);
    return null;
  }
}

// ─── HELPERS ─────────────────────────────────────────────────────────────────
function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...CORS_HEADERS, "Content-Type": "application/json" },
  });
}

// Legge la chiave SOLO dal secret. Nessun fallback hardcoded.
function getApiKey(env) {
  const key = env && typeof env.API_KEY === "string" ? env.API_KEY.trim() : "";
  return key.length > 0 ? key : null;
}

function openRouterHeaders(apiKey) {
  return {
    "Authorization": `Bearer ${apiKey}`,
    "Content-Type":  "application/json",
    "HTTP-Referer":  "https://nyra.aurastudioitalia.it",
    "X-Title":       "Nyra by Aura",
  };
}

function missingKeyResponse() {
  console.error("Secret API_KEY non configurato.");
  return jsonResponse(
    { error: "Server non configurato: manca il secret API_KEY." },
    500
  );
}

function processFiles(files = []) {
  const processed = [];
  for (const file of files) {
    if (!file || !file.type || !file.name || !file.content) continue;

    const isText  = file.type.startsWith("text/") || /\.(txt|csv|md|json)$/i.test(file.name);
    const isImage = file.type.startsWith("image/");
    const isPdf   = file.type === "application/pdf";

    if (isText) {
      processed.push({
        type: "text",
        text: `\n\n--- Inizio Contenuto File: ${file.name} ---\n${file.content}\n--- Fine Contenuto File ---\n\n`,
      });
    } else if (isImage) {
      processed.push({
        type: "image_url",
        image_url: { url: file.content }, // Base64 Data URL inviato dal frontend
      });
    } else if (isPdf) {
      processed.push({
        type: "text",
        text: `\n[Nota: L'utente ha allegato un PDF (${file.name}), ma l'estrazione nativa potrebbe non essere completa se non convertito in testo dal client.]`,
      });
    }
  }
  return processed;
}

function allowedModels(env) {
  const list = (env && typeof env.ALLOWED_MODELS === "string" ? env.ALLOWED_MODELS : "")
    .split(",").map((m) => m.trim()).filter(Boolean);
  return list.length > 0 ? list : DEFAULT_ALLOWED_MODELS;
}

// Restituisce il modello da usare, oppure null se non è tra quelli ammessi
function sanitizeModel(model, env) {
  const allowed = allowedModels(env);
  if (typeof model !== "string" || model.trim().length === 0) return allowed[0];
  const requested = model.trim();
  const id = REPLACED_MODELS.get(requested) || requested;
  return allowed.includes(id) ? id : null;
}

function sanitizeTemperature(temp) {
  const t = parseFloat(temp);
  if (isNaN(t)) return DEFAULT_TEMPERATURE;
  return Math.max(MIN_TEMPERATURE, Math.min(MAX_TEMPERATURE, t));
}

function buildHistory(history = []) {
  if (!Array.isArray(history)) return [];
  return history
    .map((msg) => {
      if (msg && (msg.role === "user" || msg.role === "assistant")) {
        return { role: msg.role, content: String(msg.content || "") };
      }
      return null;
    })
    .filter(Boolean);
}

// ─── ROUTE HANDLERS ───────────────────────────────────────────────────────────
function handleHealthCheck() {
  return jsonResponse({ status: "ok", service: "Nyra API", version: "4.2" });
}

async function handleNyra(request, env) {
  // Verifica subito che il secret esista
  const apiKey = getApiKey(env);
  if (!apiKey) return missingKeyResponse();

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: "Corpo della richiesta JSON non valido." }, 400);
  }

  const {
    message,
    history,
    files,
    model: rawModel,
    temperature: rawTemp,
    systemPrompt: customSystemPrompt,
    webSearch,
  } = body || {};

  const hasMessage = typeof message === "string" && message.trim().length > 0;
  const hasFiles   = Array.isArray(files) && files.length > 0;

  if (!hasMessage && !hasFiles) {
    return jsonResponse({ error: "Devi inviare almeno un messaggio o un file." }, 400);
  }

  const model       = sanitizeModel(rawModel, env);
  if (!model) {
    return jsonResponse(
      { error: "Modello non ammesso.", allowedModels: allowedModels(env) },
      400
    );
  }
  const temperature = sanitizeTemperature(rawTemp);

  // Contenuto utente (multi-modale)
  const newUserContent = [];
  if (hasMessage) newUserContent.push({ type: "text", text: message.trim() });
  if (hasFiles)   newUserContent.push(...processFiles(files));

  if (newUserContent.length === 0) {
    return jsonResponse({ error: "Nessun contenuto valido da elaborare (formato file non supportato)." }, 400);
  }

  const systemPrompts = [...BASE_SYSTEM_PROMPTS];

  if (typeof customSystemPrompt === "string" && customSystemPrompt.trim().length > 0) {
    systemPrompts.push({
      role: "system",
      content: `Istruzioni globali dell'utente: ${customSystemPrompt.trim()}`,
    });
  }

  if (webSearch === true) {
    systemPrompts.push({
      role: "system",
      content: "L'utente ha abilitato la ricerca sul Web. Analizza la sua query e, se il tuo modello lo supporta, utilizza gli strumenti di browsing per fornire informazioni aggiornate a oggi.",
    });
  }

  const finalMessages = [
    ...systemPrompts,
    ...buildHistory(history),
    {
      role: "user",
      content:
        newUserContent.length === 1 && newUserContent[0].type === "text"
          ? newUserContent[0].text
          : newUserContent,
    },
  ];

  // Modalità streaming (SSE)
  if (body.stream === true) {
    return handleNyraStream(apiKey, { model, temperature, messages: finalMessages, history, message });
  }

  let orResponse;
  try {
    orResponse = await fetch(OPENROUTER_URL, {
      method: "POST",
      headers: openRouterHeaders(apiKey),
      body: JSON.stringify({ model, messages: finalMessages, temperature }),
    });
  } catch (err) {
    return jsonResponse({ error: `Errore di rete verso l'intelligenza artificiale: ${err.message}` }, 502);
  }

  const rawText = await orResponse.text();

  let data;
  try {
    data = JSON.parse(rawText);
  } catch {
    console.error("Risposta non-JSON ricevuta:", rawText);
    return jsonResponse({ error: "L'AI ha restituito una risposta non valida.", raw: rawText }, 502);
  }

  if (!orResponse.ok) {
    const errMsg = data?.error?.message || JSON.stringify(data);
    console.error(`Errore API ${orResponse.status}:`, errMsg);
    return jsonResponse({ error: `Errore Server AI (${orResponse.status}): ${errMsg}` }, 502);
  }

  const botReply = data.choices?.[0]?.message?.content?.trim() || "";
  if (!botReply) {
    return jsonResponse({ error: "L'intelligenza artificiale ha restituito una risposta vuota." }, 502);
  }

  const updatedHistory = [
    ...(Array.isArray(history) ? history : []),
    { role: "user",      content: message || "[Allegato Multimediale]" },
    { role: "assistant", content: botReply },
  ];

  return jsonResponse({
    reply: botReply,
    updatedHistory,
    meta: { model: data.model || model, temperature },
  });
}

// ─── STREAMING ───────────────────────────────────────────────────────────────
// Proxy SSE verso OpenRouter. Eventi inviati al client come "data: {json}\n\n":
//   { "delta": "testo" }                                  → pezzo di risposta
//   { "done": true, "reply", "updatedHistory", "meta" }   → fine
//   { "error": "messaggio" }                              → errore (anche a metà stream)
async function handleNyraStream(apiKey, { model, temperature, messages, history, message }) {
  let orResponse;
  try {
    orResponse = await fetch(OPENROUTER_URL, {
      method: "POST",
      headers: openRouterHeaders(apiKey),
      body: JSON.stringify({ model, messages, temperature, stream: true }),
    });
  } catch (err) {
    return jsonResponse({ error: `Errore di rete verso l'intelligenza artificiale: ${err.message}` }, 502);
  }

  if (!orResponse.ok || !orResponse.body) {
    const rawText = await orResponse.text();
    let errMsg = rawText;
    try { errMsg = JSON.parse(rawText)?.error?.message || rawText; } catch { /* testo non JSON */ }
    console.error(`Errore API ${orResponse.status}:`, errMsg);
    return jsonResponse({ error: `Errore Server AI (${orResponse.status}): ${errMsg}` }, 502);
  }

  const { readable, writable } = new TransformStream();
  const writer  = writable.getWriter();
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  const send = (obj) => writer.write(encoder.encode(`data: ${JSON.stringify(obj)}\n\n`));

  const pump = (async () => {
    let fullReply   = "";
    let usedModel   = model;
    let buffer      = "";
    let streamError = null;

    try {
      const reader = orResponse.body.getReader();
      outer: while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        let nl;
        while ((nl = buffer.indexOf("\n")) !== -1) {
          const line = buffer.slice(0, nl).replace(/\r$/, "");
          buffer = buffer.slice(nl + 1);

          if (!line.startsWith("data:")) continue;
          const payload = line.slice(5).trim();
          if (payload === "" || payload === "[DONE]") continue;

          let chunk;
          try { chunk = JSON.parse(payload); } catch { continue; }

          if (chunk.error) {
            streamError = chunk.error.message || "Errore durante lo stream dell'AI.";
            break outer;
          }
          if (chunk.model) usedModel = chunk.model;

          const piece = chunk.choices?.[0]?.delta?.content;
          if (typeof piece === "string" && piece.length > 0) {
            fullReply += piece;
            await send({ delta: piece });
          }
        }
      }
    } catch (err) {
      streamError = streamError || `Interruzione dello stream: ${err.message}`;
    }

    try {
      const botReply = fullReply.trim();
      if (streamError) {
        console.error("Errore stream OpenRouter:", streamError);
        await send({ error: streamError });
      } else if (!botReply) {
        await send({ error: "L'intelligenza artificiale ha restituito una risposta vuota." });
      } else {
        const updatedHistory = [
          ...(Array.isArray(history) ? history : []),
          { role: "user",      content: message || "[Allegato Multimediale]" },
          { role: "assistant", content: botReply },
        ];
        await send({
          done: true,
          reply: botReply,
          updatedHistory,
          meta: { model: usedModel, temperature },
        });
      }
    } catch {
      // il client ha chiuso la connessione
    } finally {
      try { await writer.close(); } catch { /* già chiuso */ }
    }
  })();

  void pump;

  return new Response(readable, {
    status: 200,
    headers: {
      ...CORS_HEADERS,
      "Content-Type":      "text/event-stream; charset=utf-8",
      "Cache-Control":     "no-cache, no-transform",
      "X-Accel-Buffering": "no",
    },
  });
}

// ─── MAIN FETCH HANDLER ───────────────────────────────────────────────────────
export default {
  async fetch(request, env, _ctx) {
    const origin = request.headers.get("Origin") || "";
    return withCors(await route(request, env), origin);
  },
};

async function route(request, env) {
    const { pathname } = new URL(request.url);
    const method = request.method;

    if (method === "OPTIONS") {
      return new Response(null, { status: 204 });
    }

    if (pathname === "/" && method === "GET") {
      return handleHealthCheck();
    }

    if (pathname === "/nyra" && method === "POST") {
      // Un browser su un altro sito viene rifiutato subito; senza Origin (app, server) decide il token
      const origin = request.headers.get("Origin");
      if (origin && !isAllowedOrigin(origin)) {
        return jsonResponse({ error: "Origine non ammessa." }, 403);
      }

      const uid = await authenticate(request);
      if (!uid) {
        return jsonResponse({ error: "Accesso richiesto: token Firebase mancante o non valido." }, 401);
      }

      try {
        return await handleNyra(request, env);
      } catch (err) {
        console.error("Errore server interno /nyra:", err);
        return jsonResponse({ error: "Errore interno del server." }, 500);
      }
    }

    return jsonResponse({ error: "Endpoint non trovato." }, 404);
}
