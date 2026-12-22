# Aura — Open Server

Il codice sorgente dei backend pubblici di **Aura Studio Italia**.
Ogni cartella è un servizio indipendente, con il proprio deploy e la propria configurazione.

| Servizio | Cosa fa | Piattaforma |
|---|---|---|
| [`accounts/`](accounts/) | Passaggio di login tra i siti Aura (*handoff*): scambia un ID token Firebase con un custom token | Cloudflare Worker |
| [`nyra/`](nyra/) | API di **Nyra**, l'assistente AI: chat, allegati e risposte in streaming tramite OpenRouter | Cloudflare Worker |
| [`verse/`](verse/) | API di **AuraVerse**, il social: like, repost, citazioni, commenti, sondaggi, follow, visualizzazioni | Cloudflare Worker |
| [`pfp-api/`](pfp-api/) | Upload e pubblicazione delle **foto profilo** | Node.js (Express) |

Tutti i servizi usano lo stesso progetto Firebase: **`myauraid-f03c6`**. Gli utenti si autenticano con Firebase Auth e il client invia l'ID token nell'header:

```
Authorization: Bearer <ID token Firebase>
```

Le risposte sono sempre JSON; in caso di errore hanno la forma `{ "error": "..." }`.

---

## accounts — handoff del login

Permette a un utente già autenticato su un sito Aura di accedere a un altro sito Aura senza rifare il login.

`POST /handoff`

- **Header:** `Authorization: Bearer <ID token Firebase>`
- **Risposta 200:** `{ "token": "<custom token Firebase>" }`. Il sito di destinazione lo usa con `signInWithCustomToken()`. Il token scade dopo **5 minuti**.

| Codice | `error` | Quando |
|---|---|---|
| 401 | `unauthenticated` | token mancante, non valido o scaduto |
| 403 | `email-not-verified` | l'email dell'utente non è verificata |
| 404 | `not-found` | percorso o metodo diverso da `POST /handoff` |
| 500 | `internal` | errore nella firma del token (di solito secret mancanti) |

**CORS:** ammessi `https://aurastudioitalia.it` e tutti i suoi sottodomini in HTTPS, più `localhost` e `127.0.0.1` per lo sviluppo.

**Configurazione**

| Nome | Tipo | Obbligatorio | Significato |
|---|---|---|---|
| `FIREBASE_CLIENT_EMAIL` | secret | sì | email del service account Firebase |
| `FIREBASE_PRIVATE_KEY` | secret | sì | chiave privata PEM del service account (gli `\n` letterali sono accettati) |
| `FIREBASE_PROJECT_ID` | variabile | no | predefinito `myauraid-f03c6` |
| `ALLOWED_ROOT` | variabile | no | dominio radice ammesso dal CORS, predefinito `aurastudioitalia.it` |

---

## nyra — assistente AI

Inoltra le conversazioni a [OpenRouter](https://openrouter.ai) e restituisce la risposta. Solo gli utenti Aura autenticati possono usarla: senza un ID token Firebase valido la richiesta viene rifiutata prima di arrivare a OpenRouter.

URL attuale: `https://api-nyra-temp-cloudflare.aurastudio-italia.workers.dev`

### `GET /`
Controllo di funzionamento: `{ "status": "ok", "service": "Nyra API", "version": "4.2" }`

### `POST /nyra`

Header: `Authorization: Bearer <ID token Firebase>`

Corpo JSON:

| Campo | Tipo | Note |
|---|---|---|
| `message` | string | il messaggio dell'utente |
| `files` | array | allegati `{ name, type, content }`. Testo (`txt`, `csv`, `md`, `json`) come stringa, immagini come Data URL base64 |
| `history` | array | messaggi precedenti `{ role: "user" \| "assistant", content }` |
| `model` | string | uno dei modelli ammessi (vedi `ALLOWED_MODELS`); se manca si usa il primo dell'elenco |
| `temperature` | number | da `0.0` a `1.0`, predefinito `0.7` |
| `systemPrompt` | string | istruzioni aggiuntive, che si sommano al prompt di sistema di Nyra |
| `webSearch` | boolean | chiede al modello di usare la ricerca web, se la supporta |
| `stream` | boolean | `true` per ricevere la risposta in streaming |

Serve almeno `message` oppure un file.

**Risposta normale (200)**
```json
{
  "reply": "testo in Markdown",
  "updatedHistory": [ ... ],
  "meta": { "model": "openai/gpt-6-luna", "temperature": 0.7 }
}
```
`updatedHistory` va rimandato come `history` alla richiesta successiva.

**Risposta in streaming** (`stream: true`): `text/event-stream`, con eventi `data: {json}`:
- `{ "delta": "..." }`: un pezzo della risposta
- `{ "done": true, "reply", "updatedHistory", "meta" }`: fine
- `{ "error": "..." }`: errore durante lo stream

Nyra può restituire file da scaricare racchiusi in blocchi `[FILE:estensione:nomefile] ... [/FILE]` (estensioni: `txt`, `md`, `pdf`, `docx`, `adxe`): il frontend li riconosce e li trasforma in download.

| Codice | Quando |
|---|---|
| 400 | JSON non valido, né messaggio né file, oppure modello non ammesso (la risposta include `allowedModels`) |
| 401 | token Firebase mancante, scaduto o non valido |
| 403 | richiesta dal browser di un sito non ammesso |
| 404 | endpoint inesistente |
| 500 | secret `API_KEY` mancante o errore interno |
| 502 | errore o risposta vuota da OpenRouter |

**CORS:** ammessi solo `https://aurastudioitalia.it` e i suoi sottodomini in HTTPS. Il CORS ferma gli altri siti, ma non curl o gli script: per quelli serve il token.

**Configurazione**

| Nome | Tipo | Obbligatorio | Significato |
|---|---|---|---|
| `API_KEY` | secret | sì | chiave API di OpenRouter |
| `ALLOWED_MODELS` | variabile | no | id dei modelli OpenRouter ammessi, separati da virgola; il primo è quello predefinito. Se non è impostata, sono ammessi `openai/gpt-6-luna` (predefinito) e `google/gemma-4-31b-it` |

Il vecchio id `openai/gpt-5-nano` è ancora accettato nelle richieste: viene sostituito con `openai/gpt-6-luna`.

---

## verse — API di AuraVerse

Gestisce le azioni del social che devono restare coerenti anche con molti utenti contemporanei (contatori, voti, follow, notifiche). Scrive su Firestore con transazioni, tramite un service account. Tutti gli endpoint richiedono un ID token Firebase valido.

| Metodo | Percorso | Azione | Corpo |
|---|---|---|---|
| `GET` | `/me` | uid e profilo pubblico dell'utente | — |
| `DELETE` | `/verse/{postId}` | elimina un post (proprio, o qualsiasi se admin) | — |
| `POST` / `DELETE` | `/verse/{postId}/like` | mette / toglie il like | — |
| `POST` / `DELETE` | `/verse/{postId}/repost` | fa / annulla il repost | — |
| `POST` | `/verse/{postId}/quote` | cita il post | `{ "contenuto": "..." }` (può essere vuoto) |
| `POST` | `/verse/{postId}/view` | conta una visualizzazione | — |
| `POST` | `/verse/{postId}/vote` | vota in un sondaggio | `{ "scelta": 0 }` (indice dell'opzione) |
| `DELETE` | `/verse/{postId}/vote` | ritira il voto | — |
| `POST` | `/verse/{postId}/comments` | commenta | `{ "contenuto": "..." }` |
| `DELETE` | `/verse/{postId}/comments/{commentId}` | elimina un commento | — |
| `POST` | `/verse/{postId}/comments/{commentId}/replies` | risponde a un commento o, con `parentId`, a un'altra risposta | `{ "contenuto": "...", "parentId": "..." }` (`parentId` facoltativo) |
| `DELETE` | `/verse/{postId}/comments/{commentId}/replies/{replyId}` | elimina una risposta | — |
| `POST` / `DELETE` | `/users/{uid}/follow` | segue / smette di seguire | — |
| `POST` | `/admin/recount/{postId}` | ricalcola i contatori di un post (solo admin) | — |
| `POST` | `/admin/recount-user/{uid}` | ricalcola i contatori di un utente (solo admin) | — |

- I testi sono lunghi al massimo **500 caratteri**.
- Nome, username e foto dell'autore vengono letti dal server, mai presi dal client.
- Gli ID ammettono solo lettere, numeri, `_` e `-` (massimo 128 caratteri).

| Codice | Quando |
|---|---|
| 400 | testo vuoto o troppo lungo, opzione del sondaggio non valida |
| 401 | token mancante o non valido |
| 403 | azione non permessa (per esempio endpoint admin) |
| 404 | post, commento o percorso inesistente |
| 500 | errore interno |

**CORS:** `https://aurastudioitalia.it`, `https://www.aurastudioitalia.it`, `https://verse.aurastudioitalia.it`.
L'elenco include anche `http://127.0.0.1:5500` per i test locali: va rimosso in produzione.

**Configurazione**

| Nome | Tipo | Obbligatorio | Significato |
|---|---|---|---|
| `FIREBASE_CLIENT_EMAIL` | secret | sì | email del service account Firebase |
| `FIREBASE_PRIVATE_KEY` | secret | sì | chiave privata PEM del service account |
| `ADMIN_UIDS` | secret | no | uid degli amministratori, separati da virgola |

---

## pfp-api — foto profilo

Riceve un'immagine (massimo 5 MB), la ritaglia a 500×500, la converte in WebP e la pubblica su `https://pfp-api.aurastudioitalia.it/pfp/<uid>/profileImage.webp`.

| Metodo | Percorso | Azione |
|---|---|---|
| `POST` | `/upload-profile-image` | carica la foto (campo `profileImage`, con token) |
| `GET` | `/pfp/<uid>/profileImage.webp` | foto pubblica, senza token |
| `GET` | `/health` | controllo di funzionamento |

Esempi, installazione, systemd, reverse proxy e problemi comuni sono nel suo README: **[pfp-api/README.md](pfp-api/README.md)**.

---

## Pubblicare i Cloudflare Worker

`accounts`, `nyra` e `verse` sono Worker a file singolo, senza dipendenze. Si possono pubblicare in due modi:

**Dalla dashboard Cloudflare:** *Workers & Pages → Create → Worker*, incolla il contenuto di `index.js`, poi in *Settings → Variables and Secrets* aggiungi i secret indicati sopra.

**Con Wrangler:**
```bash
cd verse                      # oppure accounts / nyra
npx wrangler deploy index.js --name aura-verse --compatibility-date 2026-01-01
npx wrangler secret put FIREBASE_CLIENT_EMAIL --name aura-verse
npx wrangler secret put FIREBASE_PRIVATE_KEY  --name aura-verse
```

## Sicurezza

- Le chiavi dei service account Firebase e la chiave OpenRouter danno pieno accesso ai rispettivi servizi. Vanno salvate **solo** come secret di Cloudflare o in file locali esclusi da git, mai nel codice, nei commit o in chat.
- Se una chiave finisce per errore in un commit, va revocata e rigenerata subito: cancellarla dal repository non basta.
- Per segnalare una vulnerabilità, contatta Aura Studio Italia in privato invece di aprire una issue pubblica.

## Licenza

Distribuito con licenza **GNU Affero General Public License v3.0**: vedi [LICENSE](LICENSE).
Chi modifica questi server e li rende accessibili in rete deve pubblicare anche il proprio codice sorgente modificato.
