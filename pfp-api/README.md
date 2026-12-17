# pfp-api

Backend per le **immagini del profilo** degli utenti Aura.
Riceve un'immagine da un utente autenticato con Firebase, la ritaglia a 500×500, la converte in WebP e la rende pubblica a un URL fisso.

- URL pubblico: `https://pfp-api.aurastudioitalia.it`
- Progetto Firebase: `myauraid-f03c6`. Il client deve autenticare gli utenti con **questo** progetto, altrimenti il token viene rifiutato.

---

## Per chi usa l'API (frontend)

### 1. Caricare o aggiornare la foto profilo

`POST /upload-profile-image`

| Cosa | Valore |
|---|---|
| Header | `Authorization: Bearer <ID token Firebase>` |
| Body | `multipart/form-data` con il file nel campo **`profileImage`** |
| File ammessi | solo immagini (`image/*`: JPEG, PNG, WebP, GIF, AVIF…) |
| Dimensione massima | 5 MB |

L'immagine viene salvata come `pfp/<uid>/profileImage.webp`, dove `uid` è quello dell'utente del token. Ogni upload sostituisce il precedente: ogni utente ha una sola foto e non può modificare quella di altri.

**Risposta di successo (200)**
```json
{
  "message": "Successo",
  "url": "https://pfp-api.aurastudioitalia.it/pfp/<uid>/profileImage.webp?v=1765990000000"
}
```
Il parametro `?v=` cambia a ogni upload, così il browser mostra subito la nuova foto invece di quella in cache. Usa l'URL restituito così com'è.

**Errori** (sempre JSON nella forma `{ "error": "..." }`)

| Codice | Quando |
|---|---|
| 400 | nessun file, file non immagine, campo con nome diverso da `profileImage`, file oltre 5 MB, immagine corrotta |
| 401 | header `Authorization` mancante o non nel formato `Bearer ...` |
| 403 | token non valido, scaduto o di un altro progetto Firebase |
| 500 | errore interno (dettagli solo nei log del server) |

**Esempio (JavaScript, Firebase Web SDK v9+)**
```js
import { getAuth } from "firebase/auth";

async function uploadProfileImage(file) {
  const user = getAuth().currentUser;
  if (!user) throw new Error("Utente non autenticato");

  const token = await user.getIdToken(); // si rinnova da solo se scaduto

  const form = new FormData();
  form.append("profileImage", file); // il nome del campo deve essere esattamente questo

  const res = await fetch("https://pfp-api.aurastudioitalia.it/upload-profile-image", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}` }, // NON impostare Content-Type: lo fa il browser
    body: form,
  });

  const data = await res.json();
  if (!res.ok) throw new Error(data.error);
  return data.url;
}
```

Esempio con curl:
```bash
curl -X POST https://pfp-api.aurastudioitalia.it/upload-profile-image \
  -H "Authorization: Bearer $ID_TOKEN" \
  -F "profileImage=@foto.jpg"
```

### 2. Mostrare la foto profilo

`GET /pfp/<uid>/profileImage.webp`

È pubblica e non richiede token:
```html
<img src="https://pfp-api.aurastudioitalia.it/pfp/UID/profileImage.webp" alt="Foto profilo">
```
- Funziona da **qualsiasi sito**, perché un normale `<img>` non è soggetto al CORS.
- Se l'utente non ha mai caricato una foto, la risposta è **404**. Prevedi un'immagine di riserva, per esempio `onerror="this.src='/avatar-default.png'"`.
- Il browser tiene la foto in cache per 1 ora. Dopo un upload usa l'URL con `?v=` restituito dall'API.

### 3. Controllo di funzionamento

`GET /health` → `{"ok":true}`

### CORS: quali siti possono chiamare l'API da JavaScript

Solo queste origini possono fare l'upload o usare `fetch()` dal browser:
- `https://apps.aurastudioitalia.it`
- `https://account.aurastudioitalia.it`

Per aggiungerne un'altra, vedi `CORS_ORIGINS` più sotto. Le chiamate da server, app native o curl non sono soggette al CORS.

---

## Per chi installa e gestisce il server

### Requisiti
- Node.js 20 o superiore
- La chiave del service account Firebase del progetto `myauraid-f03c6`

### Installazione

```bash
# 1. Dipendenze
npm ci
#    Con npm 12+, se sharp dà errore all'avvio:
#    npm install-scripts approve sharp && npm rebuild sharp

# 2. Cartella delle immagini (una volta sola; usa l'utente che farà girare il servizio)
sudo mkdir -p /var/lib/aura/pfp
sudo chown <utente>:<utente> /var/lib/aura/pfp

# 3. Chiave Firebase: scegline UNA
#    a) metti serviceAccountKey.json nella cartella del progetto, oppure
#    b) tienila altrove e imposta GOOGLE_APPLICATION_CREDENTIALS=/percorso/chiave.json
chmod 600 serviceAccountKey.json

# 4. Avvio
npm start
```

> ⚠️ La chiave del service account dà accesso amministrativo al progetto Firebase. Non va mai messa su git (è già nel `.gitignore`), condivisa o inviata in chat.

### Configurazione (variabili d'ambiente, tutte facoltative)

| Variabile | Predefinito | Significato |
|---|---|---|
| `PORT` | `3001` | porta di ascolto |
| `UPLOADS_BASE_PATH` | `/var/lib/aura/pfp` | dove salvare le immagini |
| `PUBLIC_BASE_URL` | `https://pfp-api.aurastudioitalia.it` | base degli URL restituiti dall'API |
| `CORS_ORIGINS` | `https://apps.aurastudioitalia.it,https://account.aurastudioitalia.it` | origini ammesse, separate da virgola. **Sostituisce** l'elenco predefinito, quindi includi tutte quelle che servono |
| `GOOGLE_APPLICATION_CREDENTIALS` | non impostata | percorso della chiave Firebase, al posto di `serviceAccountKey.json` |

### Esempio di servizio systemd

`/etc/systemd/system/pfp-api.service`
```ini
[Unit]
Description=pfp-api
After=network.target

[Service]
User=<utente>
WorkingDirectory=/percorso/pfp-api
ExecStart=/usr/bin/node index.js
Environment=NODE_ENV=production
Environment=PORT=3001
Restart=always

[Install]
WantedBy=multi-user.target
```
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now pfp-api
journalctl -u pfp-api -f   # log
```

### Reverse proxy (HTTPS)

Il server parla HTTP sulla porta 3001: l'HTTPS va gestito da un reverse proxy davanti.
Con **nginx** il limite predefinito per il corpo della richiesta è 1 MB, quindi le immagini più grandi verrebbero rifiutate con 413 prima di arrivare all'API. Alzalo:
```nginx
server {
    server_name pfp-api.aurastudioitalia.it;
    client_max_body_size 6m;

    location / {
        proxy_pass http://127.0.0.1:3001;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    # ... certificati TLS
}
```
Il proxy non deve aggiungere header CORS propri: li gestisce già l'API, e averli doppi fa fallire le richieste nel browser.

### Problemi comuni

| Sintomo | Causa / soluzione |
|---|---|
| All'avvio: "Cartella upload non utilizzabile" | la cartella non esiste o non è scrivibile: vedi il passo 2 dell'installazione |
| Errore CORS nel browser | il sito non è in `CORS_ORIGINS`, oppure il proxy aggiunge header CORS duplicati |
| 403 "Token non valido" | token scaduto, oppure il frontend usa un progetto Firebase diverso da `myauraid-f03c6` |
| 413 Request Entity Too Large | limite del reverse proxy: vedi `client_max_body_size` |
| 400 "File non valido" | il campo non si chiama `profileImage`, oppure il file non è un'immagine |
| Foto vecchia dopo l'upload | usa l'URL con `?v=` restituito dall'API |
