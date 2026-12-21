const express = require('express');
const multer = require('multer');
const sharp = require('sharp');
const path = require('path');
const fs = require('fs');
const cors = require('cors');
const { randomUUID } = require('crypto');
const admin = require('./firebase');

const app = express();
const PORT = 3002;

// --- CONFIGURAZIONE CORS ---
// Stesse origini del Worker di AuraVerse (sovrascrivibili con CORS_ORIGINS)
const ALLOWED_ORIGINS = (process.env.CORS_ORIGINS ||
    'https://aurastudioitalia.it,https://www.aurastudioitalia.it,https://verse.aurastudioitalia.it,http://127.0.0.1:5500')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);
app.disable('x-powered-by');
app.use(cors({
    origin: ALLOWED_ORIGINS,
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
    maxAge: 86400,
}));
// ---------------------------

// Percorso assoluto richiesto
const OUTPUT_DIR = '/var/lib/aura/verse/';

// Assicurati che la cartella esista e abbia i permessi di scrittura
if (!fs.existsSync(OUTPUT_DIR)) {
    fs.mkdirSync(OUTPUT_DIR, { recursive: true });
}

// Configurazione storage temporaneo per Multer
const upload = multer({ 
    dest: '/tmp/aura-uploads/', // Cartella temporanea di sistema
    limits: { fileSize: 5 * 1024 * 1024 } // Limite 5MB
});

// Solo utenti Aura autenticati: il token va verificato prima di ricevere il file
async function verifyToken(req, res, next) {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ success: false, message: 'Token mancante' });
    }
    try {
        req.uid = (await admin.auth().verifyIdToken(authHeader.slice(7))).uid;
    } catch (error) {
        return res.status(401).json({ success: false, message: 'Token non valido' });
    }
    next();
}

app.post('/upload-post', verifyToken, (req, res) => {
    upload.single('image')(req, res, async (err) => {
        if (err instanceof multer.MulterError) {
            if (err.code === 'LIMIT_FILE_SIZE') return res.status(400).json({ success: false, message: "File troppo grande (Max 5MB)" });
            return res.status(400).json({ success: false, message: err.message });
        }
        
        if (!req.file) return res.status(400).json({ success: false, message: "Nessuna immagine fornita" });

        try {
            const fileName = `post-${randomUUID()}.webp`;
            const finalPath = path.join(OUTPUT_DIR, fileName);

            await sharp(req.file.path)
                .rotate()
                .resize({ 
                    width: 1920, 
                    withoutEnlargement: true, 
                    fit: 'inside' 
                })
                .webp({ quality: 80 })
                .toFile(finalPath);

            // Rimuovi file temporaneo
            fs.unlinkSync(req.file.path);

            // Restituisci l'URL finale basato sul tuo dominio
            res.json({
                success: true,
                imageUrl: `https://verse-images-api.aurastudioitalia.it/${fileName}`
            });

        } catch (error) {
            if (req.file) fs.unlinkSync(req.file.path);
            res.status(500).json({ success: false, message: "Errore elaborazione immagine" });
        }
    });
});

// Servire i file statici direttamente dalla cartella di produzione
app.use('/', express.static(OUTPUT_DIR));
app.get('/health', (req, res) => {
    res.send('online!');
});
app.listen(PORT, () => console.log(`AuraVerse Media Server running on port ${PORT} -> Saving to ${OUTPUT_DIR}`));
