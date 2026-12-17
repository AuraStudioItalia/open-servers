const express = require("express");
const multer = require("multer");
const sharp = require("sharp");
const path = require("path");
const fs = require("fs");
const cors = require("cors");
const admin = require("./firebase");

const PORT = Number(process.env.PORT) || 3001;
const UPLOADS_BASE_PATH = process.env.UPLOADS_BASE_PATH || "/var/lib/aura/pfp";
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL || "https://pfp-api.aurastudioitalia.it";
const ALLOWED_ORIGINS = (process.env.CORS_ORIGINS || "https://apps.aurastudioitalia.it,https://account.aurastudioitalia.it")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean);
const MAX_FILE_SIZE = 5 * 1024 * 1024; // 5 MB

try {
    fs.mkdirSync(UPLOADS_BASE_PATH, { recursive: true });
    fs.accessSync(UPLOADS_BASE_PATH, fs.constants.W_OK);
} catch (err) {
    console.error(`Cartella upload non utilizzabile (${UPLOADS_BASE_PATH}): ${err.message}`);
    console.error("Creala con: sudo mkdir -p " + UPLOADS_BASE_PATH + " && sudo chown $USER " + UPLOADS_BASE_PATH);
    process.exit(1);
}

const app = express();
app.disable("x-powered-by");

app.use(cors({
    origin: ALLOWED_ORIGINS,
    methods: ["GET", "POST", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
    maxAge: 86400,
}));

app.use((req, res, next) => {
    console.log(`${new Date().toISOString()} - ${req.method} ${req.path} - Origin: ${req.headers.origin || "-"}`);
    next();
});

app.use("/pfp", express.static(UPLOADS_BASE_PATH, { maxAge: "1h" }));

app.get("/health", (req, res) => res.json({ ok: true }));

const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: MAX_FILE_SIZE, files: 1 },
    fileFilter: (req, file, cb) => {
        if (file.mimetype && file.mimetype.startsWith("image/")) return cb(null, true);
        cb(new multer.MulterError("LIMIT_UNEXPECTED_FILE", file.fieldname));
    },
});

async function verifyToken(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).json({ error: "Token mancante" });
    }
    const token = authHeader.slice("Bearer ".length);
    try {
        const decodedToken = await admin.auth().verifyIdToken(token);
        req.uid = decodedToken.uid;
        next();
    } catch (error) {
        return res.status(403).json({ error: "Token non valido" });
    }
}

app.post("/upload-profile-image", verifyToken, upload.single("profileImage"), async (req, res) => {
    if (!req.file) return res.status(400).json({ error: "Nessun file" });

    try {
        const userFolder = path.join(UPLOADS_BASE_PATH, req.uid);
        fs.mkdirSync(userFolder, { recursive: true });
        const outputPath = path.join(userFolder, "profileImage.webp");

        await sharp(req.file.buffer)
            .rotate()
            .resize(500, 500, { fit: "cover" })
            .webp({ quality: 80 })
            .toFile(outputPath);

        res.json({
            message: "Successo",
            url: `${PUBLIC_BASE_URL}/pfp/${encodeURIComponent(req.uid)}/profileImage.webp?v=${Date.now()}`,
        });
    } catch (error) {
        console.error("Errore elaborazione immagine:", error);
        res.status(400).json({ error: "Immagine non valida o non elaborabile" });
    }
});

// Errori di upload (file troppo grande, tipo non ammesso) e altri errori
app.use((err, req, res, next) => {
    if (err instanceof multer.MulterError) {
        const msg = err.code === "LIMIT_FILE_SIZE"
            ? "File troppo grande (max 5 MB)"
            : "File non valido: invia un'immagine nel campo profileImage";
        return res.status(400).json({ error: msg });
    }
    console.error(err);
    res.status(500).json({ error: "Errore interno" });
});

app.listen(PORT, () => {
    console.log(`🚀 Server in ascolto sulla porta ${PORT} - origini CORS: ${ALLOWED_ORIGINS.join(", ")}`);
});
