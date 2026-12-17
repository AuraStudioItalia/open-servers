const admin = require("firebase-admin");

// Credenziali: usa GOOGLE_APPLICATION_CREDENTIALS se impostata,
// altrimenti il file serviceAccountKey.json nella cartella del progetto.
const credential = process.env.GOOGLE_APPLICATION_CREDENTIALS
    ? admin.credential.applicationDefault()
    : admin.credential.cert(require("./serviceAccountKey.json"));

if (!admin.apps.length) {
    admin.initializeApp({ credential });
}

module.exports = admin;
