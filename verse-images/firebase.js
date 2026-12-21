const admin = require("firebase-admin");
const path = require("path");

// Carica il file delle chiavi (assicurati che il nome del file sia corretto)
const serviceAccount = require("./serviceAccountKey.json"); 

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
  // Opzionale: aggiungi il databaseURL se serve per altre funzioni
  // databaseURL: "https://tuo-progetto.firebaseio.com"
});

module.exports = admin;
