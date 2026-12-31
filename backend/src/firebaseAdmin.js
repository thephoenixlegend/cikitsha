// Firebase Admin SDK: verifies Firebase ID tokens. Credentials come from environment variables only.
let auth = null, tried = false;
function getFirebaseAuth() {
  if (auth || tried) return auth;
  tried = true;
  try {
    const admin = require('firebase-admin');
    let cred;
    if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) cred = admin.credential.cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON));
    else if (process.env.FIREBASE_PROJECT_ID && process.env.FIREBASE_CLIENT_EMAIL && process.env.FIREBASE_PRIVATE_KEY)
      cred = admin.credential.cert({ projectId: process.env.FIREBASE_PROJECT_ID, clientEmail: process.env.FIREBASE_CLIENT_EMAIL, privateKey: process.env.FIREBASE_PRIVATE_KEY.replace(/\\n/g, '\n') });
    else { console.warn('Firebase Admin is not configured: Google and Firebase phone sign-in are disabled.'); return null; }
    if (!admin.apps.length) admin.initializeApp({ credential: cred });
    auth = admin.auth();
  } catch (e) { console.error('Firebase Admin could not start:', e.message); }
  return auth;
}
async function verifyIdToken(idToken) {
  const a = getFirebaseAuth();
  if (!a) { const e = new Error('Firebase sign-in is not configured on the server.'); e.status = 503; throw e; }
  try { return await a.verifyIdToken(String(idToken || ''), true); } // true = also reject revoked sessions
  catch { const e = new Error('Your verification expired. Please try again.'); e.status = 401; throw e; }
}
module.exports = { getFirebaseAuth, verifyIdToken };
