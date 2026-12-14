// Run from repository root after installing functions dependencies:
// node functions/set-admin.js FIREBASE_AUTH_UID
const { initializeApp, applicationDefault } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");

async function main() {
  const uid = process.argv[2];
  if (!uid) throw new Error("Usage: node functions/set-admin.js FIREBASE_AUTH_UID");
  initializeApp({ credential: applicationDefault() });
  const auth = getAuth();
  const user = await auth.getUser(uid);
  await auth.setCustomUserClaims(uid, { ...(user.customClaims || {}), admin: true });
  console.log("Admin claim assigned to UID:", uid);
}
main().catch(error => { console.error(error); process.exit(1); });
