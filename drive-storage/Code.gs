/**
 * GharTak private Drive upload bridge.
 * Deploy as a Google Apps Script web app that executes as the folder owner.
 * Every upload requires a valid Firebase ID token and an approved delivery role.
 * Files are created in the configured private folder; no public sharing is enabled.
 */
const CONFIG = Object.freeze({
  FIREBASE_PROJECT_ID: 'ghartak-4ddd5',
  FIREBASE_WEB_API_KEY: 'AIzaSyABTFCgCKnmDYvahMqyoMS9xHA6K_yAfUk',
  DRIVE_FOLDER_ID: '19wHAo9zE_9NyCAcKOgPk7YUBm69dqY1g',
  MAX_FILE_BYTES: 6 * 1024 * 1024,
  ALLOWED_MIME_TYPES: ['image/jpeg', 'image/png', 'image/webp']
});

function doPost(e) {
  let result;
  try {
    const p = (e && e.parameter) || {};
    result = saveVerifiedUpload_(p);
  } catch (err) {
    result = { ok: false, error: safeMessage_(err) };
  }
  return htmlResponse_(result, (e && e.parameter && e.parameter.nonce) || '');
}

function saveVerifiedUpload_(p) {
  const token = String(p.idToken || '');
  const fileName = safeFileName_(p.fileName || '');
  const mimeType = String(p.mimeType || '').toLowerCase();
  const base64 = String(p.base64 || '');

  if (!token || !fileName || !base64) throw new Error('जरूरी जानकारी नहीं मिली।');
  if (CONFIG.ALLOWED_MIME_TYPES.indexOf(mimeType) === -1) throw new Error('केवल JPG, PNG या WEBP फोटो स्वीकार हैं।');
  if (base64.length > Math.ceil(CONFIG.MAX_FILE_BYTES * 4 / 3) + 16) throw new Error('फोटो 6 MB से छोटी होनी चाहिए।');

  const user = verifyFirebaseUser_(token);
  const profile = readOwnProfile_(token, user.localId);
  const role = profile && profile.fields && profile.fields.role && profile.fields.role.stringValue;
  if (role !== 'delivery' && role !== 'admin') throw new Error('केवल मंजूर डिलीवरी पार्टनर फोटो अपलोड कर सकते हैं।');

  const bytes = Utilities.base64Decode(base64);
  if (!bytes.length || bytes.length > CONFIG.MAX_FILE_BYTES) throw new Error('फोटो 6 MB से छोटी होनी चाहिए।');

  const blob = Utilities.newBlob(bytes, mimeType, fileName);
  const folder = DriveApp.getFolderById(CONFIG.DRIVE_FOLDER_ID);
  const file = folder.createFile(blob);
  file.setDescription('GharTak private delivery document. Firebase UID: ' + user.localId + '. Uploaded: ' + new Date().toISOString());
  // Intentionally do not call setSharing() or return a public URL.
  return { ok: true, fileName: file.getName(), fileId: file.getId() };
}

function verifyFirebaseUser_(idToken) {
  const response = UrlFetchApp.fetch(
    'https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + encodeURIComponent(CONFIG.FIREBASE_WEB_API_KEY),
    {
      method: 'post',
      contentType: 'application/json',
      payload: JSON.stringify({ idToken: idToken }),
      muteHttpExceptions: true
    }
  );
  const body = JSON.parse(response.getContentText() || '{}');
  const user = body.users && body.users[0];
  if (response.getResponseCode() !== 200 || !user || !user.localId) {
    throw new Error('लॉगिन की पुष्टि नहीं हुई। दोबारा लॉगिन करें।');
  }
  return user;
}

function readOwnProfile_(idToken, uid) {
  const url = 'https://firestore.googleapis.com/v1/projects/' +
    encodeURIComponent(CONFIG.FIREBASE_PROJECT_ID) +
    '/databases/(default)/documents/users/' + encodeURIComponent(uid);
  const response = UrlFetchApp.fetch(url, {
    method: 'get',
    headers: { Authorization: 'Bearer ' + idToken },
    muteHttpExceptions: true
  });
  if (response.getResponseCode() !== 200) throw new Error('डिलीवरी अकाउंट की मंजूरी जाँची नहीं जा सकी।');
  return JSON.parse(response.getContentText() || '{}');
}

function safeFileName_(value) {
  return String(value).replace(/[\\/\\?%*:|"<>\u0000-\u001F]/g, '_').trim().slice(0, 100);
}

function safeMessage_(err) {
  return (err && err.message ? err.message : 'अपलोड नहीं हो पाया।').slice(0, 240);
}

function htmlResponse_(result, nonce) {
  const payload = JSON.stringify({
    type: 'ghartak-drive-upload',
    nonce: String(nonce).slice(0, 100),
    result: result
  }).replace(/</g, '\\u003c');
  const html = '<!doctype html><html><body><script>window.parent.postMessage(' +
    payload + ', "*");</script>अपलोड का जवाब भेज दिया गया।</body></html>';
  return HtmlService.createHtmlOutput(html).setTitle('GharTak upload');
}
