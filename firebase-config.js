// Firebase Web App configuration.
// Create a Firebase project, register a Web App, then replace these placeholders.
// Never put Firebase Admin SDK service-account keys in this file.
export const firebaseConfig = {
  apiKey: "YOUR_FIREBASE_WEB_API_KEY",
  authDomain: "YOUR_PROJECT_ID.firebaseapp.com",
  projectId: "YOUR_PROJECT_ID",
  appId: "YOUR_FIREBASE_APP_ID"
};
export const firebaseConfigured = !Object.values(firebaseConfig).some(value =>
  typeof value !== "string" || value.startsWith("YOUR_") || !value
);
