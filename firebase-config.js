// GharTak Firebase Web App configuration.
// This browser config is public by design. Protect data with Firebase Security Rules.
// Never add Firebase Admin SDK service-account keys or private credentials here.
export const firebaseConfig = {
  apiKey: "AIzaSyABTFCgCKnmDYvahMqyoMS9xHA6K_yAfUk",
  authDomain: "ghartak-4ddd5.firebaseapp.com",
  projectId: "ghartak-4ddd5",
  storageBucket: "ghartak-4ddd5.firebasestorage.app",
  messagingSenderId: "352165395011",
  appId: "1:352165395011:web:f4e1c9ac3da42d22b0f2f6",
  measurementId: "G-XS87TC7LRL"
};

export const firebaseConfigured = Boolean(
  firebaseConfig.apiKey &&
  firebaseConfig.authDomain &&
  firebaseConfig.projectId &&
  firebaseConfig.appId &&
  !firebaseConfig.apiKey.startsWith("YOUR_") &&
  !firebaseConfig.projectId.startsWith("YOUR_")
);
