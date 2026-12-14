# GharTak Firebase Backend Setup

The repository now contains a Firebase Phone Auth + Firestore + Cloud Functions starter. It is **not live until a Firebase project is connected and deployed**.

## 1. Create and connect Firebase
1. Create a project at https://console.firebase.google.com/.
2. Add a Web App and copy its config into `firebase-config.js`.
3. In Firebase Authentication, enable **Phone** sign-in.
4. Add the production website domain to Authentication > Settings > Authorized domains.
5. Create the Firestore database.
6. Enable billing (Blaze) for deploying Cloud Functions if Firebase requires it for your project/region.

## 2. Install tools and deploy
Install Node.js 20+ and Firebase CLI, then from the repository root run:

```bash
npm install -g firebase-tools
firebase login
firebase use --add
cd functions && npm install && cd ..
firebase deploy --only firestore:rules,functions,hosting
```

Firebase Phone Auth uses reCAPTCHA and SMS. Configure test phone numbers in Firebase Console for development. Real SMS availability, quotas, and pricing depend on Firebase settings and region.

## 3. Give Admin access safely
1. Sign in once through Phone Auth using the intended admin phone number.
2. Find that user's Firebase Authentication UID in Firebase Console.
3. In a trusted local environment, authenticate Firebase Admin SDK using Application Default Credentials (never put service-account JSON in this repository).
4. Run:

```bash
cd functions
npm install firebase-admin
cd ..
node functions/set-admin.js FIREBASE_AUTH_UID
```

The Admin role is a server-side custom claim. Users cannot grant it to themselves from the app.

## 4. Shopkeeper approval
A user selecting Shopkeeper signs in with phone OTP and submits a pending application. An Admin must call the `reviewShopkeeperApplication` callable Cloud Function with `{ uid, decision: "approve" }` or `{ uid, decision: "reject" }`. Approval adds a server-side `shopkeeper` claim.

## Important
- Do not commit Firebase service-account keys, private credentials, or SMS provider secrets.
- Configure App Check, billing alerts, SMS quotas, and production security review before launch.
- The current Admin/Shopkeeper pages still contain sample dashboard data. Connect each dashboard to Firestore queries before using it operationally.
- Admin and Shopkeeper pages now check Firebase custom claims in the browser, while Firestore Security Rules enforce data access on the server.
- Customer, shopkeeper, and admin flows are not production-ready until the Firebase project is configured and deployment succeeds.
