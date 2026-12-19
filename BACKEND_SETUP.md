# GharTak Firebase Backend Setup

The repository is configured for Firebase **Email/Password Authentication**, Firestore, Cloud Functions, and Firebase Hosting. Committing files to GitHub does not automatically publish Firestore rules, Functions, or Hosting.

## Firebase Console checklist
1. Open the Firebase project `ghartak-4ddd5`.
2. In Authentication > Sign-in method, enable **Email/Password**.
3. In Authentication > Settings > Authorized domains, add the live website domain.
4. Confirm the Firestore database exists.
5. Open Firestore Database > Rules, copy the contents of this repository's `firestore.rules`, then click **Publish**.

## Deploy the website, rules, and Functions
From the repository root on a computer with Node.js 20+ installed:

```bash
npm install -g firebase-tools
firebase login
firebase use --add
cd functions
npm install
cd ..
firebase deploy --only firestore:rules,hosting
```

Select Firebase project `ghartak-4ddd5` when prompted. Cloud Functions deployment may require the Blaze billing plan. Do not enable billing without reviewing the expected costs.

## Admin access
Admin access is granted only through a trusted local environment. First create/sign in to the intended admin account, copy its Firebase Authentication UID from the Firebase Console, then run:

```bash
node functions/set-admin.js FIREBASE_AUTH_UID
```

Use Firebase Admin SDK Application Default Credentials in that trusted environment. Never put service-account JSON, private keys, or admin credentials in this repository or in browser code.

## Recent GitHub code updates\n- `shopkeeper.html` now saves products under `shops/{shopkeeperUid}/products` and listens for that shop’s products and orders.\n- Admin pages approve/reject shopkeeper applications with a single admin-only Firestore batch; no callable Cloud Function is required for this flow.\n- `firestore.rules` now restricts product writes to the approved owner of an active shop.\n- These commits do not deploy anything to Firebase automatically. Publish the updated rules and deploy Functions/Hosting using the commands above.\n\n## Current limitations before launch
- The customer login and signup use Email/Password Authentication.
- Shopkeeper signup creates a pending Firestore application. Admin approval atomically updates the application and creates the shop record using admin-only Firestore permissions; the shopkeeper panel and Worker verify ownership against the active shop record, so the approval flow does not depend on Cloud Functions or shopkeeper custom claims.
- Admin and shopkeeper dashboards still contain demo/sample interactions in places. They must be connected to real Firestore data and tested before being used for real orders or payments.
- Review Firestore rules, App Check, billing alerts, and authorized domains before public launch.
