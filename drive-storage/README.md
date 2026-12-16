# GharTak private Google Drive upload bridge

This folder contains the server-side upload bridge source. It is **not connected or deployed yet**.

## What it does
- Accepts image uploads only (JPG, PNG, WEBP), up to 6 MB.
- Verifies the Firebase ID token against the GharTak Firebase project.
- Reads the caller's own `users/{uid}` profile using that same token.
- Allows only an approved `delivery` account (or `admin`).
- Saves the file into the private `GharTak Storage` Drive folder.
- Does not make files public and does not return a public Drive link.

## One-time owner setup (no Google Cloud Console changes)
1. Sign in to the Google account that owns the `GharTak Storage` folder.
2. Open [Google Apps Script](https://script.google.com/) and create a new project.
3. Copy `Code.gs` from this folder into the Apps Script editor and save.
4. In **Project Settings**, confirm the script is using the folder owner's account.
5. Run the `doPost` function is not required from the editor; use **Deploy → New deployment → Web app**.
6. Set **Execute as: Me**. Set access to **Anyone** so delivery partners can reach the endpoint; the script itself verifies Firebase login and approved role before writing.
7. Complete Google's authorization prompt for Drive and external requests.
8. Copy the Web App URL. It will be added to the GharTak app in a separate GitHub change.

## Important
- Keep the Drive folder private. Do not change its sharing settings.
- Do not put service-account keys, OAuth client secrets, passwords, or refresh tokens in this repository.
- Do not upload Aadhaar images until the app's document policy and authorized e-KYC process are finalized.
- This source has not been deployed or tested against the live Drive folder. Do not collect real documents until the web app URL is integrated and an end-to-end test succeeds.
