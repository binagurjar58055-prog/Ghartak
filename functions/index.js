const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { initializeApp } = require("firebase-admin/app");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");
const { getAuth } = require("firebase-admin/auth");

initializeApp();
const db = getFirestore();

exports.reviewShopkeeperApplication = onCall(async (request) => {
  if (!request.auth || request.auth.token.admin !== true) {
    throw new HttpsError("permission-denied", "केवल अधिकृत एडमिन यह काम कर सकता है।");
  }

  const uid = String(request.data?.uid || "");
  const decision = request.data?.decision;
  if (!uid || !["approve", "reject"].includes(decision)) {
    throw new HttpsError("invalid-argument", "सही यूज़र और निर्णय देना ज़रूरी है।");
  }

  const applicationRef = db.collection("shopkeeperApplications").doc(uid);
  const application = await applicationRef.get();
  if (!application.exists) {
    throw new HttpsError("not-found", "दुकानदार आवेदन नहीं मिला।");
  }

  if (decision === "approve") {
    const targetUser = await getAuth().getUser(uid);
    await getAuth().setCustomUserClaims(uid, { ...(targetUser.customClaims || {}), shopkeeper: true });
    await db.collection("shops").doc(uid).set({
      ownerUid: uid,
      status: "active",
      approvedAt: FieldValue.serverTimestamp()
    }, { merge: true });
  } else {
    const targetUser = await getAuth().getUser(uid);
    const claims = { ...(targetUser.customClaims || {}), shopkeeper: false };
    await getAuth().setCustomUserClaims(uid, claims);
  }

  await applicationRef.update({
    status: decision === "approve" ? "approved" : "rejected",
    reviewedAt: FieldValue.serverTimestamp(),
    reviewedBy: request.auth.uid
  });
  return { ok: true, status: decision === "approve" ? "approved" : "rejected" };
});
