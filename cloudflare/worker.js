const PROJECT_ID = "ghartak-4ddd5";
const ALLOWED_ORIGINS = new Set([
  "https://ghartak-4ddd5.web.app",
  "https://ghartak-4ddd5.firebaseapp.com"
]);
const GOOGLE_JWKS_URL =
  "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com";

let signingCertsCache = null;
let signingCertsExpiresAt = 0;

const json = (data, status = 200, extraHeaders = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders
    }
  });

function corsHeaders(origin) {
  if (!origin || !ALLOWED_ORIGINS.has(origin)) return {};
  return {
    "access-control-allow-origin": origin,
    "access-control-allow-methods": "POST, OPTIONS",
    "access-control-allow-headers": "Authorization, Content-Type",
    "access-control-max-age": "600",
    "vary": "Origin"
  };
}

function decodeBase64Url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function readDerElement(bytes, offset) {
  const tag = bytes[offset];
  let length = bytes[offset + 1];
  let cursor = offset + 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4) throw new Error("Invalid certificate length");
    length = 0;
    for (let i = 0; i < count; i++) length = (length * 256) + bytes[cursor++];
  }
  const end = cursor + length;
  if (end > bytes.length) throw new Error("Invalid certificate bounds");
  return { tag, start: offset, contentStart: cursor, end };
}

function certificateSubjectPublicKeyInfo(pem) {
  const base64 = pem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s/g, "");
  const der = decodeBase64Url(base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, ""));
  const certificate = readDerElement(der, 0);
  if (certificate.tag !== 0x30) throw new Error("Invalid certificate");

  const tbs = readDerElement(der, certificate.contentStart);
  if (tbs.tag !== 0x30) throw new Error("Invalid certificate body");
  let cursor = tbs.contentStart;
  let field = readDerElement(der, cursor);
  if (field.tag === 0xa0) {
    cursor = field.end;
    field = readDerElement(der, cursor);
  }
  // serial, signature, issuer, validity and subject precede the SPKI.
  for (let i = 0; i < 5; i++) {
    cursor = field.end;
    field = readDerElement(der, cursor);
  }
  if (field.tag !== 0x30) throw new Error("Missing certificate public key");
  return der.slice(field.start, field.end);
}

async function getGoogleSigningCerts() {
  if (signingCertsCache && Date.now() < signingCertsExpiresAt) return signingCertsCache;

  const response = await fetch(GOOGLE_JWKS_URL, {
    headers: { "accept": "application/json" }
  });
  if (!response.ok) throw new Error("Signing certificates unavailable");

  const certs = await response.json();
  const cacheControl = response.headers.get("cache-control") || "";
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const maxAgeSeconds = maxAgeMatch ? Number(maxAgeMatch[1]) : 3600;
  signingCertsCache = certs;
  signingCertsExpiresAt = Date.now() + Math.max(60, Math.min(maxAgeSeconds, 86400)) * 1000;
  return signingCertsCache;
}

async function verifyFirebaseIdToken(token) {
  if (typeof token !== "string" || token.length > 12000) {
    throw new Error("Invalid token");
  }

  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Invalid token");

  const header = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[0])));
  const claims = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[1])));
  if (header.alg !== "RS256" || typeof header.kid !== "string") {
    throw new Error("Invalid token header");
  }

  const now = Math.floor(Date.now() / 1000);
  if (
    claims.aud !== PROJECT_ID ||
    claims.iss !== "https://securetoken.google.com/" + PROJECT_ID ||
    typeof claims.sub !== "string" ||
    claims.sub.length < 1 ||
    claims.sub.length > 128 ||
    !Number.isFinite(claims.exp) ||
    !Number.isFinite(claims.iat) ||
    !Number.isFinite(claims.auth_time) ||
    claims.exp <= now ||
    claims.iat > now + 300 ||
    claims.auth_time > now + 300
  ) {
    throw new Error("Invalid token claims");
  }

  const certs = await getGoogleSigningCerts();
  const certificate = certs[header.kid];
  if (typeof certificate !== "string") throw new Error("Unknown signing key");
  const spki = certificateSubjectPublicKeyInfo(certificate);

  const publicKey = await crypto.subtle.importKey(
    "spki",
    spki,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );

  const signingInput = new TextEncoder().encode(parts[0] + "." + parts[1]);
  const signature = decodeBase64Url(parts[2]);
  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    signature,
    signingInput
  );
  if (!valid) throw new Error("Invalid token signature");

  return { uid: claims.sub, shopkeeper: claims.shopkeeper === true };
}

async function verifyActiveShopkeeper(token) {
  const identity = await verifyFirebaseIdToken(token);
  if (identity.shopkeeper !== true) throw new Error("Shopkeeper claim required");
  const endpoint =
    "https://firestore.googleapis.com/v1/projects/" + PROJECT_ID +
    "/databases/(default)/documents/shops/" + encodeURIComponent(identity.uid);

  const response = await fetch(endpoint, {
    headers: { "authorization": "Bearer " + token }
  });
  if (!response.ok) throw new Error("Shop record unavailable");

  const document = await response.json();
  const fields = document.fields || {};
  const ownerUid = fields.ownerUid && fields.ownerUid.stringValue;
  const status = fields.status && fields.status.stringValue;

  if (ownerUid !== identity.uid || status !== "active") {
    throw new Error("Not an active shopkeeper");
  }
  return true;
}


function base64UrlEncode(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function utf8Base64Url(value) {
  return base64UrlEncode(new TextEncoder().encode(value));
}
async function hmacSha256(secret, message) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
}
function bytesToHex(bytes) { return [...bytes].map(x=>x.toString(16).padStart(2,"0")).join(""); }
async function firebaseAdminAccessToken(env) {
  if (!env.FIREBASE_SERVICE_ACCOUNT_JSON) throw new Error("Firebase Admin credential is not configured");
  const account = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  const now = Math.floor(Date.now()/1000);
  const header = utf8Base64Url(JSON.stringify({alg:"RS256",typ:"JWT"}));
  const claims = utf8Base64Url(JSON.stringify({iss:account.client_email,scope:"https://www.googleapis.com/auth/datastore",aud:"https://oauth2.googleapis.com/token",iat:now,exp:now+3600}));
  const unsigned = header+"."+claims;
  const pem = account.private_key.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g,"");
  const der = Uint8Array.from(atob(pem),c=>c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8",der,{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5",key,new TextEncoder().encode(unsigned)));
  const assertion = unsigned+"."+base64UrlEncode(sig);
  const body = new URLSearchParams({grant_type:"urn:ietf:params:oauth:grant-type:jwt-bearer",assertion});
  const response = await fetch("https://oauth2.googleapis.com/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body});
  if(!response.ok) throw new Error("Firebase Admin token request failed");
  return (await response.json()).access_token;
}
async function updatePaidShopSubscription(env, uid) {
  const accessToken = await firebaseAdminAccessToken(env);
  const endpoint = "https://firestore.googleapis.com/v1/projects/"+PROJECT_ID+"/databases/(default)/documents/shops/"+encodeURIComponent(uid)+"?updateMask.fieldPaths=subscriptionActive&updateMask.fieldPaths=subscriptionStartedAt&updateMask.fieldPaths=subscriptionUpdatedAt&updateMask.fieldPaths=subscriptionPaymentMode";
  const now = new Date().toISOString();
  const response = await fetch(endpoint,{method:"PATCH",headers:{authorization:"Bearer "+accessToken,"content-type":"application/json"},body:JSON.stringify({fields:{
    subscriptionActive:{booleanValue:true},
    subscriptionStartedAt:{timestampValue:now},
    subscriptionUpdatedAt:{timestampValue:now},
    subscriptionPaymentMode:{stringValue:"razorpay_test"}
  }})});
  if(!response.ok) throw new Error("Shop subscription could not be updated");
}
async function createRazorpayTestOrder(env, uid) {
  if(!env.RAZORPAY_KEY_ID || !env.RAZORPAY_KEY_SECRET) throw new Error("Razorpay test keys are not configured");
  const auth = btoa(env.RAZORPAY_KEY_ID+":"+env.RAZORPAY_KEY_SECRET);
  const response = await fetch("https://api.razorpay.com/v1/orders",{method:"POST",headers:{authorization:"Basic "+auth,"content-type":"application/json"},body:JSON.stringify({amount:100,currency:"INR",receipt:"gt_test_"+uid.slice(0,12)+"_"+Date.now(),notes:{shop_uid:uid,product:"GharTak demo membership"}})});
  const data = await response.json();
  if(!response.ok || !data.id) throw new Error("Razorpay test order could not be created");
  return {id:data.id,amount:data.amount,currency:data.currency,keyId:env.RAZORPAY_KEY_ID};
}
async function verifyRazorpayTestPayment(env, uid, payload) {
  if(!env.RAZORPAY_KEY_SECRET) throw new Error("Razorpay test keys are not configured");
  const {razorpay_order_id:orderId,razorpay_payment_id:paymentId,razorpay_signature:signature}=payload;
  if(!orderId || !paymentId || !signature) throw new Error("Payment details are incomplete");
  const expected = bytesToHex(await hmacSha256(env.RAZORPAY_KEY_SECRET,orderId+"|"+paymentId));
  if(typeof signature!=="string" || signature.length!==expected.length) throw new Error("Payment signature is invalid");
  let mismatch=0;
  for(let i=0;i<expected.length;i++) mismatch|=expected.charCodeAt(i)^signature.charCodeAt(i);
  if(mismatch!==0) throw new Error("Payment signature is invalid");
  const auth=btoa(env.RAZORPAY_KEY_ID+":"+env.RAZORPAY_KEY_SECRET);
  const [paymentResponse,orderResponse]=await Promise.all([
    fetch("https://api.razorpay.com/v1/payments/"+encodeURIComponent(paymentId),{headers:{authorization:"Basic "+auth}}),
    fetch("https://api.razorpay.com/v1/orders/"+encodeURIComponent(orderId),{headers:{authorization:"Basic "+auth}})
  ]);
  const [payment,order]=await Promise.all([paymentResponse.json(),orderResponse.json()]);
  if(!paymentResponse.ok || !orderResponse.ok || payment.order_id!==orderId || payment.status!=="captured" || payment.amount!==100 || payment.currency!=="INR" || order.amount!==100 || order.currency!=="INR" || order.notes?.shop_uid!==uid) throw new Error("Captured test payment could not be verified");
  await updatePaidShopSubscription(env,uid);
  return {verified:true,subscriptionActive:true};
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("origin");
    const cors = corsHeaders(origin);

    if (request.method === "OPTIONS" &&
        ["/v1/auth/verify", "/v1/auth/verify-shopkeeper", "/v1/membership/create-order", "/v1/membership/verify-payment"].includes(url.pathname)) {
      if (!ALLOWED_ORIGINS.has(origin)) return json({ ok: false }, 403);
      return new Response(null, { status: 204, headers: cors });
    }

    if (request.method === "POST" && url.pathname === "/v1/auth/verify") {
      if (origin && !ALLOWED_ORIGINS.has(origin)) {
        return json({ ok: false, error: "Origin not allowed" }, 403);
      }

      const authorization = request.headers.get("authorization") || "";
      const match = authorization.match(/^Bearer\s+(.+)$/i);
      if (!match) return json({ ok: false, error: "Authentication required" }, 401, cors);

      try {
        await verifyFirebaseIdToken(match[1]);
        return json({ ok: true, authenticated: true }, 200, cors);
      } catch {
        return json({ ok: false, error: "Invalid or expired sign-in token" }, 401, cors);
      }
    }


    if (request.method === "POST" && url.pathname === "/v1/auth/verify-shopkeeper") {
      if (origin && !ALLOWED_ORIGINS.has(origin)) {
        return json({ ok: false, error: "Origin not allowed" }, 403);
      }

      const authorization = request.headers.get("authorization") || "";
      const match = authorization.match(/^Bearer\s+(.+)$/i);
      if (!match) return json({ ok: false, error: "Authentication required" }, 401, cors);

      try {
        await verifyActiveShopkeeper(match[1]);
        return json({ ok: true, authenticated: true, activeShopkeeper: true }, 200, cors);
      } catch {
        return json({ ok: false, error: "Active shopkeeper verification failed" }, 403, cors);
      }
    }


    if (request.method === "POST" && ["/v1/membership/create-order","/v1/membership/verify-payment"].includes(url.pathname)) {
      if (origin && !ALLOWED_ORIGINS.has(origin)) return json({ok:false,error:"Origin not allowed"},403);
      const authorization=request.headers.get("authorization")||"";
      const match=authorization.match(/^Bearer\s+(.+)$/i);
      if(!match) return json({ok:false,error:"Authentication required"},401,cors);
      try {
        const identity=await verifyFirebaseIdToken(match[1]);
        await verifyActiveShopkeeper(match[1]);
        if(url.pathname==="/v1/membership/create-order") {
          const order=await createRazorpayTestOrder(env,identity.uid);
          return json({ok:true,...order},200,cors);
        }
        const payload=await request.json();
        const result=await verifyRazorpayTestPayment(env,identity.uid,payload);
        return json({ok:true,...result},200,cors);
      } catch(error) {
        return json({ok:false,error:error.message||"Membership payment failed"},400,cors);
      }
    }

    if (request.method === "GET" && url.pathname === "/health") {
      try {
        const id = env.ORDER_COORDINATOR.idFromName("ghartak-health-check");
        const coordinator = env.ORDER_COORDINATOR.get(id);
        const response = await coordinator.fetch("https://coordinator/health");
        const result = await response.json();

        return json({
          ok: response.ok && result.ok === true,
          service: "GharTak backend",
          stage: "firebase-auth-and-shopkeeper-verification-foundation",
          orderCoordinatorConfigured: true,
          coordinator: result,
          firebaseTokenVerification: "configured",
          orderDispatchEnabled: false
        }, response.ok ? 200 : 503);
      } catch {
        return json({
          ok: false,
          service: "GharTak backend",
          stage: "firebase-token-verification-foundation",
          orderCoordinatorConfigured: true,
          firebaseTokenVerification: "configured",
          orderDispatchEnabled: false,
          error: "Durable Object health check failed"
        }, 503);
      }
    }

    return json({ ok: false, error: "Endpoint not configured" }, 404);
  }
};

// Persistent SQLite foundation. No live order data or customer details
// are accepted by this object until authorization and routing are complete.
export class OrderCoordinator {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request) {
    if (request.method === "GET" && new URL(request.url).pathname === "/health") {
      try {
        this.ctx.storage.sql.exec(
          "CREATE TABLE IF NOT EXISTS coordinator_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        );
        this.ctx.storage.sql.exec(
          "INSERT INTO coordinator_meta (key, value) VALUES ('schema', 'v1') ON CONFLICT(key) DO UPDATE SET value = excluded.value"
        );
        const rows = this.ctx.storage.sql
          .exec("SELECT value FROM coordinator_meta WHERE key = 'schema'")
          .toArray();

        return json({
          ok: rows.length === 1 && rows[0].value === "v1",
          service: "GharTak order coordinator",
          stage: "sqlite-storage-ready",
          storage: "sqlite",
          timersEnabled: false
        });
      } catch {
        return json({
          ok: false,
          service: "GharTak order coordinator",
          stage: "sqlite-storage-error",
          timersEnabled: false
        }, 503);
      }
    }

    return json({ ok: false, error: "Coordinator endpoint not configured" }, 404);
  }
}
