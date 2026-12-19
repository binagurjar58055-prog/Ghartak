/* Cloudflare Workers deployment trigger: order dispatch auth fix. */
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

async function firestoreAdminRequest(env, path, options = {}) {
  const accessToken = await firebaseAdminAccessToken(env);
  const response = await fetch("https://firestore.googleapis.com/v1/projects/" + PROJECT_ID + "/databases/(default)/documents" + path, {
    ...options,
    headers: { authorization: "Bearer " + accessToken, "content-type": "application/json", ...(options.headers || {}) }
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error("Firestore operation failed: " + (body.error?.message || response.status));
  return body;
}
function firestoreValue(value) {
  if (!value) return null;
  if ("stringValue" in value) return value.stringValue;
  if ("booleanValue" in value) return value.booleanValue;
  if ("integerValue" in value) return Number(value.integerValue);
  if ("doubleValue" in value) return Number(value.doubleValue);
  if ("timestampValue" in value) return value.timestampValue;
  if ("mapValue" in value) return Object.fromEntries(Object.entries(value.mapValue.fields || {}).map(([k,v])=>[k,firestoreValue(v)]));
  if ("arrayValue" in value) return (value.arrayValue.values || []).map(firestoreValue);
  return null;
}
function firestoreFields(fields = {}) {
  return Object.fromEntries(Object.entries(fields).map(([k,v])=>[k,firestoreValue(v)]));
}
function toFirestoreValue(value) {
  if (typeof value === "string") return {stringValue:value};
  if (typeof value === "boolean") return {booleanValue:value};
  if (typeof value === "number") return Number.isInteger(value)?{integerValue:String(value)}:{doubleValue:value};
  if (value === null) return {nullValue:null};
  return {stringValue:String(value)};
}
async function getFirestoreDocument(env, collection, id) {
  try { return await firestoreAdminRequest(env, "/" + collection + "/" + encodeURIComponent(id)); }
  catch (error) { if (String(error.message).includes("404")) return null; throw error; }
}
async function patchFirestoreDocument(env, collection, id, fields) {
  const mask = Object.keys(fields).map(k=>"updateMask.fieldPaths="+encodeURIComponent(k)).join("&");
  const body = {fields:Object.fromEntries(Object.entries(fields).map(([k,v])=>[k,/(At|UpdatedAt)$/.test(k) && typeof v==="string" ? {timestampValue:v} : toFirestoreValue(v)]))};
  return firestoreAdminRequest(env, "/" + collection + "/" + encodeURIComponent(id) + "?" + mask, {method:"PATCH",body:JSON.stringify(body)});
}
async function loadDispatchCandidates(env, order, privateOrder) {
  if (order.shopkeeperUid && order.shopSelectionMode === 'manual') {
    const chosen = await getFirestoreDocument(env,"shops",order.shopkeeperUid);
    if (!chosen) throw new Error("Selected shop was not found");
    const shop = firestoreFields(chosen.fields);
    if (shop.status !== "active" || shop.subscriptionActive !== true || shop.shopOpen === false) throw new Error("Selected shop is not active or subscribed");
    return [{uid:order.shopkeeperUid,name:shop.shopName || order.shopName || "GharTak दुकान"}];
  }
  const query = {structuredQuery:{
    from:[{collectionId:"shops"}],
    where:{compositeFilter:{op:"AND",filters:[
      {fieldFilter:{field:{fieldPath:"subscriptionActive"},op:"EQUAL",value:{booleanValue:true}}},
      {fieldFilter:{field:{fieldPath:"status"},op:"EQUAL",value:{stringValue:"active"}}}
    ]}},
    limit:100
  }};
  const results = await firestoreAdminRequest(env,":runQuery",{method:"POST",body:JSON.stringify(query)});
  const shops = results.map(row=>row.document).filter(Boolean).map(doc=>({uid:doc.name.split("/").pop(),...firestoreFields(doc.fields)}))
    .filter(shop=>shop.shopOpen!==false && typeof shop.latitude==="number" && typeof shop.longitude==="number");
  const lat=privateOrder.deliveryLatitude, lon=privateOrder.deliveryLongitude;
  if(typeof lat!=="number" || typeof lon!=="number") throw new Error("Customer delivery location is required to find nearby shops");
  const distance=(shop)=>{const rad=x=>x*Math.PI/180;const dLat=rad(shop.latitude-lat),dLon=rad(shop.longitude-lon);const a=Math.sin(dLat/2)**2+Math.cos(rad(lat))*Math.cos(rad(shop.latitude))*Math.sin(dLon/2)**2;return 6371000*2*Math.atan2(Math.sqrt(a),Math.sqrt(1-a));};
  shops.sort((a,b)=>{const at=Date.parse(a.subscriptionStartedAt||"")||0,bt=Date.parse(b.subscriptionStartedAt||"")||0;return at-bt;});
  if(shops.length>1){const first=shops.shift();shops.sort((a,b)=>distance(a)-distance(b));shops.unshift(first);}
  return shops.map(shop=>({uid:shop.uid,name:shop.shopName||"GharTak दुकान"}));
}
async function beginOrderDispatch(env, uid, orderId) {
  const orderDoc=await getFirestoreDocument(env,"orders",orderId);
  if(!orderDoc) throw new Error("Order not found");
  const order=firestoreFields(orderDoc.fields);
  if(order.customerUid!==uid) throw new Error("Order does not belong to this customer");
  if(order.status!=="placed" || order.deliveryUid) throw new Error("Order is not eligible for dispatch");
  const privateDoc=await getFirestoreDocument(env,"privateOrders",orderId);
  if(!privateDoc) throw new Error("Private delivery record is unavailable");
  const privateOrder=firestoreFields(privateDoc.fields);
  const candidates=await loadDispatchCandidates(env,order,privateOrder);
  if(!candidates.length) throw new Error("No active subscribed shops are available");
  const id=env.ORDER_COORDINATOR.idFromName("order-"+orderId);
  const coordinator=env.ORDER_COORDINATOR.get(id);
  const response=await coordinator.fetch("https://coordinator/start",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({orderId,candidates})});
  const result=await response.json();
  if(!response.ok) throw new Error(result.error||"Order dispatch could not start");
  return result;
}
async function acceptDispatchedOrder(env, shopUid, orderId) {
  const id=env.ORDER_COORDINATOR.idFromName("order-"+orderId);
  const coordinator=env.ORDER_COORDINATOR.get(id);
  const response=await coordinator.fetch("https://coordinator/accept",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({orderId,shopUid})});
  const result=await response.json();
  if(!response.ok) throw new Error(result.error||"Order could not be accepted");
  return result;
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
        ["/v1/auth/verify", "/v1/auth/verify-shopkeeper", "/v1/membership/create-order", "/v1/membership/verify-payment", "/v1/orders/dispatch", "/v1/orders/accept"].includes(url.pathname)) {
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


    if (request.method === "POST" && ["/v1/orders/dispatch","/v1/orders/accept"].includes(url.pathname)) {
      if (origin && !ALLOWED_ORIGINS.has(origin)) return json({ok:false,error:"Origin not allowed"},403);
      const authorization=request.headers.get("authorization")||"";
      const match=authorization.match(/^Bearer\s+(.+)$/i);
      if(!match) return json({ok:false,error:"Authentication required"},401,cors);
      try {
        const identity=await verifyFirebaseIdToken(match[1]);
        const payload=await request.json();
        if(typeof payload.orderId!=="string" || payload.orderId.length>150) throw new Error("Invalid order ID");
        let result;
        if(url.pathname==="/v1/orders/dispatch") {
          result=await beginOrderDispatch(env,identity.uid,payload.orderId);
        } else {
          await verifyActiveShopkeeper(match[1]);
          result=await acceptDispatchedOrder(env,identity.uid,payload.orderId);
        }
        return json({ok:true,...result},200,cors);
      } catch(error) {
        return json({ok:false,error:error.message||"Order operation failed"},400,cors);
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
          stage: "durable-order-dispatch-enabled",
          orderCoordinatorConfigured: true,
          coordinator: result,
          firebaseTokenVerification: "configured",
          orderDispatchEnabled: true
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
    this.ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS order_dispatch (order_id TEXT PRIMARY KEY, candidates TEXT NOT NULL, current_index INTEGER NOT NULL, stage TEXT NOT NULL, state TEXT NOT NULL, updated_at INTEGER NOT NULL)");
  }
  async assignCurrent(orderId, candidates, index) {
    const shop=candidates[index];
    await patchFirestoreDocument(this.env,"orders",orderId,{shopkeeperUid:shop.uid,shopName:shop.name,dispatchStatus:"waiting",dispatchAttempt:index+1,dispatchUpdatedAt:new Date().toISOString()});
    this.ctx.storage.sql.exec("UPDATE order_dispatch SET current_index=?, stage='first', state='waiting', updated_at=? WHERE order_id=?",index,Date.now(),orderId);
    await this.ctx.storage.setAlarm(Date.now()+20000);
    return shop;
  }
  async fetch(request) {
    const url=new URL(request.url);
    if(request.method==="GET" && url.pathname==="/health") return json({ok:true,service:"GharTak order coordinator",stage:"durable-order-timers-ready",storage:"sqlite",timersEnabled:true});
    if(request.method==="POST" && url.pathname==="/start") {
      const body=await request.json();
      if(typeof body.orderId!=="string" || !Array.isArray(body.candidates) || !body.candidates.length) return json({ok:false,error:"Invalid dispatch request"},400);
      const existing=this.ctx.storage.sql.exec("SELECT state FROM order_dispatch WHERE order_id=?",body.orderId).toArray();
      if(existing.length && existing[0].state==="waiting") return json({ok:true,alreadyStarted:true});
      const candidates=body.candidates.slice(0,100);
      this.ctx.storage.sql.exec("INSERT INTO order_dispatch(order_id,candidates,current_index,stage,state,updated_at) VALUES(?,?,0,'first','waiting',?) ON CONFLICT(order_id) DO UPDATE SET candidates=excluded.candidates,current_index=0,stage='first',state='waiting',updated_at=excluded.updated_at",body.orderId,JSON.stringify(candidates),Date.now());
      const shop=await this.assignCurrent(body.orderId,candidates,0);
      return json({ok:true,started:true,currentShop:shop.name,attempt:1,windowSeconds:20});
    }
    if(request.method==="POST" && url.pathname==="/accept") {
      const body=await request.json();
      const rows=this.ctx.storage.sql.exec("SELECT candidates,current_index,state FROM order_dispatch WHERE order_id=?",body.orderId).toArray();
      if(!rows.length || rows[0].state!=="waiting") return json({ok:false,error:"This order is no longer waiting"},409);
      const candidates=JSON.parse(rows[0].candidates), current=candidates[rows[0].current_index];
      if(!current || current.uid!==body.shopUid) return json({ok:false,error:"Order is assigned to another shop"},403);
      const orderDoc=await getFirestoreDocument(this.env,"orders",body.orderId);
      if(!orderDoc) return json({ok:false,error:"Order not found"},404);
      const order=firestoreFields(orderDoc.fields);
      if(order.status!=="placed" || order.shopkeeperUid!==body.shopUid) return json({ok:false,error:"Order is no longer available"},409);
      await patchFirestoreDocument(this.env,"orders",body.orderId,{status:"accepted",acceptedBy:body.shopUid,acceptedAt:new Date().toISOString(),dispatchStatus:"accepted",updatedAt:new Date().toISOString()});
      this.ctx.storage.sql.exec("UPDATE order_dispatch SET state='accepted',stage='done',updated_at=? WHERE order_id=?",Date.now(),body.orderId);
      await this.ctx.storage.deleteAlarm();
      return json({ok:true,accepted:true});
    }
    return json({ok:false,error:"Coordinator endpoint not configured"},404);
  }
  async alarm() {
    const rows=this.ctx.storage.sql.exec("SELECT order_id,candidates,current_index,stage,state FROM order_dispatch WHERE state='waiting'").toArray();
    if(!rows.length) return;
    const row=rows[0], candidates=JSON.parse(row.candidates);
    if(row.stage==="first") {
      this.ctx.storage.sql.exec("UPDATE order_dispatch SET stage='second',updated_at=? WHERE order_id=?",Date.now(),row.order_id);
      await patchFirestoreDocument(this.env,"orders",row.order_id,{dispatchStatus:"pending",dispatchUpdatedAt:new Date().toISOString()});
      await this.ctx.storage.setAlarm(Date.now()+20000);
      return;
    }
    const nextIndex=row.current_index+1;
    if(nextIndex>=candidates.length) {
      this.ctx.storage.sql.exec("UPDATE order_dispatch SET state='exhausted',stage='done',updated_at=? WHERE order_id=?",Date.now(),row.order_id);
      await patchFirestoreDocument(this.env,"orders",row.order_id,{dispatchStatus:"no_shop_accepted",dispatchUpdatedAt:new Date().toISOString()});
      return;
    }
    await this.assignCurrent(row.order_id,candidates,nextIndex);
  }
}
