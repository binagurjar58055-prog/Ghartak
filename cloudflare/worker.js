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

  return { uid: claims.sub, email: typeof claims.email === "string" ? claims.email.toLowerCase() : "", emailVerified: claims.email_verified === true, shopkeeper: claims.shopkeeper === true };
}

async function verifyActiveShopkeeper(token) {
  const identity = await verifyFirebaseIdToken(token);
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
  const claims = utf8Base64Url(JSON.stringify({iss:account.client_email,scope:"https://www.googleapis.com/auth/cloud-platform",aud:"https://oauth2.googleapis.com/token",iat:now,exp:now+3600}));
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

async function firestoreAdminRequest(env, path, options = {}, accessToken = null) {
  accessToken = accessToken || await firebaseAdminAccessToken(env);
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
  if (value && typeof value === "object" && value.__timestamp) return {timestampValue:value.__timestamp};
  if (typeof value === "string") return {stringValue:value};
  if (typeof value === "boolean") return {booleanValue:value};
  if (typeof value === "number") return Number.isInteger(value)?{integerValue:String(value)}:{doubleValue:value};
  if (value === null) return {nullValue:null};
  if (Array.isArray(value)) return {arrayValue:{values:value.map(toFirestoreValue)}};
  if (typeof value === "object") return {mapValue:{fields:Object.fromEntries(Object.entries(value).map(([k,v])=>[k,toFirestoreValue(v)]))}};
  return {stringValue:String(value)};
}
async function getFirestoreDocument(env, collection, id, accessToken = null) {
  try { return await firestoreAdminRequest(env, "/" + collection + "/" + encodeURIComponent(id), {}, accessToken); }
  catch (error) { const message=String(error.message||error).toLowerCase(); if (message.includes("404") || message.includes("not found")) return null; throw error; }
}
async function patchFirestoreDocument(env, collection, id, fields) {
  const mask = Object.keys(fields).map(k=>"updateMask.fieldPaths="+encodeURIComponent(k)).join("&");
  const body = {fields:Object.fromEntries(Object.entries(fields).map(([k,v])=>[k,/(At|UpdatedAt)$/.test(k) && typeof v==="string" ? {timestampValue:v} : toFirestoreValue(v)]))};
  return firestoreAdminRequest(env, "/" + collection + "/" + encodeURIComponent(id) + "?" + mask, {method:"PATCH",body:JSON.stringify(body)});
}
async function incrementShopRejectedOrderCount(env, shopUid) {
  if(!shopUid) return;
  const document="projects/"+PROJECT_ID+"/databases/(default)/documents/shops/"+encodeURIComponent(shopUid);
  await firestoreAdminRequest(env,":commit",{method:"POST",body:JSON.stringify({writes:[{transform:{document,fieldTransforms:[{fieldPath:"rejectedOrderCount",increment:{integerValue:"1"}}]}}]})});
}
async function loadDispatchCandidates(env, order, privateOrder) {
  const lat=privateOrder.deliveryLatitude, lon=privateOrder.deliveryLongitude;
  const hasCustomerLocation=typeof lat==="number" && Number.isFinite(lat) && Math.abs(lat)<=90
    && typeof lon==="number" && Number.isFinite(lon) && Math.abs(lon)<=180;
  const shopDocuments=[];
  let pageToken=null, pageCount=0;
  do {
    const page=await firestoreAdminRequest(env,"/shops?pageSize=1000"+(pageToken?"&pageToken="+encodeURIComponent(pageToken):""));
    shopDocuments.push(...(page.documents||[]));
    pageToken=page.nextPageToken||null;
    pageCount++;
    if(pageToken&&pageCount>=100) throw new Error("Shop list is too large to safely calculate nearest-first dispatch");
  } while(pageToken);
  const shops=shopDocuments
    .map(doc=>({uid:doc.name.split("/").pop(),...firestoreFields(doc.fields)}))
    .filter(shop=>shop.status==="active" && shop.subscriptionActive===true && shop.shopOpen!==false && shop.shopOpenLocked!==true
      && typeof shop.latitude==="number" && Number.isFinite(shop.latitude) && Math.abs(shop.latitude)<=90
      && typeof shop.longitude==="number" && Number.isFinite(shop.longitude) && Math.abs(shop.longitude)<=180);
  const rad=x=>x*Math.PI/180;
  const distance=shop=>{
    if(!hasCustomerLocation) return null;
    const dLat=rad(shop.latitude-lat),dLon=rad(shop.longitude-lon);
    const a=Math.sin(dLat/2)**2+Math.cos(rad(lat))*Math.cos(rad(shop.latitude))*Math.sin(dLon/2)**2;
    return 6371000*2*Math.atan2(Math.sqrt(a),Math.sqrt(1-a));
  };
  // Without customer GPS, still dispatch instead of leaving a saved order
  // unassigned. The customer's chosen shop is moved to the front below;
  // remaining eligible shops use a stable UID order as a safe fallback.
  shops.sort((a,b)=>hasCustomerLocation
    ? distance(a)-distance(b)||a.uid.localeCompare(b.uid)
    : a.uid.localeCompare(b.uid));
  if(!shops.length) throw new Error("No active subscribed shops with a valid location are available");
  return shops.map(shop=>({uid:shop.uid,name:shop.shopName||"GharTak दुकान",distanceMeters:hasCustomerLocation?Math.round(distance(shop)):null}));
}
async function appendOrderDispatchEvent(env, orderId, event) {
 const doc=await getFirestoreDocument(env,"orders",orderId);if(!doc)return;
 const order=firestoreFields(doc.fields),history=Array.isArray(order.dispatchLog)?order.dispatchLog:[];
 history.push({...event,at:new Date().toISOString()});
 await patchFirestoreDocument(env,"orders",orderId,{dispatchLog:history.slice(-60),dispatchLastEvent:event.label||event.type||"अपडेट",dispatchLastEventAt:new Date().toISOString()});
}
async function loadDeliveryCandidates(env, shopUid) {
 const shopDoc=await getFirestoreDocument(env,"shops",shopUid);if(!shopDoc)throw new Error("Assigned shop location is unavailable");
 const shop=firestoreFields(shopDoc.fields),lat=shop.latitude,lon=shop.longitude;
 if(typeof lat!=="number"||!Number.isFinite(lat)||Math.abs(lat)>90||typeof lon!=="number"||!Number.isFinite(lon)||Math.abs(lon)>180)throw new Error("Shop location is required to find nearest delivery partners");
 const docs=[];let pageToken=null,pages=0;
 do{const page=await firestoreAdminRequest(env,"/users?pageSize=1000"+(pageToken?"&pageToken="+encodeURIComponent(pageToken):""));docs.push(...(page.documents||[]));pageToken=page.nextPageToken||null;pages++;if(pageToken&&pages>=100)throw new Error("Delivery partner list is too large");}while(pageToken);
 const now=Date.now(),rad=x=>x*Math.PI/180;
 const distance=p=>{const dLat=rad(p.deliveryLatitude-lat),dLon=rad(p.deliveryLongitude-lon),a=Math.sin(dLat/2)**2+Math.cos(rad(lat))*Math.cos(rad(p.deliveryLatitude))*Math.sin(dLon/2)**2;return 6371000*2*Math.atan2(Math.sqrt(a),Math.sqrt(1-a));};
 const people=docs.map(d=>({uid:d.name.split("/").pop(),...firestoreFields(d.fields)})).filter(p=>(p.role==="delivery"||p.deliveryActive===true)&&p.deliveryActive===true&&p.isOnline===true&&typeof p.deliveryLatitude==="number"&&Number.isFinite(p.deliveryLatitude)&&Math.abs(p.deliveryLatitude)<=90&&typeof p.deliveryLongitude==="number"&&Number.isFinite(p.deliveryLongitude)&&Math.abs(p.deliveryLongitude)<=180&&p.locationUpdatedAt&&Math.abs(now-new Date(p.locationUpdatedAt).getTime())<=180000);
 people.sort((a,b)=>distance(a)-distance(b)||a.uid.localeCompare(b.uid));
 return people.map(p=>({uid:p.uid,name:p.displayName||p.name||"डिलीवरी पार्टनर",distanceMeters:Math.round(distance(p))}));
}
async function beginOrderDispatch(env, uid, orderId) {
  const orderDoc=await getFirestoreDocument(env,"orders",orderId);
  if(!orderDoc) throw new Error("Order not found");
  const order=firestoreFields(orderDoc.fields);
  if(order.customerUid!==uid) throw new Error("Order does not belong to this customer");
  if(order.status!=="placed") throw new Error("Order is not eligible for dispatch");
  const privateDoc=await getFirestoreDocument(env,"privateOrders",orderId);
  if(!privateDoc) throw new Error("Private delivery record is unavailable");
  const privateOrder=firestoreFields(privateDoc.fields);
  const candidates=await loadDispatchCandidates(env,order,privateOrder);
  if(!candidates.length) throw new Error("No active subscribed shops are available");
  // The customer-selected shop must always receive the first offer.
  // Other eligible shops remain in nearest-first order and are tried only
  // after the selected shop rejects or its offer expires.
  const preferredShopUid=typeof order.preferredShopUid==="string" ? order.preferredShopUid : "";
  if(preferredShopUid) {
    const preferredIndex=candidates.findIndex(shop=>shop.uid===preferredShopUid);
    // If the selected shop is ineligible, keep its catalog visible and
    // route the order to the nearest eligible shop instead.
    if(preferredIndex>0) candidates.unshift(candidates.splice(preferredIndex,1)[0]);
  }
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
async function beginDeliveryDispatch(env, shopUid, orderId) {
  const orderDoc=await getFirestoreDocument(env,"orders",orderId);
  if(!orderDoc) throw new Error("Order not found");
  const order=firestoreFields(orderDoc.fields);
  if(order.status!=="dispatched" || order.packingComplete!==true) throw new Error("दुकान के Complete करने के बाद ही डिलीवरी पार्टनर भेज सकते हैं");
  if((order.acceptedBy||order.shopkeeperUid)!==shopUid) throw new Error("आप इस ऑर्डर की दुकान नहीं हैं");
  if(order.deliveryDispatchStatus==="accepted" || order.deliveryStage==="picked") return {ok:true,alreadyAccepted:true};
  try {
    const candidates=await loadDeliveryCandidates(env,shopUid);
    const coordinatorId=env.ORDER_COORDINATOR.idFromName("order-"+orderId),coordinator=env.ORDER_COORDINATOR.get(coordinatorId);
    const response=await coordinator.fetch("https://coordinator/start-delivery",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({orderId,shopUid,candidates})});
    const result=await response.json();
    if(!response.ok||!result.ok) throw new Error(result.error||"Delivery assignment failed");
    return result;
  } catch(error) {
    await patchFirestoreDocument(env,"orders",orderId,{deliveryUid:null,deliveryDispatchStatus:"no_online_delivery",deliverySirenActive:false});
    await appendOrderDispatchEvent(env,orderId,{type:"delivery_unavailable",label:"ऑर्डर Complete है, लेकिन अभी ऑनलाइन डिलीवरी पार्टनर उपलब्ध नहीं"});
    if(String(error.message||"").includes("Shop must") || String(error.message||"").includes("Order is not ready")) throw error;
    return {ok:true,noDeliveryAvailable:true};
  }
}
async function rejectDispatchedOrder(env, shopUid, orderId) {
  const id=env.ORDER_COORDINATOR.idFromName("order-"+orderId);
  const coordinator=env.ORDER_COORDINATOR.get(id);
  const response=await coordinator.fetch("https://coordinator/reject",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({orderId,shopUid})});
  const result=await response.json();
  if(!response.ok) throw new Error(result.error||"Order could not be rejected");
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


const FIREBASE_WEB_API_KEY = "AIzaSyABTFCgCKnmDYvahMqyoMS9xHA6K_yAfUk";
const DEMO_PRODUCTS = [
  ["demo_milk","दूध","dairy",60,"1 लीटर",20,"https://images.unsplash.com/photo-1563636619-e9143da7973b?w=320"],
  ["demo_curd","दही","dairy",45,"500 ग्राम",15,"https://images.unsplash.com/photo-1488477181946-6428a0291777?w=320"],
  ["demo_bread","ब्रेड","bakery",35,"1 पैकेट",18,"https://images.unsplash.com/photo-1509440159596-0249088772ff?w=320"],
  ["demo_flour","आटा","grocery",180,"5 किलो",12,"https://images.unsplash.com/photo-1627485937980-221c88ac04f9?w=320"],
  ["demo_rice","चावल","grocery",70,"1 किलो",20,"https://images.unsplash.com/photo-1586201375761-83865001e31c?w=320"],
  ["demo_lentils","अरहर दाल","grocery",140,"1 किलो",15,"https://images.unsplash.com/photo-1518977676601-b53f82aba655?w=320"],
  ["demo_oil","सरसों तेल","oil",160,"1 लीटर",12,"https://images.unsplash.com/photo-1474979266404-7eaacbcd87c5?w=320"],
  ["demo_sugar","चीनी","grocery",48,"1 किलो",25,"https://images.unsplash.com/photo-1581441363689-1f3c3c414635?w=320"],
  ["demo_salt","नमक","grocery",22,"1 किलो",30,"https://images.unsplash.com/photo-1518110925495-5fe2fda0442b?w=320"],
  ["demo_biscuits","बिस्कुट","snack",20,"1 पैकेट",40,"https://images.unsplash.com/photo-1558961363-fa8fdf82db35?w=320"],
  ["demo_soap","साबुन","care",35,"1 पीस",25,"https://images.unsplash.com/photo-1600857544200-b2f666a9a2ec?w=320"],
  ["demo_tomato","टमाटर","veg",30,"1 किलो",20,"https://images.unsplash.com/photo-1546094096-0df4bcaaa337?w=320"]
];
function randomDemoPassword() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#";
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  return Array.from(bytes, value => alphabet[value % alphabet.length]).join("");
}
async function createOrFindDemoAuthUser(email, password, displayName, accessToken) {
  const endpoint = "https://identitytoolkit.googleapis.com/v1/projects/" + PROJECT_ID + "/accounts?key=" + FIREBASE_WEB_API_KEY;
  const response = await fetch(endpoint, {
    method: "POST",
    headers: { authorization: "Bearer " + accessToken, "content-type": "application/json" },
    body: JSON.stringify({ email, password, emailVerified: true, displayName, returnSecureToken: false })
  });
  const data = await response.json().catch(() => ({}));
  if (response.ok && data.localId) return data.localId;
  if (data.error?.message === "EMAIL_EXISTS") {
    const lookup = await fetch("https://identitytoolkit.googleapis.com/v1/projects/" + PROJECT_ID + "/accounts:lookup", {
      method:"POST",
      headers:{authorization:"Bearer " + accessToken,"content-type":"application/json"},
      body:JSON.stringify({email:[email]})
    });
    const found = await lookup.json().catch(() => ({}));
    const user = found.users?.find(item => item.email?.toLowerCase() === email.toLowerCase());
    if (user?.localId) {
      const update = await fetch("https://identitytoolkit.googleapis.com/v1/projects/" + PROJECT_ID + "/accounts:update", {
        method:"POST",
        headers:{authorization:"Bearer " + accessToken,"content-type":"application/json"},
        body:JSON.stringify({localId:user.localId,password,emailVerified:true,displayName,disableUser:false})
      });
      if (update.ok) return user.localId;
    }
  }
  throw new Error("Demo login create failed for " + email + ": " + (data.error?.message || response.status));
}
async function putDemoFirestoreDocument(path, fields, writes) {
  const encoded = Object.fromEntries(Object.entries(fields).map(([key,value]) => {
    if (value && typeof value === "object" && value.__timestamp) return [key,{timestampValue:value.__timestamp}];
    return [key,toFirestoreValue(value)];
  }));
  writes.push({update:{name:"projects/" + PROJECT_ID + "/databases/(default)/documents/" + path,fields:encoded}});
}
async function commitDemoFirestoreDocuments(env, writes, accessToken) {
  const response = await fetch("https://firestore.googleapis.com/v1/projects/" + PROJECT_ID + "/databases/(default)/documents:commit", {
    method:"POST",
    headers:{authorization:"Bearer " + accessToken,"content-type":"application/json"},
    body:JSON.stringify({writes})
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error("Demo Firestore batch failed: " + (body.error?.message || response.status));
  return body;
}
async function seedGharTakDemo(env, identity) {
  if (identity.email !== "binagurjar58055@gmail.com" || identity.emailVerified !== true) {
    throw new Error("केवल सत्यापित GharTak Admin यह सेटअप चला सकता है।");
  }
  const accessToken = await firebaseAdminAccessToken(env);
  const state = await getFirestoreDocument(env,"systemConfig","demoSetup",accessToken);
  const prior = state ? firestoreFields(state.fields) : {};
  if (prior.completed === true) return { alreadyCreated:true, message:"Demo accounts पहले से बने हुए हैं।", accounts:[] };

  const definitions = [
    {key:"shop1",email:"demo1.shop@ghartak.test",name:"Demo 1 Store",role:"shopkeeper"},
    {key:"shop2",email:"demo2.shop@ghartak.test",name:"Demo 2 Store",role:"shopkeeper"},
    {key:"delivery1",email:"demo1.delivery@ghartak.test",name:"Demo 1 Delivery",role:"delivery"},
    {key:"delivery2",email:"demo2.delivery@ghartak.test",name:"Demo 2 Delivery",role:"delivery"},
    {key:"customer1",email:"demo1.customer@ghartak.test",name:"Demo 1 Customer",role:"customer"},
    {key:"customer2",email:"demo2.customer@ghartak.test",name:"Demo 2 Customer",role:"customer"}
  ];
  const now = new Date().toISOString();
  const credentials = [];
  const ids = {};
  const demoWrites = [];
  for (const item of definitions) {
    const password = randomDemoPassword();
    ids[item.key] = await createOrFindDemoAuthUser(item.email,password,item.name,accessToken);
    credentials.push({role:item.role,name:item.name,email:item.email,password});
  }
  const shopPoints = [{latitude:26.9127,longitude:75.7873},{latitude:26.9182,longitude:75.7931}];
  for (let i=0;i<2;i++) {
    const uid=ids["shop"+(i+1)], point=shopPoints[i];
    await putDemoFirestoreDocument("users/"+uid,{uid,role:"shopkeeper",displayName:"Demo "+(i+1)+" Store",email:definitions[i].email,createdAt:{__timestamp:now}},demoWrites);
    putDemoFirestoreDocument("shops/"+uid,{
      ownerUid:uid,status:"active",shopName:"Demo "+(i+1)+" Store",address:"GharTak Demo Test Shop "+(i+1)+", Jaipur, Rajasthan",
      latitude:point.latitude,longitude:point.longitude,shopOpen:true,subscriptionActive:true,
      subscriptionStartedAt:{__timestamp:now},subscriptionUpdatedAt:{__timestamp:now},subscriptionPaymentMode:"demo"
    },demoWrites);
    for (const product of DEMO_PRODUCTS) {
      putDemoFirestoreDocument("shops/"+uid+"/products/"+product[0],{
        name:product[1],category:product[2],price:product[3],unit:product[4],stock:product[5],image:product[6],
        active:true,createdAt:{__timestamp:now},updatedAt:{__timestamp:now}
      },demoWrites);
    }
  }
  for (let i=0;i<2;i++) {
    const uid=ids["delivery"+(i+1)];
    await putDemoFirestoreDocument("users/"+uid,{
      uid,role:"delivery",deliveryActive:true,displayName:"Demo "+(i+1)+" Delivery",
      email:definitions[i+2].email,phoneNumber:"+91999000000"+(i+1),
      address:"GharTak Demo Delivery Hub "+(i+1)+", Jaipur, Rajasthan",vehicleType:"bike",vehicleDetails:"Demo Bike",
      registrationCompleted:true,isOnline:true,createdAt:{__timestamp:now}
    },demoWrites);
  }
  for (let i=0;i<2;i++) {
    const uid=ids["customer"+(i+1)];
    await putDemoFirestoreDocument("users/"+uid,{
      uid,role:"customer",displayName:"Demo "+(i+1)+" Customer",email:definitions[i+4].email,
      phoneNumber:"999000001"+(i+1),address:"GharTak Demo Customer Address "+(i+1)+", Jaipur, Rajasthan",
      deliveryLatitude:26.9124+(i*0.002),deliveryLongitude:75.7870+(i*0.002),createdAt:{__timestamp:now}
    },demoWrites);
  }
  putDemoFirestoreDocument("systemConfig/demoSetup",{completed:true,createdAt:{__timestamp:now},shopCount:2,deliveryCount:2,customerCount:2,productsPerShop:DEMO_PRODUCTS.length},demoWrites);
  await commitDemoFirestoreDocuments(env,demoWrites,accessToken);
  return {created:true,counts:{shops:2,delivery:2,customers:2,productsPerShop:DEMO_PRODUCTS.length},accounts:credentials};
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("origin");
    const cors = corsHeaders(origin);

    if (request.method === "OPTIONS" &&
        ["/v1/auth/verify", "/v1/auth/verify-shopkeeper", "/v1/membership/create-order", "/v1/membership/verify-payment", "/v1/orders/dispatch", "/v1/orders/dispatch-delivery", "/v1/orders/accept", "/v1/orders/reject", "/v1/orders/accept-delivery", "/v1/orders/reject-delivery", "/v1/orders/pick-delivery", "/v1/orders/cancel", "/v1/admin/demo-setup"].includes(url.pathname)) {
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


    if (request.method === "POST" && ["/v1/orders/dispatch","/v1/orders/dispatch-delivery","/v1/orders/accept","/v1/orders/reject","/v1/orders/accept-delivery","/v1/orders/reject-delivery","/v1/orders/pick-delivery","/v1/orders/cancel"].includes(url.pathname)) {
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
        } else if(url.pathname==="/v1/orders/dispatch-delivery") {
          result=await beginDeliveryDispatch(env,identity.uid,payload.orderId);
        } else if(url.pathname==="/v1/orders/cancel") {
          const orderDoc=await getFirestoreDocument(env,"orders",payload.orderId);
          if(!orderDoc) throw new Error("Order not found");
          const order=firestoreFields(orderDoc.fields);
          if(order.customerUid!==identity.uid) throw new Error("You can only cancel your own order");
          if(order.status!=="placed" || order.acceptedAt) throw new Error("Order can only be cancelled before the shop accepts it");
          const coordinatorId=env.ORDER_COORDINATOR.idFromName("order-"+payload.orderId);
          const coordinator=env.ORDER_COORDINATOR.get(coordinatorId);
          const cancelResponse=await coordinator.fetch("https://coordinator/cancel",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({orderId:payload.orderId,customerUid:identity.uid})});
          const cancelResult=await cancelResponse.json();
          if(!cancelResponse.ok || !cancelResult.ok) throw new Error(cancelResult.error||"Order could not be cancelled");
          result=cancelResult;
        } else if(url.pathname==="/v1/orders/reject") {
          result=await rejectDispatchedOrder(env,identity.uid,payload.orderId);
        } else if(url.pathname==="/v1/orders/pick-delivery") {
          const coordinatorId=env.ORDER_COORDINATOR.idFromName("order-"+payload.orderId),coordinator=env.ORDER_COORDINATOR.get(coordinatorId);
          const response=await coordinator.fetch("https://coordinator/pick-delivery",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({orderId:payload.orderId,deliveryUid:identity.uid})});
          result=await response.json();if(!response.ok||!result.ok)throw new Error(result.error||"Picking confirmation failed");
        } else if(url.pathname==="/v1/orders/accept-delivery"||url.pathname==="/v1/orders/reject-delivery") {
          const coordinatorId=env.ORDER_COORDINATOR.idFromName("order-"+payload.orderId),coordinator=env.ORDER_COORDINATOR.get(coordinatorId);
          const action=url.pathname.endsWith("accept-delivery")?"accept-delivery":"reject-delivery";
          const response=await coordinator.fetch("https://coordinator/"+action,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({orderId:payload.orderId,deliveryUid:identity.uid})});
          result=await response.json();if(!response.ok||!result.ok)throw new Error(result.error||"Delivery response failed");
        } else {
          result=await acceptDispatchedOrder(env,identity.uid,payload.orderId);
          if(result.accepted) {
            try {
              const candidates=await loadDeliveryCandidates(env,identity.uid),coordinatorId=env.ORDER_COORDINATOR.idFromName("order-"+payload.orderId),coordinator=env.ORDER_COORDINATOR.get(coordinatorId);
              const response=await coordinator.fetch("https://coordinator/start-delivery",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({orderId:payload.orderId,shopUid:identity.uid,candidates})});
              const deliveryResult=await response.json();if(!response.ok||!deliveryResult.ok)throw new Error(deliveryResult.error||"Delivery assignment failed");
              result.deliveryAssignment=deliveryResult;
            }catch(deliveryError){
              await patchFirestoreDocument(env,"orders",payload.orderId,{deliveryUid:null,deliveryDispatchStatus:"no_online_delivery",deliverySirenActive:false});
              await appendOrderDispatchEvent(env,payload.orderId,{type:"delivery_unavailable",label:"ऑर्डर स्वीकार हुआ, लेकिन ऑनलाइन डिलीवरी पार्टनर उपलब्ध नहीं"});
              result.deliveryAssignment={noDeliveryAvailable:true};
            }
          }
        }
        return json({ok:true,...result},200,cors);
      } catch(error) {
        return json({ok:false,error:error.message||"Order operation failed"},400,cors);
      }
    }


    if (request.method === "POST" && url.pathname === "/v1/admin/demo-setup") {
      if (origin && !ALLOWED_ORIGINS.has(origin)) return json({ok:false,error:"Origin not allowed"},403);
      const authorization=request.headers.get("authorization")||"";
      const match=authorization.match(/^Bearer\s+(.+)$/i);
      if(!match) return json({ok:false,error:"Authentication required"},401,cors);
      try {
        const identity=await verifyFirebaseIdToken(match[1]);
        const result=await seedGharTakDemo(env,identity);
        return json({ok:true,...result},200,cors);
      } catch(error) {
        return json({ok:false,error:error.message||"Demo setup failed"},403,cors);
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
    // Update coordinator state before exposing the new shop assignment in Firestore.
    this.ctx.storage.sql.exec("UPDATE order_dispatch SET current_index=?, stage='first', state='waiting', updated_at=? WHERE order_id=?",index,Date.now(),orderId);
    await patchFirestoreDocument(this.env,"orders",orderId,{shopkeeperUid:shop.uid,shopName:shop.name,dispatchStatus:"waiting",dispatchSirenActive:true,dispatchAttempt:index+1,dispatchUpdatedAt:new Date().toISOString()});
    await appendOrderDispatchEvent(this.env,orderId,{type:"shop_offer",label:"दुकान को ऑर्डर भेजा",recipient:shop.name,recipientUid:shop.uid,attempt:index+1,distanceMeters:shop.distanceMeters});
    await this.ctx.storage.setAlarm(Date.now()+20000);
    return shop;
  }
  async assignCurrentDelivery(orderId,candidates,index) {
    const person=candidates[index];
    this.ctx.storage.sql.exec("UPDATE order_dispatch SET current_index=?,stage='delivery_first',state='waiting',updated_at=? WHERE order_id=?",index,Date.now(),orderId);
    await patchFirestoreDocument(this.env,"orders",orderId,{deliveryUid:person.uid,deliveryName:person.name,deliveryDispatchStatus:"waiting",deliverySirenActive:true,deliveryDispatchAttempt:index+1,deliveryDistanceMeters:person.distanceMeters,deliveryDispatchUpdatedAt:new Date().toISOString()});
    await appendOrderDispatchEvent(this.env,orderId,{type:"delivery_offer",label:"डिलीवरी ऑर्डर भेजा",recipient:person.name,recipientUid:person.uid,attempt:index+1,distanceMeters:person.distanceMeters});
    await this.ctx.storage.setAlarm(Date.now()+20000);return person;
  }
  async fetch(request) {
    const url=new URL(request.url);
    if(request.method==="GET" && url.pathname==="/health") return json({ok:true,service:"GharTak order coordinator",stage:"durable-order-timers-ready",storage:"sqlite",timersEnabled:true});
    if(request.method==="POST" && url.pathname==="/start") {
      const body=await request.json();
      if(typeof body.orderId!=="string" || !Array.isArray(body.candidates) || !body.candidates.length) return json({ok:false,error:"Invalid dispatch request"},400);
      const existing=this.ctx.storage.sql.exec("SELECT state,current_index,candidates FROM order_dispatch WHERE order_id=?",body.orderId).toArray();
      if(existing.length) {
        const row=existing[0], saved=JSON.parse(row.candidates), current=saved[row.current_index];
        return json({ok:true,alreadyStarted:true,state:row.state,currentShop:current?.name||null,attempt:row.current_index+1});
      }
      const candidates=body.candidates.slice(0,500);
      this.ctx.storage.sql.exec("INSERT INTO order_dispatch(order_id,candidates,current_index,stage,state,updated_at) VALUES(?,?,0,'first','waiting',?)",body.orderId,JSON.stringify(candidates),Date.now());
      const shop=await this.assignCurrent(body.orderId,candidates,0);
      return json({ok:true,started:true,currentShop:shop.name,attempt:1,windowSeconds:20});
    }
    if(request.method==="POST" && url.pathname==="/start-delivery") {
      const body=await request.json();
      if(typeof body.orderId!=="string"||typeof body.shopUid!=="string"||!Array.isArray(body.candidates))return json({ok:false,error:"Invalid delivery dispatch request"},400);
      let rows=this.ctx.storage.sql.exec("SELECT state,stage FROM order_dispatch WHERE order_id=?",body.orderId).toArray();
      const orderDoc=await getFirestoreDocument(this.env,"orders",body.orderId);
      if(!orderDoc)return json({ok:false,error:"Order not found"},404);
      const order=firestoreFields(orderDoc.fields);
      if(!["accepted","preparing","dispatched"].includes(order.status))return json({ok:false,error:"Shop must accept order first"},409);
      if((order.acceptedBy||order.shopkeeperUid)!==body.shopUid)return json({ok:false,error:"Order shop assignment mismatch"},403);
      // Admin/manual assignments may not have a normal shop-dispatch queue row.
      // Recreate the accepted state so immediate delivery offers work for them too.
      if(!rows.length){
        this.ctx.storage.sql.exec("INSERT INTO order_dispatch(order_id,candidates,current_index,stage,state,updated_at) VALUES(?,?,0,'done','accepted',?)",body.orderId,"[]",Date.now());
        rows=this.ctx.storage.sql.exec("SELECT state,stage FROM order_dispatch WHERE order_id=?",body.orderId).toArray();
      }
      if(order.deliveryDispatchStatus==="accepted"||order.deliveryStage==="picked")return json({ok:true,alreadyAccepted:true});
      if(rows[0].state==="waiting"&&String(rows[0].stage).startsWith("delivery_"))return json({ok:true,alreadyStarted:true});
      if(!["accepted","exhausted"].includes(rows[0].state))return json({ok:false,error:"Order is not ready for delivery dispatch"},409);
      if(rows[0].state==="exhausted")this.ctx.storage.sql.exec("UPDATE order_dispatch SET state='accepted',stage='done',updated_at=? WHERE order_id=?",Date.now(),body.orderId);
      if(!body.candidates.length){this.ctx.storage.sql.exec("UPDATE order_dispatch SET stage='done',updated_at=? WHERE order_id=?",Date.now(),body.orderId);await patchFirestoreDocument(this.env,"orders",body.orderId,{deliveryUid:null,deliveryDispatchStatus:"no_online_delivery",deliverySirenActive:false});await appendOrderDispatchEvent(this.env,body.orderId,{type:"delivery_unavailable",label:"कोई ऑनलाइन डिलीवरी पार्टनर उपलब्ध नहीं"});return json({ok:true,noDeliveryAvailable:true});}
      const candidates=body.candidates.slice(0,500);
      this.ctx.storage.sql.exec("UPDATE order_dispatch SET candidates=?,current_index=0,stage='delivery_first',state='waiting',updated_at=? WHERE order_id=?",JSON.stringify(candidates),Date.now(),body.orderId);
      const person=await this.assignCurrentDelivery(body.orderId,candidates,0);
      return json({ok:true,started:true,currentDelivery:person.name,attempt:1,windowSeconds:30});
    }
    if(request.method==="POST" && url.pathname==="/cancel") {
      const body=await request.json();
      if(typeof body.orderId!=="string" || typeof body.customerUid!=="string") return json({ok:false,error:"Invalid cancellation request"},400);
      const orderDoc=await getFirestoreDocument(this.env,"orders",body.orderId);
      if(!orderDoc) return json({ok:false,error:"Order not found"},404);
      const order=firestoreFields(orderDoc.fields);
      if(order.customerUid!==body.customerUid) return json({ok:false,error:"Order owner mismatch"},403);
      if(order.status!=="placed" || order.acceptedAt) return json({ok:false,error:"Order can only be cancelled before shop acceptance"},409);
      this.ctx.storage.sql.exec("UPDATE order_dispatch SET state='cancelled',stage='done',updated_at=? WHERE order_id=?",Date.now(),body.orderId);
      await this.ctx.storage.deleteAlarm();
      await patchFirestoreDocument(this.env,"orders",body.orderId,{status:"cancelled",dispatchStatus:"cancelled",dispatchSirenActive:false,updatedAt:new Date().toISOString()});
      return json({ok:true,cancelled:true});
    }
    if(request.method==="POST" && url.pathname==="/reject") {
      const body=await request.json();
      const orderDoc=await getFirestoreDocument(this.env,"orders",body.orderId);
      if(!orderDoc) return json({ok:false,error:"Order not found"},404);
      const order=firestoreFields(orderDoc.fields);
      if(order.status!=="placed" || order.shopkeeperUid!==body.shopUid) return json({ok:false,error:"Order is no longer available or assigned to this shop"},409);
      let rows=this.ctx.storage.sql.exec("SELECT candidates,current_index,state FROM order_dispatch WHERE order_id=?",body.orderId).toArray();
      // Recover the dispatch queue if Firestore shows this shop is assigned but
      // the Durable Object queue is missing (for example after an interrupted dispatch).
      if(!rows.length) {
        const privateDoc=await getFirestoreDocument(this.env,"privateOrders",body.orderId);
        if(!privateDoc) return json({ok:false,error:"Private delivery record is unavailable"},409);
        const candidates=await loadDispatchCandidates(this.env,order,firestoreFields(privateDoc.fields));
        const assignedIndex=candidates.findIndex(shop=>shop.uid===body.shopUid);
        if(assignedIndex<0) return json({ok:false,error:"This shop is no longer eligible for this order"},409);
        if(assignedIndex>0) candidates.unshift(candidates.splice(assignedIndex,1)[0]);
        this.ctx.storage.sql.exec("INSERT INTO order_dispatch(order_id,candidates,current_index,stage,state,updated_at) VALUES(?,?,0,'first','waiting',?)",body.orderId,JSON.stringify(candidates),Date.now());
        await this.assignCurrent(body.orderId,candidates,0);
        rows=this.ctx.storage.sql.exec("SELECT candidates,current_index,state FROM order_dispatch WHERE order_id=?",body.orderId).toArray();
      }
      if(!rows.length || rows[0].state!=="waiting") return json({ok:false,error:"Order is no longer waiting for this shop"},409);
      const candidates=JSON.parse(rows[0].candidates), current=candidates[rows[0].current_index];
      if(!current || current.uid!==body.shopUid) return json({ok:false,error:"Order is assigned to another shop"},403);
      this.ctx.storage.sql.exec("UPDATE order_dispatch SET state='routing',stage='done',updated_at=? WHERE order_id=? AND state='waiting'",Date.now(),body.orderId);
      await this.ctx.storage.deleteAlarm();
      await incrementShopRejectedOrderCount(this.env,body.shopUid);
      await patchFirestoreDocument(this.env,"orders",body.orderId,{dispatchStatus:"pending",dispatchSirenActive:false,dispatchUpdatedAt:new Date().toISOString()});
      const nextIndex=rows[0].current_index+1;
      if(nextIndex>=candidates.length) {
        this.ctx.storage.sql.exec("UPDATE order_dispatch SET state='exhausted',stage='done',updated_at=? WHERE order_id=?",Date.now(),body.orderId);
        await patchFirestoreDocument(this.env,"orders",body.orderId,{shopkeeperUid:null,dispatchStatus:"no_shop_accepted",dispatchSirenActive:false,dispatchUpdatedAt:new Date().toISOString()});
        return json({ok:true,rejected:true,noMoreShops:true});
      }
      const shop=await this.assignCurrent(body.orderId,candidates,nextIndex);
      return json({ok:true,rejected:true,nextShop:shop.name,attempt:nextIndex+1});
    }
    if(request.method==="POST" && url.pathname==="/reject-delivery") {
      const body=await request.json(),rows=this.ctx.storage.sql.exec("SELECT candidates,current_index,state,stage FROM order_dispatch WHERE order_id=?",body.orderId).toArray();
      if(!rows.length||rows[0].state!=="waiting"||!String(rows[0].stage).startsWith("delivery_"))return json({ok:false,error:"Delivery offer is no longer waiting"},409);
      const candidates=JSON.parse(rows[0].candidates),current=candidates[rows[0].current_index];
      if(!current||current.uid!==body.deliveryUid)return json({ok:false,error:"Order assigned to another delivery partner"},403);
      const orderDoc=await getFirestoreDocument(this.env,"orders",body.orderId);if(!orderDoc)return json({ok:false,error:"Order not found"},404);
      const order=firestoreFields(orderDoc.fields);if(order.deliveryUid!==body.deliveryUid)return json({ok:false,error:"Delivery assignment changed"},409);
      this.ctx.storage.sql.exec("UPDATE order_dispatch SET state='routing',stage='done',updated_at=? WHERE order_id=? AND state='waiting'",Date.now(),body.orderId);await this.ctx.storage.deleteAlarm();
      await appendOrderDispatchEvent(this.env,body.orderId,{type:"delivery_rejected",label:"डिलीवरी पार्टनर ने मना किया",recipient:current.name,recipientUid:current.uid,attempt:rows[0].current_index+1});
      const nextIndex=rows[0].current_index+1;
      if(nextIndex>=candidates.length){this.ctx.storage.sql.exec("UPDATE order_dispatch SET state='exhausted',stage='done',updated_at=? WHERE order_id=?",Date.now(),body.orderId);await patchFirestoreDocument(this.env,"orders",body.orderId,{deliveryUid:null,deliveryDispatchStatus:"no_online_delivery",deliverySirenActive:false});await appendOrderDispatchEvent(this.env,body.orderId,{type:"delivery_unavailable",label:"सभी उपलब्ध डिलीवरी पार्टनर ने मना किया"});return json({ok:true,rejected:true,noMoreDelivery:true});}
      const person=await this.assignCurrentDelivery(body.orderId,candidates,nextIndex);return json({ok:true,rejected:true,nextDelivery:person.name,attempt:nextIndex+1});
    }
    if(request.method==="POST" && url.pathname==="/accept-delivery") {
      const body=await request.json(),rows=this.ctx.storage.sql.exec("SELECT candidates,current_index,state,stage FROM order_dispatch WHERE order_id=?",body.orderId).toArray();
      if(!rows.length||rows[0].state!=="waiting"||!String(rows[0].stage).startsWith("delivery_"))return json({ok:false,error:"Delivery offer is no longer available"},409);
      const candidates=JSON.parse(rows[0].candidates),current=candidates[rows[0].current_index];
      if(!current||current.uid!==body.deliveryUid)return json({ok:false,error:"Order assigned to another delivery partner"},403);
      const orderDoc=await getFirestoreDocument(this.env,"orders",body.orderId);if(!orderDoc)return json({ok:false,error:"Order not found"},404);
      const order=firestoreFields(orderDoc.fields);if(order.deliveryUid!==body.deliveryUid)return json({ok:false,error:"Delivery assignment changed"},409);
      this.ctx.storage.sql.exec("UPDATE order_dispatch SET state='accepted',stage='done',updated_at=? WHERE order_id=?",Date.now(),body.orderId);await this.ctx.storage.deleteAlarm();
      await patchFirestoreDocument(this.env,"orders",body.orderId,{deliveryDispatchStatus:"accepted",deliveryAcceptedAt:new Date().toISOString(),deliverySirenActive:false,updatedAt:new Date().toISOString()});
      await appendOrderDispatchEvent(this.env,body.orderId,{type:"delivery_accepted",label:"डिलीवरी पार्टनर ने ऑर्डर स्वीकार किया",recipient:current.name,recipientUid:current.uid,attempt:rows[0].current_index+1});
      return json({ok:true,accepted:true});
    }
    if(request.method==="POST" && url.pathname==="/pick-delivery") {
      const body=await request.json(),rows=this.ctx.storage.sql.exec("SELECT state FROM order_dispatch WHERE order_id=?",body.orderId).toArray();
      const orderDoc=await getFirestoreDocument(this.env,"orders",body.orderId);if(!orderDoc)return json({ok:false,error:"Order not found"},404);
      const order=firestoreFields(orderDoc.fields);
      // Legacy dispatched orders may have a deliveryUid but lack the accepted
      // dispatch flag/coordinator row. The authenticated assigned partner can
      // safely continue that already-routed order to Picking.
      if(order.deliveryUid!==body.deliveryUid)return json({ok:false,error:"यह ऑर्डर आपके नाम पर नहीं है"},403);
      if(order.status!=="dispatched")return json({ok:false,error:"दुकान के Complete करने के बाद ही Picking कर सकते हैं"},409);
      if(rows.length && !["accepted","waiting"].includes(rows[0].state))return json({ok:false,error:"यह डिलीवरी ऑफर अब उपलब्ध नहीं है"},409);
      if(order.deliveryStage==="picked")return json({ok:true,picked:true,alreadyPicked:true});
      const pickedAt=new Date().toISOString();
      await patchFirestoreDocument(this.env,"orders",body.orderId,{deliveryDispatchStatus:"accepted",deliveryDispatchAcceptedAt:order.deliveryDispatchAcceptedAt||pickedAt,deliveryStage:"picked",deliveryPickedAt:pickedAt,updatedAt:pickedAt});
      if(rows.length)this.ctx.storage.sql.exec("UPDATE order_dispatch SET state='accepted',stage='done',updated_at=? WHERE order_id=?",Date.now(),body.orderId);
      await this.ctx.storage.deleteAlarm();
      await appendOrderDispatchEvent(this.env,body.orderId,{type:"delivery_picked",label:"डिलीवरी पार्टनर ने दुकान से सामान प्राप्त किया",recipientUid:body.deliveryUid});
      return json({ok:true,picked:true});
    }
    if(request.method==="POST" && url.pathname==="/accept") {
      const body=await request.json();
      const rows=this.ctx.storage.sql.exec("SELECT candidates,current_index,state FROM order_dispatch WHERE order_id=?",body.orderId).toArray();
      const orderDoc=await getFirestoreDocument(this.env,"orders",body.orderId);
      if(!orderDoc) return json({ok:false,error:"Order not found"},404);
      const order=firestoreFields(orderDoc.fields);
      if(order.status!=="placed" || order.shopkeeperUid!==body.shopUid) return json({ok:false,error:"Order is no longer available or assigned to this shop"},409);
      // Firestore is the live source of the current assignment. The coordinator
      // row can be absent/stale after a dispatch retry; accept only when the
      // authenticated shop UID still matches the order's assigned shop.
      if(rows.length && rows[0].state==="waiting") {
        const candidates=JSON.parse(rows[0].candidates), current=candidates[rows[0].current_index];
        if(!current || current.uid!==body.shopUid) return json({ok:false,error:"Order is assigned to another shop"},403);
      } else if(rows.length && ["accepted","cancelled"].includes(rows[0].state)) {
        return json({ok:false,error:"This order has already been completed"},409);
      }
      const shopDoc=await getFirestoreDocument(this.env,"shops",body.shopUid);
      const shop=shopDoc?firestoreFields(shopDoc.fields):{};
      const acceptedAt=new Date().toISOString();
      await patchFirestoreDocument(this.env,"orders",body.orderId,{status:"accepted",acceptedBy:body.shopUid,acceptedAt,dispatchStatus:"accepted",shopName:shop.shopName||order.shopName||"GharTak दुकान",shopAddress:shop.address||"",shopPhone:shop.alternatePhone||"",updatedAt:acceptedAt});
      const confirmedDoc=await getFirestoreDocument(this.env,"orders",body.orderId);
      const confirmedOrder=confirmedDoc?firestoreFields(confirmedDoc.fields):{};
      if(confirmedOrder.status!=="accepted" || confirmedOrder.acceptedBy!==body.shopUid) {
        throw new Error("दुकान की स्वीकृति Firestore में सेव नहीं हुई। कृपया दोबारा कोशिश करें।");
      }
      this.ctx.storage.sql.exec("UPDATE order_dispatch SET state='accepted',stage='done',updated_at=? WHERE order_id=?",Date.now(),body.orderId);
      await this.ctx.storage.deleteAlarm();
      await appendOrderDispatchEvent(this.env,body.orderId,{type:"shop_accepted",label:"दुकान ने ऑर्डर स्वीकार किया",recipient:shop.shopName||"GharTak दुकान",recipientUid:body.shopUid});
      return json({ok:true,accepted:true});
    }
    return json({ok:false,error:"Coordinator endpoint not configured"},404);
  }
  async alarm() {
    const rows=this.ctx.storage.sql.exec("SELECT order_id,candidates,current_index,stage,state FROM order_dispatch WHERE state='waiting'").toArray();
    if(!rows.length) return;
    const row=rows[0], candidates=JSON.parse(row.candidates);
    const isDelivery=String(row.stage).startsWith("delivery_");
    const firstStage=isDelivery?"delivery_first":"first",secondStage=isDelivery?"delivery_second":"second";
    if(row.stage===firstStage) {
      this.ctx.storage.sql.exec("UPDATE order_dispatch SET stage=?,updated_at=? WHERE order_id=?",secondStage,Date.now(),row.order_id);
      await patchFirestoreDocument(this.env,"orders",row.order_id,isDelivery?{deliveryDispatchStatus:"waiting",deliverySirenActive:false,deliveryDispatchUpdatedAt:new Date().toISOString()}:{dispatchStatus:"pending",dispatchSirenActive:false,dispatchUpdatedAt:new Date().toISOString()});
      await this.ctx.storage.setAlarm(Date.now()+10000);return;
    }
    const current=candidates[row.current_index];
    if(isDelivery)await appendOrderDispatchEvent(this.env,row.order_id,{type:"delivery_timeout",label:"डिलीवरी पार्टनर से जवाब नहीं मिला",recipient:current?.name,recipientUid:current?.uid,attempt:row.current_index+1});
    else{await incrementShopRejectedOrderCount(this.env,current?.uid);await appendOrderDispatchEvent(this.env,row.order_id,{type:"shop_timeout",label:"दुकान से जवाब नहीं मिला",recipient:current?.name,recipientUid:current?.uid,attempt:row.current_index+1});}
    const nextIndex=row.current_index+1;
    if(nextIndex>=candidates.length){
      this.ctx.storage.sql.exec("UPDATE order_dispatch SET state='exhausted',stage='done',updated_at=? WHERE order_id=?",Date.now(),row.order_id);
      await patchFirestoreDocument(this.env,"orders",row.order_id,isDelivery?{deliveryUid:null,deliveryDispatchStatus:"no_online_delivery",deliverySirenActive:false}:{shopkeeperUid:null,dispatchStatus:"no_shop_accepted",dispatchSirenActive:false,dispatchUpdatedAt:new Date().toISOString()});
      if(isDelivery)await appendOrderDispatchEvent(this.env,row.order_id,{type:"delivery_unavailable",label:"सभी ऑनलाइन डिलीवरी पार्टनर से जवाब नहीं मिला"});return;
    }
    if(isDelivery)await this.assignCurrentDelivery(row.order_id,candidates,nextIndex);else await this.assignCurrent(row.order_id,candidates,nextIndex);
  }
}
