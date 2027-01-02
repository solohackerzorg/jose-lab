// JOSE Lab core analysis. Pure functions, no network, runs in browser and Node.
export function b64urlToBytes(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("invalid base64url characters or length");
  let t = s.replace(/-/g, "+").replace(/_/g, "/");
  while (t.length % 4) t += "=";
  const bin = typeof atob === "function" ? atob(t) : Buffer.from(t, "base64").toString("binary");
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}
export function b64urlToText(s) { return new TextDecoder("utf-8", { fatal: true }).decode(b64urlToBytes(s)); }

// Detect duplicate keys at any object level without eval. Small JSON scanner.
export function findDuplicateKeys(text) {
  const dups = []; let i = 0;
  function ws() { while (i < text.length && /\s/.test(text[i])) i++; }
  function str() {
    let out = ""; i++; // opening quote
    while (i < text.length) {
      const c = text[i++];
      if (c === '"') break;
      if (c === "\\") { const e = text[i++]; if (e === "u") { out += String.fromCharCode(parseInt(text.slice(i, i + 4), 16)); i += 4; } else out += ({n:"\n",t:"\t",r:"\r",b:"\b",f:"\f"}[e] ?? e); }
      else out += c;
    }
    return out;
  }
  function value(path) {
    ws(); const c = text[i];
    if (c === "{") {
      i++; const seen = new Set(); ws();
      if (text[i] === "}") { i++; return; }
      while (i < text.length) {
        ws(); const key = str();
        if (seen.has(key)) dups.push(path ? path + "." + key : key);
        seen.add(key); ws(); i++; // colon
        value(path ? path + "." + key : key);
        ws(); if (text[i] === ",") { i++; continue; } if (text[i] === "}") { i++; break; } break;
      }
    } else if (c === "[") {
      i++; ws(); let idx = 0;
      if (text[i] === "]") { i++; return; }
      while (i < text.length) { value(path + "[" + idx++ + "]"); ws(); if (text[i] === ",") { i++; continue; } if (text[i] === "]") { i++; break; } break; }
    } else if (c === '"') str();
    else { while (i < text.length && !/[\s,\]}]/.test(text[i])) i++; }
  }
  try { value(""); } catch (e) { /* JSON.parse reports syntax errors separately */ }
  return dups;
}

export function parseJSONStrict(text) {
  const duplicates = findDuplicateKeys(text);
  let value = null, error = null;
  try { value = JSON.parse(text); } catch (e) { error = e.message; }
  // Flag raw NaN/Infinity tokens, but not those words inside JSON strings.
  let stripped = "", inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inStr) { if (c === "\\") i++; else if (c === '"') inStr = false; continue; }
    if (c === '"') { inStr = true; continue; }
    stripped += c;
  }
  const nonFinite = /\b(NaN|Infinity)\b/.test(stripped);
  return { value, error, duplicates, nonFinite };
}

const JWS_ALGS = ["HS256","HS384","HS512","RS256","RS384","RS512","PS256","PS384","PS512","ES256","ES256K","ES384","ES512","EdDSA","Ed25519","Ed448","none"];
const JWE_ALGS = ["RSA1_5","RSA-OAEP","RSA-OAEP-256","A128KW","A192KW","A256KW","dir","ECDH-ES","ECDH-ES+A128KW","ECDH-ES+A192KW","ECDH-ES+A256KW","A128GCMKW","A192GCMKW","A256GCMKW","PBES2-HS256+A128KW","PBES2-HS384+A192KW","PBES2-HS512+A256KW"];
const JWE_ENCS = ["A128CBC-HS256","A192CBC-HS384","A256CBC-HS512","A128GCM","A192GCM","A256GCM"];
const STANDARD_CRIT_FORBIDDEN = ["alg","enc","zip","jku","jwk","kid","x5u","x5c","x5t","x5t#S256","typ","cty","crit"];

function checkCrit(header, findings) {
  if (!("crit" in header)) return;
  const crit = header.crit;
  if (!Array.isArray(crit) || crit.length === 0) { findings.push(f("critical","crit must be a non-empty array of strings (RFC 7515 section 4.1.11).")); return; }
  const seen = new Set();
  for (const name of crit) {
    if (typeof name !== "string" || !name) findings.push(f("critical","crit contains a non-string or empty value."));
    else if (seen.has(name)) findings.push(f("critical",`crit lists "${name}" twice. Duplicate crit values must be rejected.`));
    else if (name === "crit") findings.push(f("critical",'crit must not list "crit" itself.'));
    else if (STANDARD_CRIT_FORBIDDEN.includes(name)) findings.push(f("high",`crit lists standard parameter "${name}". crit is only for extension parameters.`));
    else if (!(name in header)) findings.push(f("critical",`crit lists "${name}" but that parameter is not present in the header.`));
    seen.add(name);
  }
}
const GUIDANCE=[
 [/Duplicate JSON key/i,"RFC 8259 section 4; RFC 7515 section 5.2","Reject duplicate member names at parse time in every service, do not pick first or last."],
 [/crit/i,"RFC 7515 section 4.1.11","Reject unknown crit extensions and duplicate or standard crit names."],
 [/alg is "none"|Missing alg|Unknown alg/i,"RFC 7515 section 5.2; RFC 8725 section 3.1","Pin an algorithm allowlist server side and never trust header alg alone."],
 [/NumericDate|exp claim|expired|not valid before/i,"RFC 7519 sections 4.1.4 to 4.1.6","Require finite NumericDate values and validate exp/nbf with small clock skew."],
 [/PBES2/i,"RFC 7518 section 4.8","Use p2c at least 1000 (prefer far higher) and salt input at least 8 octets."],
 [/AES-GCM/i,"RFC 7518 sections 4.7 and 5.3","Require 96-bit IV and 128-bit tag for AES-GCM JWE."],
 [/kid/i,"RFC 7515 section 4.1.4; RFC 8725 section 3.10","Treat kid as opaque lookup key only, never SQL or a file path."],
 [/jku|x5u|embedded a jwk|x5c/i,"RFC 8725 sections 3.5 to 3.7","Pin trusted keys server side; ignore token-supplied key locations."],
 [/RSA1_5/i,"RFC 7518 section 4.2; RFC 8725 section 3.2","Disable RSA1_5, use RSA-OAEP."],
 [/private key material|symmetric oct/i,"RFC 7517 section 5","Publish only public parameters in JWKS."],
 [/HMAC|key confusion/i,"RFC 8725 section 3.5","Bind each key to one algorithm family."],
 [/not on the .* curve|not an EC curve|not an OKP curve/i,"RFC 7518 sections 6.2 and 6.3","Validate EC points are on the named curve and crv matches kty before trusting a key."],
 [/GCMKW|wrapped key is/i,"RFC 7518 sections 4.4 and 4.7","Require the exact wrapped-key length for the enc value and iv/tag header parameters for AES-GCM key wrapping."],
 [/signature is \d+ octets/i,"RFC 7515 section 5.2","Reject signatures whose length cannot match the declared alg before verification."],
 [/key_ops/i,"RFC 7517 section 4.3","Keep use and key_ops consistent and reject unknown key operations."],
];
export function sanitizeText(v){return safeText(v).replace(/[\u0000-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069\uFEFF]/g,"\uFFFD");}
function f(level, message) { message=sanitizeText(message); const g=GUIDANCE.find(([re])=>re.test(message)); return g?{level,message,rfc:g[1],fix:g[2]}:{level,message}; }
export function normalizeTokenInput(v){return safeText(v).trim().replace(/^Bearer\s+/i,"").trim();}
function errorResult(kind,error,findings=[]){return {kind,error,findings:[...findings,f("critical",error)],score:0,grade:"F"};}
export function scoreFindings(findings=[]){
  const penalty={critical:35,high:18,medium:8,low:3,ok:0};
  let score=100; for(const x of findings) score-=penalty[x.level]??0;
  score=Math.max(0,Math.min(100,score));
  const grade=score>=90?"A":score>=75?"B":score>=55?"C":score>=35?"D":"F";
  return {score,grade};
}
export function riskyClaims(payload={}){
  const out=[]; const walk=(obj,path="",depth=0)=>{if(depth>20||out.length>=100)return; for(const [k,v] of Object.entries(obj||{}).slice(0,500)){
    const p=path?path+"."+k:k;
    if(/^(admin|is_admin|isAdmin|superuser|root)$/i.test(k)&&(v===true||v===1||(typeof v==="string"&&/^(true|yes|1)$/i.test(v.trim())))) out.push(f("high",`Risky claim ${p}=true. Privilege claims must be minted and checked server side, never trusted from client supplied tokens.`));
    if(/^(role|roles|scope|scp|permissions|groups)$/i.test(k)&&/admin|root|superuser|\*/i.test(JSON.stringify(v))) out.push(f("high",`Risky privilege value in claim ${p}: ${JSON.stringify(v)}. Confirm this scope was granted server side.`));
    if(v&&typeof v==="object") walk(v,p,depth+1);
  }}; walk(payload); return out;
}
export function tokenFingerprint(header={},payload={}){
  const hints=[];
  const hk=Object.keys(header||{}), pk=Object.keys(payload||{});
  if(hk[0]==="alg"&&hk[1]==="typ") hints.push("Header order alg,typ is typical of many JOSE libraries");
  if(pk.includes("iat")&&pk.includes("exp")&&!pk.includes("nbf")) hints.push("iat+exp without nbf resembles common jsonwebtoken/PyJWT defaults");
  if(header?.kid&&/^[0-9a-f]{40}$/i.test(header.kid)) hints.push("40-hex kid resembles a certificate thumbprint style key id");
  if(payload?.iss&&/auth0|okta|microsoftonline|accounts\.google/i.test(String(payload.iss))) hints.push("Issuer resembles a major identity provider");
  if(header?.typ==="at+jwt") hints.push("at+jwt typ suggests OAuth access token profile RFC 9068");
  return hints.length?hints:["No strong library fingerprint from header/claim shape alone"];
}
export const COMMON_HS_SECRETS=["secret","password","123456","12345678","changeme","your-secret-key","your-256-bit-secret","supersecret","jwtsecret","secretkey","mysecret","test","demo","admin","letmein","qwerty","default","key","token","auth","s3cr3t","p@ssw0rd","123456789","iloveyou","monkey","dragon","football","sunshine","master","shadow","superman"];
export async function checkWeakHSSecret(token,extra=[]){
  let alg=null;
  try{ const parts=normalizeTokenInput(token).split("."); if(parts.length===3) alg=JSON.parse(b64urlToText(parts[0]))?.alg; }catch{}
  if(!["HS256","HS384","HS512"].includes(alg))
    return {weak:false,checked:0,skipped:true,reason:`Weak-secret check only applies to HS256/HS384/HS512 tokens; this token alg is ${alg?JSON.stringify(alg):"unreadable"}, so no secrets were tried.`};
  const list=[...new Set([...(Array.isArray(extra)?extra:[]).filter(x=>typeof x==="string"),...COMMON_HS_SECRETS])];
  for(const candidate of list){ const r=await verifyHS(token,candidate); if(r.valid) return {weak:true,secret:candidate,checked:list.indexOf(candidate)+1}; }
  return {weak:false,checked:list.length};
}
function bigIntFromB64(s){try{let n=0n;for(const b of b64urlToBytes(s))n=(n<<8n)|BigInt(b);return n;}catch{return null;}}
// Fast paths for large key sets: bit length and small ints without BigInt shifts per byte.
function b64BitLength(s){try{const b=b64urlToBytes(s);let i=0;while(i<b.length&&b[i]===0)i++;if(i===b.length)return 0;return (b.length-i-1)*8+(32-Math.clz32(b[i]));}catch{return 0;}}
function b64SmallInt(s){try{const b=b64urlToBytes(s);if(b.length>6)return 9007199254740991;let n=0;for(const x of b)n=n*256+x;return n;}catch{return null;}}
function b64IsZero(s){try{return b64urlToBytes(s).every(x=>x===0);}catch{return false;}}
function safeText(v){try{return String(v??"");}catch{return "";}}
function capFindings(result,max=500){
  if(result&&Array.isArray(result.findings)&&result.findings.length>max){
    const extra=result.findings.length-max;
    result={...result,findings:[...result.findings.slice(0,max),f("medium",`${extra} further findings omitted from this view to keep large inputs responsive. Fix the findings above and re-run.`)]};
  }
  return result;
}
export function ecdsaSignatureCheck(alg,sigB64){
  const sizes={ES256:32,ES256K:32,ES384:48,ES512:66}; const size=sizes[alg]; if(!size) return [];
  let sig; try{sig=b64urlToBytes(sigB64);}catch{return [f("critical","ECDSA signature is not valid base64url.")];}
  if(sig.length!==size*2) return [f("critical",`ECDSA ${alg} signature is ${sig.length} octets, expected ${size*2} (raw r||s). Reject DER or truncated signatures in JWS.`)];
  const toBig=a=>{let n=0n;for(const b of a)n=(n<<8n)|BigInt(b);return n;};
  const orders={ES256:0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,ES384:0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,ES512:0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n,ES256K:0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n};
  const r=toBig(sig.slice(0,size)), ss=toBig(sig.slice(size)), n=orders[alg], out=[];
  if(r===0n||r>=n) out.push(f("critical","ECDSA r is outside [1, n-1]. Reject this signature."));
  if(ss===0n||ss>=n) out.push(f("critical","ECDSA s is outside [1, n-1]. Reject this signature."));
  if(n&&ss>n/2n) out.push(f("medium","ECDSA s is in the high half of the curve order. Malleable counterpart exists; enforce low-s if your profile requires canonical signatures."));
  return out;
}

function isPlainObject(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }
function isoDate(seconds) { const d = new Date(seconds * 1000); return Number.isNaN(d.getTime()) ? `${seconds} (out of representable date range)` : d.toISOString(); }
function checkHeaderCommon(header, findings, kind) {
  if (header.typ !== undefined && typeof header.typ !== "string") findings.push(f("high","typ must be a string."));
  if (header.kid !== undefined) {
    if (typeof header.kid !== "string" || !header.kid) findings.push(f("high","kid must be a non-empty string."));
    else if (/['"\\;]|--|\.\.\//.test(header.kid)) findings.push(f("high","kid contains characters often used in SQL injection or path traversal. Treat kid as an opaque lookup key, never as a query or file path."));
  }
  if (header.jku || header.x5u) findings.push(f("high","Header carries jku/x5u. Never fetch keys from a URL supplied by the token itself. Pin trusted key sources server side."));
  if (header.jwk) findings.push(f("critical","Header embeds a jwk. Accepting an attacker supplied key is a classic signature bypass. Ignore embedded keys unless the key is pinned and verified out of band."));
  if (header.x5c) findings.push(f("medium","Header embeds x5c certificates. Validate the full chain to a trusted root, do not trust the leaf alone."));
  for (const [name, want] of [["x5t", 20], ["x5t#S256", 32]])
    if (header[name] !== undefined && (typeof header[name] !== "string" || safeLen(header[name]) !== want))
      findings.push(f("high",`${name} must be the base64url ${name === "x5t" ? "SHA-1 (20 octet)" : "SHA-256 (32 octet)"} thumbprint of the signing certificate. A malformed thumbprint can never match a real certificate; reject it instead of ignoring it.`));
  checkCrit(header, findings);
}

export function analyzeJWT(token, nowSeconds = Math.floor(Date.now() / 1000)) {
  const findings = []; const parts = normalizeTokenInput(token).split(".");
  if (parts.length !== 3) return errorResult("JWT", `Expected 3 parts separated by dots, found ${parts.length}.`, findings);
  let headerText, payloadText, header, payload;
  try { headerText = b64urlToText(parts[0]); payloadText = b64urlToText(parts[1]); }
  catch (e) { return errorResult("JWT", "Header or payload is not valid base64url UTF-8.", findings); }
  const hp = parseJSONStrict(headerText), pp = parseJSONStrict(payloadText);
  header = hp.value; payload = pp.value;
  for (const [label, p] of [["header", hp], ["payload", pp]]) {
    if (p.error) findings.push(f("critical",`${label} is not valid JSON: ${p.error}`));
    for (const d of p.duplicates) findings.push(f("critical",`Duplicate JSON key "${d}" in ${label}. Parsers disagree on first versus last value, which enables smuggling between services.`));
    if (p.nonFinite) findings.push(f("critical",`${label} contains NaN or Infinity. These are not valid JSON numbers and NumericDate checks must reject them.`));
  }
  if (!hp.error && !isPlainObject(header)) findings.push(f("critical","header must be a JSON object."));
  if (!pp.error && !isPlainObject(payload)) findings.push(f("critical","payload must be a JSON object of claims."));
  if (isPlainObject(header)) {
    checkHeaderCommon(header, findings, "JWT");
    findings.push(...analyzeX5c(header));
    if (!header.alg) findings.push(f("critical","Missing alg in header."));
    else if (header.alg === "none") findings.push(f("critical",'alg is "none". Unsigned tokens must be rejected unless the application explicitly expects them, which it almost never should.'));
    else if (!JWS_ALGS.includes(header.alg)) findings.push(f("high",`Unknown alg "${header.alg}". Reject algorithms outside an explicit allowlist.`));
    if (typeof header.alg === "string" && header.alg.startsWith("HS")) findings.push(f("medium","HMAC algorithm. Key confusion risk: never let an RSA/EC public key be used as an HMAC secret. Bind each key to one algorithm family server side."));
    if (parts[2] === "" && header.alg !== "none") findings.push(f("critical","Signature part is empty but alg is not none."));
    if (parts[2] !== "" && header.alg === "none") findings.push(f("high",'alg is "none" but a signature part is present. Reject this mismatch.'));
    if (header.b64 !== undefined && typeof header.b64 !== "boolean") findings.push(f("high","b64 must be a boolean when present (RFC 7797). String or number lookalikes must be rejected, not coerced."));
    if (header.b64 === false) {
      findings.push(f("high","b64=false detached/unencoded payload (RFC 7797). The payload part must be empty in compact form and crit must list b64; verify the detached payload out of band and never accept an inline payload with b64=false."));
      if (!Array.isArray(header.crit) || !header.crit.includes("b64")) findings.push(f("critical","b64=false but crit does not list b64. RFC 7797 requires crit to list b64 so verifiers that do not understand it reject the token."));
    }
    if (header.b64 === true && Array.isArray(header.crit) && header.crit.includes("b64")) findings.push(f("high","crit lists b64 but b64 is true. RFC 7797 only defines crit b64 for the unencoded (b64=false) case."));
    if (/ML-DSA|Dilithium/i.test(String(header.alg||""))) findings.push(f("medium","Post-quantum ML-DSA alg detected. JOSE ML-DSA identifiers are draft-stage; confirm exact alg name and library support before accepting, and keep classical allowlist separate."));
    if (/HPKE/i.test(String(header.alg||""))) findings.push(f("medium","HPKE alg detected. HPKE for JOSE is draft-stage; confirm draft version and encap parameters before accepting."));
    findings.push(...ecdsaSignatureCheck(header.alg, parts[2]||""));
    const sigLen = safeLen(parts[2]);
    if (sigLen > 0) {
      const hsSizes = { HS256: 32, HS384: 48, HS512: 64 };
      if (hsSizes[header.alg] && sigLen !== hsSizes[header.alg])
        findings.push(f("critical",`${header.alg} signature is ${sigLen} octets, expected ${hsSizes[header.alg]}. A truncated or padded HMAC can never verify; reject it structurally.`));
      else if (header.alg === "EdDSA" && ![64, 114].includes(sigLen))
        findings.push(f("critical",`EdDSA signature is ${sigLen} octets, expected 64 for Ed25519 or 114 for Ed448. Reject malformed signatures.`));
      else if (header.alg === "Ed25519" && sigLen !== 64)
        findings.push(f("critical",`Ed25519 signature is ${sigLen} octets, expected 64. Reject malformed signatures.`));
      else if (header.alg === "Ed448" && sigLen !== 114)
        findings.push(f("critical",`Ed448 signature is ${sigLen} octets, expected 114. Reject malformed signatures.`));
      else if (/^(RS|PS)(256|384|512)$/.test(header.alg || "") && sigLen < 128)
        findings.push(f("critical",`${header.alg} signature is ${sigLen} octets, shorter than 128. It cannot match an RSA key of 1024 bits or more; reject it structurally.`));
    }
    if (parts[2] !== "" && safeLen(parts[2]) < 0) findings.push(f("critical","Signature is not valid base64url. Reject malformed compact serializations instead of guessing at the signature bytes."));
    if (header.typ && String(header.typ).toUpperCase() !== "JWT" && String(header.typ).toLowerCase() !== "at+jwt") findings.push(f("low",`typ is "${header.typ}", not JWT. Confirm the token type matches what this endpoint expects.`));
  }
  if (isPlainObject(payload)) {
    for (const claim of ["exp","nbf","iat"]) {
      if (!(claim in payload)) { if (claim === "exp") findings.push(f("high","No exp claim. Tokens without expiry live forever if leaked.")); continue; }
      const v = payload[claim];
      if (typeof v !== "number" || !Number.isFinite(v)) findings.push(f("critical",`${claim} must be a finite NumericDate number, found ${JSON.stringify(v)}. NaN, Infinity and strings must be rejected.`));
      else if (Math.abs(v) > 253402300799) findings.push(f("high",`${claim} ${v} is outside the representable date range (year 9999). Reject implausible NumericDate values instead of formatting them.`));
      else if (claim === "exp" && v <= nowSeconds) findings.push(f("high",`Token expired at ${isoDate(v)}.`));
      else if (claim === "nbf" && v > nowSeconds) findings.push(f("medium",`Token is not valid before ${isoDate(v)}.`));
      else if (claim === "iat" && v > nowSeconds + 300) findings.push(f("medium","iat is in the future. Check clock skew handling."));
    }
    if (typeof payload.exp === "number" && typeof payload.iat === "number" && payload.exp - payload.iat > 86400 * 30)
      findings.push(f("medium","Token lifetime is longer than 30 days. Long lived bearer tokens raise the cost of a leak."));
    if (!payload.iss) findings.push(f("low","No iss claim. Validate the issuer against an allowlist when present."));
    if (!payload.aud) findings.push(f("low","No aud claim. Validate the audience so tokens minted for another service are rejected here."));
    for (const claim of ["iss","sub","jti"])
      if (claim in payload && (typeof payload[claim] !== "string" || !payload[claim]))
        findings.push(f("high",`${claim} must be a non-empty string (RFC 7519 StringOrURI), found ${JSON.stringify(payload[claim])}.`));
    if ("aud" in payload && !(typeof payload.aud === "string" && payload.aud) &&
        !(Array.isArray(payload.aud) && payload.aud.length && payload.aud.every(a => typeof a === "string" && a)))
      findings.push(f("high","aud must be a non-empty string or an array of non-empty strings (RFC 7519 section 4.1.3)."));
    if (typeof payload.nbf === "number" && typeof payload.exp === "number" && payload.nbf > payload.exp)
      findings.push(f("high","nbf is after exp, so the token can never be valid. Reject inconsistent NumericDate claims."));
    if (typeof payload.iat === "number" && typeof payload.exp === "number" && payload.iat > payload.exp)
      findings.push(f("high","iat is after exp, so the token was issued already expired. Reject inconsistent NumericDate claims."));
    for (const claim of ["auth_time","updated_at"])
      if (claim in payload && (typeof payload[claim] !== "number" || !Number.isFinite(payload[claim])))
        findings.push(f("high",`${claim} must be a finite NumericDate number, found ${JSON.stringify(payload[claim])}. String dates break freshness checks that compare it with the current time.`));
    if (String(header?.typ || "").toLowerCase() === "at+jwt") {
      const missing = ["iss","exp","aud","sub","client_id","iat","jti"].filter(c => payload[c] === undefined || payload[c] === null || payload[c] === "");
      if (missing.length) findings.push(f("high",`typ is at+jwt but required RFC 9068 access token claims are missing: ${missing.join(", ")}. Resource servers must reject access tokens without them.`));
    }
    findings.push(...detectNestedJWT(header,payload));
    findings.push(...riskyClaims(payload));
  }
  if (!findings.length) findings.push(f("ok","No structural issues found. Signature verification still has to happen server side with a pinned key and algorithm allowlist."));
  return { kind: "JWT", header, payload, signatureBytes: safeLen(parts[2]), findings, ...scoreFindings(findings), fingerprint: tokenFingerprint(header||{},payload||{}) };
}
function safeLen(s) { try { return b64urlToBytes(s).length; } catch { return -1; } }

export function analyzeJWE(token) {
  const findings = []; const parts = normalizeTokenInput(token).split(".");
  if (parts.length !== 5) return errorResult("JWE", `Expected 5 parts for compact JWE, found ${parts.length}.`, findings);
  let headerText; try { headerText = b64urlToText(parts[0]); } catch { return errorResult("JWE", "Protected header is not valid base64url UTF-8.", findings); }
  const hp = parseJSONStrict(headerText); const header = hp.value;
  if (hp.error) findings.push(f("critical",`Header is not valid JSON: ${hp.error}`));
  for (const d of hp.duplicates) findings.push(f("critical",`Duplicate JSON key "${d}" in header.`));
  const sizes = { encryptedKey: safeLen(parts[1]), iv: safeLen(parts[2]), ciphertext: safeLen(parts[3]), tag: safeLen(parts[4]) };
  if (!hp.error && !isPlainObject(header)) findings.push(f("critical","protected header must be a JSON object."));
  if (isPlainObject(header)) {
    checkHeaderCommon(header, findings, "JWE");
    if (!JWE_ALGS.includes(header.alg)) findings.push(f("high",`Unknown or missing key management alg "${header.alg}". Use an explicit allowlist.`));
    if (header.alg === "RSA1_5") findings.push(f("critical","RSA1_5 is vulnerable to Bleichenbacher padding oracle attacks. Use RSA-OAEP instead."));
    if (!JWE_ENCS.includes(header.enc)) findings.push(f("high",`Unknown or missing enc "${header.enc}".`));
    if (header.zip !== undefined && header.zip !== "DEF") findings.push(f("high",`Unknown zip value "${header.zip}". Only DEF is defined, and decompression needs a size limit.`));
    if (header.zip === "DEF") findings.push(f("medium","zip DEF compression is enabled. Enforce a maximum decompressed size to avoid zip bombs."));
    if (typeof header.alg === "string" && header.alg.startsWith("PBES2")) {
      if (typeof header.p2c !== "number" || !Number.isInteger(header.p2c) || header.p2c <= 0) findings.push(f("critical","PBES2 p2c must be a positive integer. Booleans, floats and strings must be rejected."));
      else if (header.p2c < 1000) findings.push(f("high",`PBES2 p2c is ${header.p2c}. RFC 7518 recommends at least 1000 iterations, modern guidance is far higher.`));
      else if (header.p2c > 5000000) findings.push(f("high",`PBES2 p2c is implausibly large (${header.p2c}). A decryptor that honours it can be stalled for minutes; cap p2c before deriving keys.`));
      const saltLen = typeof header.p2s === "string" ? safeLen(header.p2s) : -1;
      if (saltLen < 8) findings.push(f("critical",`PBES2 salt p2s decodes to ${saltLen} octets. RFC 7518 requires at least 8 octets of salt input.`));
      if (saltLen > 1024) findings.push(f("medium",`PBES2 salt p2s decodes to ${saltLen} octets, far beyond any normal salt. Confirm it was generated intentionally.`));
    }
    if (typeof header.enc === "string" && header.enc.endsWith("GCM")) {
      if (sizes.iv !== 12) findings.push(f("critical",`AES-GCM IV is ${sizes.iv} octets. RFC 7518 requires a 96 bit (12 octet) IV. Reject other lengths instead of passing them to the cipher.`));
      if (sizes.tag !== 16) findings.push(f("critical",`AES-GCM tag is ${sizes.tag} octets. RFC 7518 requires a 128 bit (16 octet) tag. Truncated tags weaken authentication.`));
    }
    if (typeof header.enc === "string" && header.enc.includes("CBC") && sizes.iv !== 16)
      findings.push(f("high",`AES-CBC IV is ${sizes.iv} octets, expected 16.`));
    if (/HPKE/i.test(String(header.alg||""))) findings.push(f("medium","HPKE key management detected. HPKE for JOSE is draft-stage; confirm draft version, kem/kdf/aead parameters and test vectors before accepting."));
    if (/ML-KEM|Kyber/i.test(String(header.alg||""))) findings.push(f("medium","Post-quantum KEM alg detected. JOSE ML-KEM identifiers are draft-stage; confirm exact alg and hybrid construction before accepting."));
    if (header.alg === "dir" && sizes.encryptedKey !== 0) findings.push(f("high","alg dir must have an empty encrypted key part."));
    for (const [label, size] of Object.entries(sizes))
      if (size < 0) findings.push(f("critical",`JWE ${label} part is not valid base64url.`));
    const cbcTags = {"A128CBC-HS256":16,"A192CBC-HS384":24,"A256CBC-HS512":32};
    if (cbcTags[header.enc] && sizes.tag >= 0 && sizes.tag !== cbcTags[header.enc])
      findings.push(f("critical",`AES-CBC tag is ${sizes.tag} octets, expected ${cbcTags[header.enc]} for ${header.enc} (RFC 7518 section 5.2). Truncated tags weaken authentication.`));
    if (typeof header.enc === "string" && header.enc.includes("CBC") && sizes.ciphertext >= 0 && (sizes.ciphertext === 0 || sizes.ciphertext % 16 !== 0))
      findings.push(f("critical",`AES-CBC ciphertext is ${sizes.ciphertext} octets, expected a non-zero multiple of the 16 octet block size.`));
    if (typeof header.alg === "string" && header.alg.startsWith("ECDH-ES")) {
      const epk = header.epk;
      const ecCurves = { "P-256": 32, "P-384": 48, "P-521": 66, "secp256k1": 32 };
      const okpCurves = { "Ed25519": 32, "X25519": 32, "Ed448": 57, "X448": 56 };
      const epkOk = isPlainObject(epk) && (
        (epk.kty === "EC" && ecCurves[epk.crv] && safeLen(epk.x) === ecCurves[epk.crv] && safeLen(epk.y) === ecCurves[epk.crv]) ||
        (epk.kty === "OKP" && okpCurves[epk.crv] && safeLen(epk.x) === okpCurves[epk.crv]));
      if (!epkOk)
        findings.push(f("critical","ECDH-ES requires an epk header parameter with an EC or OKP ephemeral public key whose crv matches kty and whose coordinates have the exact length for that curve. Missing or malformed epk must be rejected (RFC 7518 section 4.6)."));
      if (isPlainObject(epk) && (epk.d || epk.k || epk.oth)) findings.push(f("critical","epk contains private key material. Ephemeral private keys must never travel in the header."));
    } else if (header.epk !== undefined) {
      findings.push(f("medium","epk header parameter is present but alg is not ECDH-ES. Confirm the sender meant to include an ephemeral key."));
    }
    // AES key wrap / GCM key wrap: wrapped CEK length is fixed by enc.
    const cekSizes = { "A128GCM": 16, "A192GCM": 24, "A256GCM": 32, "A128CBC-HS256": 32, "A192CBC-HS384": 48, "A256CBC-HS512": 64 };
    const cek = cekSizes[header.enc];
    const isKw = typeof header.alg === "string" && /(^|\+)A(128|192|256)KW$/.test(header.alg) && !header.alg.endsWith("GCMKW");
    const isGcmKw = typeof header.alg === "string" && header.alg.endsWith("GCMKW");
    if (isGcmKw) {
      const ivLen = typeof header.iv === "string" ? safeLen(header.iv) : -1;
      const tagLen = typeof header.tag === "string" ? safeLen(header.tag) : -1;
      if (ivLen !== 12 || tagLen !== 16)
        findings.push(f("critical",`${header.alg} requires iv and tag header parameters (96-bit iv, 128-bit tag, RFC 7518 section 4.7); found iv ${ivLen < 0 ? "missing or invalid" : ivLen + " octets"} and tag ${tagLen < 0 ? "missing or invalid" : tagLen + " octets"}.`));
      if (cek && sizes.encryptedKey >= 0 && sizes.encryptedKey !== cek)
        findings.push(f("critical",`${header.alg} wrapped key is ${sizes.encryptedKey} octets, expected ${cek} for ${header.enc}.`));
    } else if (isKw && cek && sizes.encryptedKey >= 0 && sizes.encryptedKey !== cek + 8) {
      findings.push(f("critical",`${header.alg} wrapped key is ${sizes.encryptedKey} octets, expected ${cek + 8} for ${header.enc} (AES key wrap adds an 8 octet integrity check, RFC 7518 section 4.4).`));
    }
    if (typeof header.alg === "string" && header.alg !== "dir" && header.alg !== "ECDH-ES" && !isKw && !isGcmKw && JWE_ALGS.includes(header.alg) && sizes.encryptedKey === 0)
      findings.push(f("high",`alg ${header.alg} needs a wrapped content encryption key, but the encrypted key part is empty.`));
    const strayParams = [];
    if (!String(header.alg || "").startsWith("PBES2")) strayParams.push(...["p2c","p2s"].filter(n => header[n] !== undefined));
    if (!isGcmKw) strayParams.push(...["iv","tag"].filter(n => header[n] !== undefined));
    if (!String(header.alg || "").startsWith("ECDH-ES")) strayParams.push(...["apu","apv"].filter(n => header[n] !== undefined));
    if (strayParams.length)
      findings.push(f("high",`Header carries ${strayParams.join(", ")} but alg is ${header.alg}. Algorithm-specific parameters on the wrong alg mean the sender and decryptor disagree about how this JWE was produced; reject it instead of ignoring them.`));
    for (const name of ["apu","apv"])
      if (header[name] !== undefined && (typeof header[name] !== "string" || safeLen(header[name]) < 0))
        findings.push(f("high",`${name} must be a base64url string (RFC 7518 section 4.6).`));
  }
  if (!findings.length) findings.push(f("ok","No structural issues found. Decryption still needs a pinned key, algorithm allowlist and constant time error handling."));
  return { kind: "JWE", header, sizes, findings, ...scoreFindings(findings) };
}

const CURVES = ["P-256","P-384","P-521","secp256k1","Ed25519","Ed448","X25519","X448"];
const EC_CURVES = ["P-256", "P-384", "P-521", "secp256k1"];
const OKP_CURVES = ["Ed25519", "Ed448", "X25519", "X448"];
const EC_CURVE_PARAMS = {
  "P-256": { p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn, b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn },
  "P-384": { p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn, b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn },
  "P-521": { p: (1n << 521n) - 1n, b: 0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00n },
  "secp256k1": { p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn, b: 7n },
};
function ecPointOnCurve(crv, xB64, yB64) {
  const params = EC_CURVE_PARAMS[crv]; if (!params) return true;
  const x = bigIntFromB64(xB64), y = bigIntFromB64(yB64);
  if (x === null || y === null) return true; // encoding errors are reported separately
  const { p, b } = params;
  if (x >= p || y >= p) return false;
  const a = crv === "secp256k1" ? 0n : p - 3n;
  return (y * y - (x * x * x + a * x + b)) % p === 0n;
}
export function analyzeJWK(text) {
  const findings = []; const p = parseJSONStrict(safeText(text).trim());
  if (p.error) return errorResult("JWK", `Not valid JSON: ${p.error}`, findings);
  if (!isPlainObject(p.value)) {
    findings.push(f("critical", "JWK / JWKS must be a JSON object (a single JWK, or an object with a keys array). A top-level array or scalar is not a key set."));
    return { kind: "JWK", keys: [], findings, ...scoreFindings(findings) };
  }
  for (const d of p.duplicates) findings.push(f("critical",`Duplicate JSON key "${d}".`));
  if (isPlainObject(p.value) && "keys" in p.value && !Array.isArray(p.value.keys))
    findings.push(f("critical","JWKS keys must be an array of JWK objects (RFC 7517 section 5)."));
  const keys = Array.isArray(p.value?.keys) ? p.value.keys : [p.value];
  if (Array.isArray(p.value?.keys) && p.value.keys.length === 0)
    findings.push(f("critical","JWKS keys array is empty. An empty key set verifies nothing; treat it as a broken or attacker-emptied key source, never as a clean result."));
  const kids = new Set();
  keys.forEach((key, idx) => {
    const at = keys.length > 1 ? `keys[${idx}] ` : "";
    if (!isPlainObject(key)) { findings.push(f("critical",`${at}is not an object.`)); return; }
    if (!["RSA","EC","OKP","oct","AKP"].includes(key.kty)) findings.push(f("high",`${at}unknown or missing kty "${key.kty}".`));
    if (key.kid !== undefined) {
      if (typeof key.kid !== "string" || !key.kid) findings.push(f("high",`${at}kid must be a non-empty string.`));
      else {
        if (kids.has(key.kid)) findings.push(f("critical",`Duplicate kid "${key.kid}" in key set. Lookup by kid becomes ambiguous.`));
        kids.add(key.kid);
      }
    } else if (keys.length > 1) findings.push(f("medium",`${at}has no kid in a multi key set.`));
    if (key.kty === "EC" && !EC_CURVES.includes(key.crv))
      findings.push(f("critical", OKP_CURVES.includes(key.crv)
        ? `${at}crv "${key.crv}" is not an EC curve. An EC key with an OKP curve can never be used as labelled; reject the mismatch.`
        : `${at}unknown crv "${key.crv}".`));
    if (key.kty === "OKP" && !OKP_CURVES.includes(key.crv))
      findings.push(f("critical", EC_CURVES.includes(key.crv)
        ? `${at}crv "${key.crv}" is not an OKP curve. An OKP key with an EC curve can never be used as labelled; reject the mismatch.`
        : `${at}unknown crv "${key.crv}".`));
    if (key.kty === "RSA" && (!key.n || !key.e)) findings.push(f("high",`${at}RSA key is missing n or e.`));
    if (key.kty === "EC" && (!key.x || !key.y)) findings.push(f("high",`${at}EC key is missing x or y.`));
    if (key.kty === "oct") findings.push(f("critical",`${at}is a symmetric oct key. Publishing it in a JWKS hands the secret to everyone.`));
    if (key.d || key.p || key.q || key.dp || key.dq || key.qi || key.oth || (key.k && key.kty !== "oct"))
      findings.push(f("critical",`${at}contains private key material. Never publish private parameters.`));
    if (key.kty === "RSA" && typeof key.n === "string" && safeLen(key.n) > 0) {
      try { const nBytes = b64urlToBytes(key.n);
        if (nBytes[nBytes.length - 1] % 2 === 0) findings.push(f("critical",`${at}RSA modulus is even. A real RSA modulus is the product of two odd primes; reject this key.`));
        if (nBytes.length > 1 && nBytes[0] === 0) findings.push(f("medium",`${at}RSA modulus has a leading zero octet. JWK base64urlUInt values must use the minimum number of octets (RFC 7518 section 6.3).`));
      } catch { /* invalid encoding reported below */ }
    }
    if (key.kty === "RSA" && key.n) { const bits=b64BitLength(key.n); if(bits&&bits<2048) findings.push(f("critical",`${at}RSA modulus is ${bits} bits. Reject RSA keys below 2048 bits.`)); const e=key.e?b64SmallInt(key.e):null; if(e!==null&&(e<3||e%2===0)) findings.push(f("critical",`${at}RSA public exponent is invalid or too small.`)); if(e!==null&&e>65537) findings.push(f("medium",`${at}RSA public exponent is unusually large; confirm it was generated intentionally.`)); }
    if (key.kty === "EC" && key.x && key.y) { const sizes={"P-256":32,"P-384":48,"P-521":66,"secp256k1":32}; const want=sizes[key.crv]; const xl=safeLen(key.x), yl=safeLen(key.y); if(want&&(xl!==want||yl!==want)) findings.push(f("critical",`${at}EC coordinates are ${xl}/${yl} octets, expected ${want} each for ${key.crv}. Reject malformed points.`)); if(b64IsZero(key.x)&&b64IsZero(key.y)) findings.push(f("critical",`${at}EC point is (0,0), not a valid public key.`));
      else if (want && xl === want && yl === want && !ecPointOnCurve(key.crv, key.x, key.y))
        findings.push(f("critical",`${at}EC point is not on the ${key.crv} curve. Reject off-curve points; they enable invalid-curve attacks in ECDH and signature verification.`)); }
    if (key.kty === "AKP" || /ML-DSA|Dilithium/i.test(String(key.alg||""))) findings.push(f("medium",`${at}looks like a post-quantum AKP/ML-DSA key. JOSE encoding is draft-stage; confirm exact draft and parameters.`));
    if (key.use && !["sig","enc"].includes(key.use)) findings.push(f("medium",`${at}use "${key.use}" is not sig or enc.`));
    if (key.alg === "none") findings.push(f("critical",`${at}binds the key to alg "none". A key labelled for unsigned tokens must never be trusted.`));
    else if (key.alg !== undefined && typeof key.alg !== "string") findings.push(f("high",`${at}alg must be a string.`));
    else if (typeof key.alg === "string" && !JWS_ALGS.includes(key.alg) && !JWE_ALGS.includes(key.alg))
      findings.push(f("medium",`${at}alg "${key.alg}" is not a known JOSE algorithm. Confirm the label before trusting this key for it.`));
    if (key.key_ops !== undefined) {
      const knownOps = ["sign","verify","encrypt","decrypt","wrapKey","unwrapKey","deriveKey","deriveBits"];
      if (!Array.isArray(key.key_ops) || !key.key_ops.length || key.key_ops.some(o => !knownOps.includes(o)))
        findings.push(f("high",`${at}key_ops must be a non-empty array of known key operations (RFC 7517 section 4.3).`));
      else {
        if (new Set(key.key_ops).size !== key.key_ops.length) findings.push(f("medium",`${at}key_ops contains duplicates.`));
        const sigOps = ["sign","verify"], encOps = ["encrypt","decrypt","wrapKey","unwrapKey","deriveKey","deriveBits"];
        if (key.use === "sig" && key.key_ops.some(o => encOps.includes(o)))
          findings.push(f("high",`${at}use is "sig" but key_ops includes encryption operations. Keep use and key_ops consistent so a signing key is never used to decrypt.`));
        if (key.use === "enc" && key.key_ops.some(o => sigOps.includes(o)))
          findings.push(f("high",`${at}use is "enc" but key_ops includes signing operations. Keep use and key_ops consistent so an encryption key is never used to sign.`));
      }
    }
    for (const x5 of analyzeX5c(key)) if (x5.level !== "low") findings.push(f(x5.level, `${at}${x5.message}`));
    if (key.alg && key.kty === "RSA" && String(key.alg).startsWith("HS")) findings.push(f("critical",`${at}binds an RSA key to an HMAC alg. That is the key confusion pattern.`));
    // Required public members per kty, and they must be valid base64url.
    const requiredMembers = {RSA:["n","e"],EC:["crv","x","y"],OKP:["crv","x"],oct:["k"]}[key.kty] || [];
    for (const member of requiredMembers) {
      if (key[member] === undefined || key[member] === "") findings.push(f("high",`${at}is missing ${member}, a required ${key.kty} member.`));
      else if (member !== "crv" && (typeof key[member] !== "string" || safeLen(key[member]) <= 0))
        findings.push(f("critical",`${at}${member} is not valid base64url. Reject malformed key material instead of treating it as a usable key.`));
    }
    if (key.kty === "OKP" && typeof key.x === "string" && safeLen(key.x) > 0) {
      const want = {"Ed25519":32,"X25519":32,"Ed448":57,"X448":56}[key.crv];
      if (want && safeLen(key.x) !== want) findings.push(f("critical",`${at}OKP x is ${safeLen(key.x)} octets, expected ${want} for ${key.crv}. Reject malformed points.`));
    }
    if (typeof key.alg === "string" && (JWS_ALGS.includes(key.alg) || JWE_ALGS.includes(key.alg))) {
      const a = key.alg;
      const need = a.startsWith("HS") || /^(A(128|192|256)(KW|GCMKW)|dir|PBES2-)/.test(a) ? "oct"
        : /^(RS|PS|RSA)/.test(a) ? "RSA"
        : a.startsWith("ES") ? "EC"
        : a.startsWith("ECDH-ES") ? "EC or OKP"
        : ["EdDSA","Ed25519","Ed448"].includes(a) ? "OKP" : null;
      const ktyOk = need === "EC or OKP" ? ["EC","OKP"].includes(key.kty) : key.kty === need;
      if (need && !ktyOk && !(key.kty === "RSA" && a.startsWith("HS")))
        findings.push(f("critical",`${at}binds a ${key.kty} key to alg ${a}, which needs a ${need} key. That mismatch is the key confusion pattern; bind each key to one algorithm family.`));
      else if (need) {
        const curveForAlg = { ES256: "P-256", ES256K: "secp256k1", ES384: "P-384", ES512: "P-521", Ed25519: "Ed25519", Ed448: "Ed448" }[a];
        if (curveForAlg && key.crv !== curveForAlg)
          findings.push(f("critical",`${at}binds a ${key.crv} key to alg ${a}, which is defined only for ${curveForAlg}. A verifier honouring this label would use the wrong curve; reject the mismatch.`));
        if (a === "EdDSA" && !["Ed25519","Ed448"].includes(key.crv))
          findings.push(f("critical",`${at}binds a ${key.crv} key to alg EdDSA, which needs an Ed25519 or Ed448 key. X25519/X448 are key-agreement curves and cannot sign.`));
        if (a.startsWith("ECDH-ES") && key.kty === "OKP" && !["X25519","X448"].includes(key.crv))
          findings.push(f("critical",`${at}binds a ${key.crv} key to alg ${a}. Ed25519/Ed448 are signing curves and cannot do ECDH key agreement; use X25519 or X448.`));
      }
    }
    if (key.kty === "OKP" && ["X25519","X448"].includes(key.crv) && (key.use === "sig" || (Array.isArray(key.key_ops) && key.key_ops.some(o => ["sign","verify"].includes(o)))))
      findings.push(f("critical",`${at}is a ${key.crv} key-agreement key labelled for signing. X25519/X448 cannot produce or verify signatures; fix use/key_ops or the curve.`));
    if (key.kty === "OKP" && ["Ed25519","Ed448"].includes(key.crv) && key.use === "enc")
      findings.push(f("critical",`${at}is a ${key.crv} signing key labelled use "enc". Ed25519/Ed448 cannot decrypt or agree keys; fix use or the curve.`));
    for (const [name, want] of [["x5t", 20], ["x5t#S256", 32]])
      if (key[name] !== undefined && (typeof key[name] !== "string" || safeLen(key[name]) !== want))
        findings.push(f("high",`${at}${name} must be the base64url ${want} octet certificate thumbprint. A malformed thumbprint can never match a real certificate.`));
  });
  if (!findings.length) findings.push(f("ok","No structural issues found in this key material."));
  return { kind: "JWK", keys, findings, ...scoreFindings(findings) };
}

export function analyze(input) {
  try {
    const text = normalizeTokenInput(input);
    if (!text) return { kind: "unknown", error: "Input is empty.", findings: [f("low","Paste a JWT, a compact JWE, or a JWK / JWKS JSON object.")], score: 0, grade: "F" };
    if (text.length > 2000000) return { kind: "unknown", error: "Input is larger than 2 MB. JOSE Lab refuses oversized input instead of freezing the tab.", findings: [f("high","Oversized input refused (2 MB limit).")], score: 0, grade: "F" };
    if (text.startsWith("{") || text.startsWith("[")) return capFindings(analyzeJWK(text));
    const parts = text.split(".");
    if (parts.length === 5) return capFindings(analyzeJWE(text));
    return capFindings(analyzeJWT(text));
  } catch (e) {
    return { kind: "unknown", error: "Input could not be analyzed safely: " + safeText(e?.message || e).slice(0, 200), findings: [f("critical","Malformed input rejected without crashing the analyzer.")], score: 0, grade: "F" };
  }
}
export function reportText(result) {
  const lines = [`JOSE Lab report: ${result.kind}`];
  if (result.error) lines.push("Error: " + result.error);
  for (const item of result.findings || []) lines.push(`[${item.level.toUpperCase()}] ${item.message}`);
  if(result.score!==undefined) lines.splice(1,0,`Score: ${result.score}/100 grade ${result.grade}`);
  for(const item of result.findings||[]) if(item.rfc) lines.push(`  Reference: ${item.rfc}. Fix: ${item.fix}`);
  if(result.fingerprint) lines.push("Fingerprint: "+result.fingerprint.map(sanitizeText).join("; "));
  lines.push("Analyzed locally in the browser. No token was sent anywhere.");
  return lines.join("\n");
}

// ---------- v2: sign, verify, build, keys, policy, attacks, sharing ----------
export function bytesToB64url(bytes){let bin="";for(const b of bytes)bin+=String.fromCharCode(b);const s=typeof btoa==="function"?btoa(bin):Buffer.from(bytes).toString("base64");return s.replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}
export function textToB64url(t){return bytesToB64url(new TextEncoder().encode(t));}
const HASH={HS256:"SHA-256",HS384:"SHA-384",HS512:"SHA-512",RS256:"SHA-256",RS384:"SHA-384",RS512:"SHA-512",PS256:"SHA-256",PS384:"SHA-384",PS512:"SHA-512",ES256:"SHA-256",ES384:"SHA-384",ES512:"SHA-512"};
const subtle=()=>globalThis.crypto.subtle;
async function hmacKey(secret,alg){return subtle().importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:HASH[alg]},false,["sign","verify"]);}
export async function signHS(header,payload,secret){
  if(!isPlainObject(header)||!isPlainObject(payload)) throw new Error("signHS header and payload must be JSON objects");
  if(typeof secret!=="string") throw new Error("signHS secret must be a string");
  const alg=header.alg||"HS256"; if(!HASH[alg]||!alg.startsWith("HS")) throw new Error("signHS supports HS256, HS384, HS512");
  const input=textToB64url(JSON.stringify(header))+"."+textToB64url(JSON.stringify(payload));
  const sig=await subtle().sign("HMAC",await hmacKey(secret,alg),new TextEncoder().encode(input));
  return input+"."+bytesToB64url(new Uint8Array(sig));
}
export async function buildToken({header={},payload={},secret=null}={}){
  const h={typ:"JWT",...header}; if(secret) return signHS({alg:"HS256",...h},payload,secret);
  if(h.alg&&h.alg!=="none") throw new Error("A secret is required to build a signed "+h.alg+" token; refusing to emit an unsigned token labelled "+h.alg);
  return textToB64url(JSON.stringify({alg:"none",...h}))+"."+textToB64url(JSON.stringify(payload))+".";
}
function parseTokenForVerify(token){
  const p=normalizeTokenInput(token).split(".");
  if(p.length!==3) return {error:"Expected 3 parts in a compact JWS."};
  let headerText,payloadText;
  try{headerText=b64urlToText(p[0]);payloadText=b64urlToText(p[1]);}
  catch{return {error:"Header or payload is not valid base64url UTF-8."};}
  const hp=parseJSONStrict(headerText), pp=parseJSONStrict(payloadText);
  if(hp.error||!isPlainObject(hp.value)) return {error:"Header is not a JSON object."};
  if(pp.error||!isPlainObject(pp.value)) return {alg:hp.value.alg??null,error:"Payload is not a JSON object."};
  if(hp.duplicates.length) return {alg:hp.value.alg??null,error:`Duplicate header key "${sanitizeText(hp.duplicates[0])}". Refusing to verify a token parsers can read two ways.`};
  if(pp.duplicates.length) return {alg:hp.value.alg??null,error:`Duplicate payload key "${sanitizeText(pp.duplicates[0])}". Refusing to verify a token parsers can read two ways, even if the signature matches.`};
  return {parts:p,header:hp.value,payload:pp.value};
}
export async function verifyHS(token,secret){
  if(typeof secret!=="string") return {valid:false,alg:null,reason:"Secret must be a string. Refusing to coerce other types into an HMAC key."};
  const parsed=parseTokenForVerify(token);
  if(parsed.error) return {valid:false,alg:parsed.alg??null,reason:parsed.error};
  const alg=parsed.header.alg;
  if(!["HS256","HS384","HS512"].includes(alg)) return {valid:false,alg,reason:"Token alg is not an accepted HMAC algorithm. Refusing key confusion and unknown algs."};
  let sig; try{sig=b64urlToBytes(parsed.parts[2]);}catch{return {valid:false,alg,reason:"Signature is not valid base64url."};}
  try{
    const ok=await subtle().verify("HMAC",await hmacKey(secret,alg),sig,new TextEncoder().encode(parsed.parts[0]+"."+parsed.parts[1]));
    return {valid:ok,alg};
  }catch(e){return {valid:false,alg,reason:"Verification failed: "+sanitizeText(e?.message||e).slice(0,160)};}
}
function pemToDer(pem){const b=pem.replace(/-----[^-]+-----/g,"").replace(/\s+/g,"");const bin=typeof atob==="function"?atob(b):Buffer.from(b,"base64").toString("binary");return Uint8Array.from(bin,c=>c.charCodeAt(0));}
function derToPem(der,label){const b=typeof btoa==="function"?btoa(String.fromCharCode(...new Uint8Array(der))):Buffer.from(der).toString("base64");return `-----BEGIN ${label}-----\n${b.match(/.{1,64}/g).join("\n")}\n-----END ${label}-----\n`;}
function algParams(alg){
  if(alg.startsWith("RS"))return{name:"RSASSA-PKCS1-v1_5",hash:HASH[alg]};
  if(alg.startsWith("PS"))return{name:"RSA-PSS",hash:HASH[alg],saltLength:parseInt(alg.slice(2))/8};
  if(alg.startsWith("ES"))return{name:"ECDSA",hash:HASH[alg],namedCurve:{"ES256":"P-256","ES384":"P-384","ES512":"P-521"}[alg]};
  if(alg==="EdDSA"||alg==="Ed25519")return{name:"Ed25519"};
  if(alg==="Ed448")return{name:"Ed448"};
  throw new Error("Unsupported alg "+alg);
}
function keyImportParams(params){
  if(params.name==="ECDSA")return{name:"ECDSA",namedCurve:params.namedCurve};
  if(params.name==="Ed25519"||params.name==="Ed448")return{name:params.name};
  return{name:params.name,hash:params.hash};
}
export async function importVerifyKey(keyInput,alg){
  const params=algParams(alg); const importParams=keyImportParams(params);
  if(typeof keyInput==="string"&&keyInput.includes("BEGIN")) return subtle().importKey("spki",pemToDer(keyInput),importParams,false,["verify"]);
  const jwk=typeof keyInput==="string"?JSON.parse(keyInput):keyInput;
  return subtle().importKey("jwk",jwk,importParams,false,["verify"]);
}
export async function verifyAsymmetric(token,keyInput){
  const parsed=parseTokenForVerify(token);
  if(parsed.error) return {valid:false,alg:parsed.alg??null,reason:parsed.error};
  const alg=parsed.header.alg;
  if(alg==="ES256K") return {valid:false,alg,reason:"ES256K (secp256k1) is not available in WebCrypto, so JOSE Lab cannot verify it locally. Verify with a secp256k1-capable library server side."};
  if(!/^(RS|PS|ES)(256|384|512)$/.test(alg||"") && !["EdDSA","Ed25519","Ed448"].includes(alg))
    return {valid:false,alg,reason:"Only RS, PS, ES and EdDSA (Ed25519/Ed448) algs are accepted here."};
  if(typeof keyInput!=="string"&&!isPlainObject(keyInput))
    return {valid:false,alg,reason:"Key must be a PEM string or a JWK object."};
  let key;
  try{key=await importVerifyKey(keyInput,alg);}
  catch(e){return {valid:false,alg,reason:"Key could not be imported for "+alg+": "+sanitizeText(e?.message||e).slice(0,160)+". Check the key type matches the token alg."};}
  let sig; try{sig=b64urlToBytes(parsed.parts[2]);}catch{return {valid:false,alg,reason:"Signature is not valid base64url."};}
  try{
    const ok=await subtle().verify(algParams(alg),key,sig,new TextEncoder().encode(parsed.parts[0]+"."+parsed.parts[1]));
    return {valid:ok,alg};
  }catch(e){return {valid:false,alg,reason:"Verification failed: "+sanitizeText(e?.message||e).slice(0,160)};}
}
export async function generateJWK(kind="EC"){
  if(kind==="oct"){const k=crypto.getRandomValues(new Uint8Array(32));return{publicJwk:null,privateJwk:{kty:"oct",k:bytesToB64url(k),alg:"HS256",use:"sig"}};}
  if(!["EC","RSA","Ed25519"].includes(kind)) throw new Error("generateJWK kind must be EC, RSA, Ed25519 or oct");
  const params=kind==="RSA"?{name:"RSASSA-PKCS1-v1_5",modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:"SHA-256"}
    :kind==="Ed25519"?{name:"Ed25519"}:{name:"ECDSA",namedCurve:"P-256"};
  const pair=await subtle().generateKey(params,true,["sign","verify"]);
  const pub=await subtle().exportKey("jwk",pair.publicKey); const priv=await subtle().exportKey("jwk",pair.privateKey);
  pub.use="sig"; priv.use="sig";
  pub.alg=priv.alg=kind==="RSA"?"RS256":kind==="Ed25519"?"EdDSA":"ES256";
  return{publicJwk:pub,privateJwk:priv};
}
export async function pemToJwk(pem,alg=null){
  if(typeof pem!=="string"||!pem.includes("BEGIN")) throw new Error("PEM input must be a PEM string");
  const isPrivate=pem.includes("PRIVATE KEY");
  const candidates=alg?[alg]:["ES256","ES384","ES512","RS256","EdDSA"];
  let lastError=null;
  for(const candidate of candidates){
    try{
      const params=algParams(candidate);
      const key=await subtle().importKey(isPrivate?"pkcs8":"spki",pemToDer(pem),keyImportParams(params),true,isPrivate?["sign"]:["verify"]);
      return await subtle().exportKey("jwk",key);
    }catch(e){lastError=e;}
  }
  throw new Error("PEM key could not be imported"+(alg?" as "+alg:" as EC, RSA or Ed25519")+": "+sanitizeText(lastError?.message||lastError).slice(0,160));
}
export async function jwkToPem(jwk,alg){
  const a=alg||jwk.alg||(jwk.kty==="RSA"?"RS256":jwk.kty==="OKP"?"EdDSA":"ES256"); const params=algParams(a);
  const importParams=keyImportParams(params);
  const isPrivate=!!(jwk.d||jwk.p);
  const key=await subtle().importKey("jwk",jwk,importParams,true,isPrivate?["sign"]:["verify"]);
  const der=await subtle().exportKey(isPrivate?"pkcs8":"spki",key);
  return derToPem(der,isPrivate?"PRIVATE KEY":"PUBLIC KEY");
}
export async function jwkThumbprint(jwk){
  const req={RSA:["e","kty","n"],EC:["crv","kty","x","y"],OKP:["crv","kty","x"],oct:["k","kty"]}[jwk.kty];
  if(!req) throw new Error("Unsupported kty "+jwk.kty);
  for(const k of req) if(typeof jwk[k]!=="string"||!jwk[k]) throw new Error("JWK is missing required member "+k+" for thumbprint");
  const ordered={}; for(const k of [...req].sort()) ordered[k]=jwk[k];
  const digest=await subtle().digest("SHA-256",new TextEncoder().encode(JSON.stringify(ordered)));
  return bytesToB64url(new Uint8Array(digest));
}
export function checkClaimPolicy(payload,policy={}){
  const findings=[];
  if(!isPlainObject(policy)) return [f("critical","Claim policy must be a JSON object. Failing closed instead of guessing the policy.")];
  if(!isPlainObject(payload)) findings.push(f("critical","Token payload is not a JSON object, so claims cannot satisfy any policy."));
  let required=policy.required===undefined?["iss","aud","sub","exp"]:policy.required;
  if(!Array.isArray(required)||required.some(c=>typeof c!=="string"||!c)){
    findings.push(f("critical","Policy required must be an array of claim names. Failing closed instead of reading it character by character."));
    required=[];
  }
  for(const c of required) if(payload?.[c]===undefined||payload?.[c]===null||payload?.[c]==="") findings.push(f("high",`Policy requires claim "${c}" but it is missing.`));
  if(policy.iss&&payload?.iss!==policy.iss) findings.push(f("critical",`iss "${payload?.iss}" does not match policy issuer "${policy.iss}".`));
  if(policy.aud){const auds=Array.isArray(payload?.aud)?payload.aud:[payload?.aud]; if(!auds.includes(policy.aud)) findings.push(f("critical",`aud does not include policy audience "${policy.aud}".`));}
  if(policy.maxLifetimeSeconds!==undefined&&!(typeof policy.maxLifetimeSeconds==="number"&&Number.isFinite(policy.maxLifetimeSeconds)&&policy.maxLifetimeSeconds>0))
    findings.push(f("critical","Policy maxLifetimeSeconds must be a positive number. Failing closed."));
  else if(policy.maxLifetimeSeconds&&typeof payload?.exp==="number"&&typeof payload?.iat==="number"&&payload.exp-payload.iat>policy.maxLifetimeSeconds) findings.push(f("high","Token lifetime exceeds policy maximum."));
  if(policy.algAllowlist!==undefined&&(!Array.isArray(policy.algAllowlist)||policy.algAllowlist.some(a=>typeof a!=="string")))
    findings.push(f("critical","Policy algAllowlist must be an array of algorithm names. Failing closed."));
  else if(policy.algAllowlist&&!policy.alg) findings.push(f("critical","Policy has an alg allowlist but the token alg was not supplied, so it cannot be checked. Failing closed."));
  else if(policy.algAllowlist&&!policy.algAllowlist.includes(policy.alg)) findings.push(f("critical",`alg "${policy.alg}" is outside the policy allowlist.`));
  if(!findings.length) findings.push(f("ok","Claims satisfy the supplied policy."));
  return findings;
}
// Minimal DER walk to read X.509 validity dates from x5c leaf.
function derRead(buf,off){const tag=buf[off++];let len=buf[off++];if(len&0x80){const n=len&0x7f;len=0;for(let i=0;i<n;i++)len=(len<<8)|buf[off++];}return{tag,start:off,end:off+len,next:off+len};}
function derTime(buf,node){const s=new TextDecoder().decode(buf.slice(node.start,node.end));
  if(node.tag===0x17){const y=parseInt(s.slice(0,2));return new Date(Date.UTC(y<50?2000+y:1900+y,+s.slice(2,4)-1,+s.slice(4,6),+s.slice(6,8),+s.slice(8,10),+s.slice(10,12)||0));}
  return new Date(Date.UTC(+s.slice(0,4),+s.slice(4,6)-1,+s.slice(6,8),+s.slice(8,10),+s.slice(10,12),+s.slice(12,14)||0));}
export function x5cValidity(certB64){
  const bin=typeof atob==="function"?atob(certB64.replace(/\s+/g,"")):Buffer.from(certB64,"base64").toString("binary");
  const buf=Uint8Array.from(bin,c=>c.charCodeAt(0));
  const cert=derRead(buf,0); const tbs=derRead(buf,cert.start); let off=tbs.start;
  let node=derRead(buf,off); if(node.tag===0xa0){off=node.next;node=derRead(buf,off);} // version, then serial
  off=node.next; node=derRead(buf,off); off=node.next; // signature alg
  node=derRead(buf,off); off=node.next; // issuer
  const validity=derRead(buf,off); const nb=derRead(buf,validity.start); const na=derRead(buf,nb.next);
  return{notBefore:derTime(buf,nb),notAfter:derTime(buf,na)};
}
export function analyzeX5c(header,now=new Date()){
  const findings=[]; if(!Array.isArray(header?.x5c)||!header.x5c.length) return findings;
  try{const v=x5cValidity(header.x5c[0]);
    if(now>v.notAfter) findings.push(f("critical",`x5c leaf certificate expired at ${v.notAfter.toISOString()}.`));
    else if(now<v.notBefore) findings.push(f("high",`x5c leaf certificate is not valid before ${v.notBefore.toISOString()}.`));
    else findings.push(f("low",`x5c leaf certificate valid ${v.notBefore.toISOString()} to ${v.notAfter.toISOString()}. Chain trust still has to be validated to a pinned root.`));
  }catch(e){findings.push(f("high","x5c leaf certificate could not be parsed as X.509 DER."));}
  return findings;
}
export function detectNestedJWT(header,payload){
  const findings=[];
  if(String(header?.cty||"").toUpperCase()==="JWT") findings.push(f("medium","cty is JWT: this is a nested JWT. Verify and audit the inner token separately, never trust outer claims for inner content."));
  for(const [k,v] of Object.entries(payload||{}).slice(0,200)) if(typeof v==="string"&&/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(v)){try{const h=JSON.parse(b64urlToText(v.split(".")[0]));if(h.alg)findings.push(f("medium",`Claim "${k}" contains a nested JWT (alg ${h.alg}). Audit it separately.`));}catch{}}
  return findings;
}
export const ATTACK_LIBRARY=[
 {name:"alg none",lesson:"Unsigned token accepted when the verifier trusts the header alg.",token:textToB64url('{"alg":"none","typ":"JWT"}')+"."+textToB64url('{"sub":"admin","exp":4102444800}')+"."},
 {name:"Duplicate keys",lesson:"Two parsers pick different alg/sub values from the same token.",token:textToB64url('{"alg":"HS256","alg":"none","typ":"JWT"}')+"."+textToB64url('{"sub":"user","sub":"admin","exp":4102444800}')+".eA"},
 {name:"kid path traversal",lesson:"kid used as a file path lets an attacker point at a known or empty key file.",token:textToB64url('{"alg":"HS256","typ":"JWT","kid":"../../../../dev/null"}')+"."+textToB64url('{"sub":"admin","exp":4102444800}')+".eA"},
 {name:"kid SQL injection",lesson:"kid concatenated into a query can return an attacker chosen key row.",token:textToB64url(JSON.stringify({alg:"HS256",typ:"JWT",kid:"x' UNION SELECT 'secret'--"}))+"."+textToB64url('{"sub":"admin","exp":4102444800}')+".eA"},
 {name:"crit bypass",lesson:"Unknown critical extension ignored by a lazy verifier.",token:textToB64url('{"alg":"HS256","typ":"JWT","crit":["exp"],"exp":1}')+"."+textToB64url('{"sub":"admin","exp":4102444800}')+".eA"},
 {name:"Embedded jwk",lesson:"Attacker supplies their own key in the header and signs with the matching private key.",token:textToB64url('{"alg":"HS256","typ":"JWT","jwk":{"kty":"oct","k":"c2VjcmV0"}}')+"."+textToB64url('{"sub":"admin","exp":4102444800}')+".eA"},
 {name:"Key confusion setup",lesson:"RS256 token re-signed as HS256 using the RSA public key text as HMAC secret. Defense: bind keys to one alg family.",token:textToB64url('{"alg":"HS256","typ":"JWT","kid":"rsa-public-key"}')+"."+textToB64url('{"sub":"admin","exp":4102444800}')+".eA"},
];
export function encodeShareableFindings(result){
  const safe={kind:result.kind,error:result.error||null,findings:(result.findings||[]).map(x=>({level:x.level,message:x.message})),sharedAt:new Date().toISOString(),note:"Findings only. No token, claims or key material included."};
  return textToB64url(JSON.stringify(safe));
}
export function decodeShareableFindings(encoded){
  const raw=JSON.parse(b64urlToText(encoded));
  if(!isPlainObject(raw)) throw new Error("Shared findings must be an object");
  const levels=["critical","high","medium","low","ok"];
  const findings=(Array.isArray(raw.findings)?raw.findings:[]).slice(0,200).map(x=>({
    level:levels.includes(x?.level)?x.level:"low",
    message:sanitizeText(x?.message??"").slice(0,1000)
  }));
  return {kind:sanitizeText(raw.kind??"unknown").slice(0,40),error:raw.error?sanitizeText(raw.error).slice(0,500):null,findings,sharedAt:typeof raw.sharedAt==="string"?sanitizeText(raw.sharedAt).slice(0,40):null,note:sanitizeText(raw.note??"Findings only. No token, claims or key material included.").slice(0,500)};
}

// ---------- v3.1: JWKS fetch, token diff, history, command palette ----------
export async function fetchJWKS(url, options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== "function") throw new Error("fetch is not available in this environment.");
  let parsed;
  try { parsed = new URL(safeText(url).trim()); } catch { throw new Error("Enter a valid JWKS URL, for example https://issuer.example/.well-known/jwks.json"); }
  if (parsed.username || parsed.password) throw new Error("JWKS URL must not contain credentials. Refusing to send embedded credentials to a key endpoint.");
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
  if (parsed.protocol !== "https:" && !(local && parsed.protocol === "http:"))
    throw new Error("JWKS URL must use https (http is allowed only for localhost). Refusing to fetch keys over plaintext.");
  const timeoutMs = options.timeoutMs ?? 8000;
  const maxBytes = options.maxBytes ?? 1000000;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new Error("JWKS fetch timeout must be a positive number of milliseconds.");
  if (!Number.isFinite(maxBytes) || maxBytes <= 0) throw new Error("JWKS maxBytes must be a positive number.");
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  let response, text;
  // The deadline covers headers AND body: a slow-drip body must not hang the tab.
  let deadline;
  const timedOut = new Promise((_, reject) => { deadline = setTimeout(() => { if (controller) controller.abort(); reject(new Error(`JWKS fetch timed out after ${timeoutMs} ms.`)); }, timeoutMs); });
  try {
    response = await Promise.race([fetchImpl(parsed.toString(), {
      method: "GET",
      headers: { accept: "application/json" },
      redirect: "follow",
      ...(controller ? { signal: controller.signal } : {}),
    }), timedOut]);
    if (!response.ok) throw new Error(`JWKS endpoint returned HTTP ${response.status}. Check the URL and that it serves a public JWKS document.`);
    if (response.url) {
      let finalUrl = null; try { finalUrl = new URL(response.url); } catch { /* opaque response URL */ }
      if (finalUrl && finalUrl.protocol !== "https:" && !(["localhost","127.0.0.1","[::1]"].includes(finalUrl.hostname) && finalUrl.protocol === "http:"))
        throw new Error("JWKS fetch was redirected away from https. Refusing keys served over plaintext after a redirect.");
      if (finalUrl && (finalUrl.username || finalUrl.password))
        throw new Error("JWKS fetch was redirected to a URL with credentials. Refusing it.");
    }
    const declared = Number(response.headers?.get?.("content-length") || 0);
    if (declared > maxBytes) throw new Error(`JWKS document is larger than ${maxBytes} bytes. Refusing oversized key set.`);
    text = await Promise.race([readBodyCapped(response, maxBytes), timedOut]);
  } catch (e) {
    if (e?.name === "AbortError" || /timed out/.test(safeText(e?.message))) throw new Error(`JWKS fetch timed out after ${timeoutMs} ms.`);
    if (/^JWKS (endpoint|document)/.test(safeText(e?.message))) throw e;
    throw new Error("JWKS fetch failed. In a browser this is usually CORS: the issuer must send Access-Control-Allow-Origin for this page, otherwise the browser blocks reading the response even though the URL works in curl. Paste the JWKS JSON manually as a fallback. (" + safeText(e?.message || e).slice(0, 160) + ")");
  } finally { clearTimeout(deadline); if (timer) clearTimeout(timer); }
  if (new TextEncoder().encode(text).length > maxBytes) throw new Error(`JWKS document is larger than ${maxBytes} bytes. Refusing oversized key set.`);
  let doc;
  try { doc = JSON.parse(text); } catch { throw new Error("JWKS endpoint did not return valid JSON."); }
  if (!doc || !Array.isArray(doc.keys)) throw new Error('JWKS JSON must be an object with a "keys" array.');
  const kids = [...new Set(doc.keys.map(k => (k && typeof k.kid === "string" ? k.kid : null)).filter(Boolean))];
  const previous = Array.isArray(options.previousKids) ? options.previousKids : null;
  const rotation = previous ? {
    added: kids.filter(k => !previous.includes(k)),
    removed: previous.filter(k => !kids.includes(k)),
    unchanged: kids.filter(k => previous.includes(k)),
  } : null;
  return { url: parsed.toString(), fetchedAt: new Date().toISOString(), keyCount: doc.keys.length, kids, rotation, document: doc, analysis: capFindings(analyzeJWK(text)) };
}

async function readBodyCapped(response, maxBytes) {
  const reader = response.body && typeof response.body.getReader === "function" ? response.body.getReader() : null;
  if (!reader) return response.text();
  const chunks = []; let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) { try { await reader.cancel(); } catch { /* already closed */ }
      throw new Error(`JWKS document is larger than ${maxBytes} bytes. Refusing oversized key set.`); }
    chunks.push(value);
  }
  const all = new Uint8Array(total); let off = 0;
  for (const chunk of chunks) { all.set(chunk, off); off += chunk.length; }
  return new TextDecoder().decode(all);
}
function shortValue(v) {
  if (v === undefined) return undefined;
  let s; try { s = JSON.stringify(v); } catch { s = safeText(v); }
  return s && s.length > 200 ? s.slice(0, 200) + "..." : v;
}
const SENSITIVE_DIFF_KEYS = new Set(["jwk","k","d","p","q","dp","dq","qi","oth","password","secret","private_key","client_secret","access_token","refresh_token","id_token","token","api_key","apikey","authorization","cookie","session","pin","otp"]);
function redactDeep(v, depth = 0) {
  if (!v || typeof v !== "object" || depth > 10) return v;
  if (Array.isArray(v)) return v.map(x => redactDeep(x, depth + 1));
  const out = {};
  for (const [k, val] of Object.entries(v)) out[k] = SENSITIVE_DIFF_KEYS.has(k.toLowerCase()) ? "(redacted)" : redactDeep(val, depth + 1);
  return out;
}
function diffObjects(label, a, b, changes) {
  const ao = isPlainObject(a) ? a : {}, bo = isPlainObject(b) ? b : {};
  const keys = [...new Set([...Object.keys(ao), ...Object.keys(bo)])].sort();
  for (const k of keys) {
    const path = label + "." + k;
    const show = v => SENSITIVE_DIFF_KEYS.has(k.toLowerCase()) ? "(redacted key material)" : shortValue(redactDeep(v));
    if (!(k in ao)) changes.push({ path, type: "added", before: undefined, after: show(bo[k]) });
    else if (!(k in bo)) changes.push({ path, type: "removed", before: show(ao[k]), after: undefined });
    else if (JSON.stringify(ao[k]) !== JSON.stringify(bo[k])) changes.push({ path, type: "changed", before: show(ao[k]), after: show(bo[k]) });
  }
}
export function diffTokens(aInput, bInput) {
  const a = analyze(aInput), b = analyze(bInput);
  const changes = [];
  if (a.kind !== b.kind) changes.push({ path: "kind", type: "changed", before: a.kind, after: b.kind });
  diffObjects("header", a.header, b.header, changes);
  diffObjects("payload", a.payload, b.payload, changes);
  if (Array.isArray(a.keys) || Array.isArray(b.keys)) {
    const aKids = (a.keys || []).map(k => k?.kid).filter(Boolean), bKids = (b.keys || []).map(k => k?.kid).filter(Boolean);
    for (const kid of bKids.filter(k => !aKids.includes(k))) changes.push({ path: "keys.kid", type: "added", before: undefined, after: kid });
    for (const kid of aKids.filter(k => !bKids.includes(k))) changes.push({ path: "keys.kid", type: "removed", before: kid, after: undefined });
    if ((a.keys || []).length !== (b.keys || []).length)
      changes.push({ path: "keys.length", type: "changed", before: (a.keys || []).length, after: (b.keys || []).length });
    // Same kid, different key material is a rotation (or a substitution). Report
    // that it changed without echoing the key material itself.
    const material = k => JSON.stringify([k?.kty, k?.crv, k?.n, k?.e, k?.x, k?.y]);
    const aByKid = new Map((a.keys || []).filter(k => k?.kid).map(k => [k.kid, k]));
    for (const k of (b.keys || [])) {
      if (k?.kid && aByKid.has(k.kid)) {
        const before = aByKid.get(k.kid);
        if (material(before) !== material(k))
          changes.push({ path: "keys." + k.kid, type: "changed", before: "key material", after: "different key material under the same kid (rotation or substitution)" });
        for (const field of ["alg", "use", "key_ops"]) {
          if (JSON.stringify(before[field]) !== JSON.stringify(k[field]))
            changes.push({ path: "keys." + k.kid + "." + field, type: "changed", before: shortValue(before[field]), after: shortValue(k[field]) });
        }
      }
    }
    const noKidMaterial = list => (list || []).filter(k => !k?.kid).map(material).sort();
    const aNoKid = noKidMaterial(a.keys), bNoKid = noKidMaterial(b.keys);
    if (JSON.stringify(aNoKid) !== JSON.stringify(bNoKid))
      changes.push({ path: "keys.material", type: "changed", before: "key material without kid", after: "different key material without kid (rotation or substitution)" });
  }
  const counts = r => { const c = {}; for (const x of r.findings || []) c[x.level] = (c[x.level] || 0) + 1; return c; };
  const summary = changes.length
    ? changes.map(c => sanitizeText(`${c.type} ${c.path}: ${c.before === undefined ? "(absent)" : JSON.stringify(c.before)} -> ${c.after === undefined ? "(absent)" : JSON.stringify(c.after)}`))
    : ["No header, payload or key differences found."];
  return {
    a: { kind: a.kind, score: a.score, grade: a.grade, error: a.error || null, findingCounts: counts(a) },
    b: { kind: b.kind, score: b.score, grade: b.grade, error: b.error || null, findingCounts: counts(b) },
    scoreDelta: (b.score ?? 0) - (a.score ?? 0),
    changes, summary,
  };
}
export const diffAnalyses = diffTokens;

export function createHistoryEntry(input, result, now = new Date()) {
  const text = safeText(input);
  let hash = 5381; for (let i = 0; i < text.length; i++) hash = ((hash << 5) + hash + text.charCodeAt(i)) >>> 0;
  return {
    id: now.getTime().toString(36) + "-" + hash.toString(36),
    at: now.toISOString(),
    kind: safeText(result?.kind || "unknown").slice(0, 20),
    score: typeof result?.score === "number" ? result.score : null,
    grade: safeText(result?.grade || "").slice(0, 2),
    alg: sanitizeText(result?.header?.alg || "").slice(0, 30),
    preview: sanitizeText(text.trim()).slice(0, 80),
    input: text,
  };
}
export function addHistoryEntry(list, entry, max = 20) {
  const clean = (Array.isArray(list) ? list : []).filter(e => e && typeof e.input === "string" && e.input !== entry.input);
  return [entry, ...clean].slice(0, Math.max(1, max));
}
export function sanitizeHistory(list, max = 20) {
  return (Array.isArray(list) ? list : [])
    .filter(e => e && typeof e.input === "string" && e.input.length <= 200000)
    .slice(0, max)
    .map(e => ({ id: safeText(e.id).slice(0, 60), at: safeText(e.at).slice(0, 40), kind: safeText(e.kind).slice(0, 20),
      score: typeof e.score === "number" ? e.score : null, grade: safeText(e.grade).slice(0, 2),
      alg: sanitizeText(e.alg).slice(0, 30), preview: sanitizeText(e.preview).slice(0, 80), input: e.input }));
}

export function filterCommands(commands, query = "") {
  const q = safeText(query).trim().toLowerCase();
  const list = (Array.isArray(commands) ? commands : []).filter(c => c && typeof c.title === "string");
  if (!q) return list;
  const scored = [];
  for (const c of list) {
    const hay = (c.title + " " + safeText(c.hint)).toLowerCase();
    let score = -1;
    if (hay.includes(q)) score = 100 - hay.indexOf(q);
    else { let i = 0; for (const ch of hay) if (ch === q[i]) i++; if (i === q.length) score = 10; }
    if (score >= 0) scored.push({ c, score });
  }
  return scored.sort((x, y) => y.score - x.score).map(x => x.c);
}

export async function verifyWithJWKS(token, jwks) {
  const parsed = parseTokenForVerify(token);
  if (parsed.error) return { valid: false, alg: parsed.alg ?? null, kid: null, reason: parsed.error };
  const alg = parsed.header.alg, kid = typeof parsed.header.kid === "string" ? parsed.header.kid : null;
  if (!/^(RS|PS|ES)(256|384|512)$/.test(alg || "") && !["EdDSA","Ed25519","Ed448"].includes(alg))
    return { valid: false, alg, kid, reason: "Only RS, PS, ES and EdDSA tokens can be verified against a JWKS. Refusing HMAC, none and unknown algs so a published key set can never become an HMAC secret." };
  const keys = Array.isArray(jwks?.keys) ? jwks.keys.filter(isPlainObject) : null;
  if (!keys || !keys.length) return { valid: false, alg, kid, reason: "JWKS must be an object with a non-empty keys array." };
  let candidates = kid ? keys.filter(k => k.kid === kid) : keys;
  if (!candidates.length) return { valid: false, alg, kid, reason: `No key with kid "${sanitizeText(kid)}" in this JWKS. Refusing to guess a different key.` };
  if (candidates.length > 1) return { valid: false, alg, kid, reason: kid
    ? `JWKS contains ${candidates.length} keys with kid "${sanitizeText(kid)}". Duplicate kid makes key selection ambiguous; refusing to pick one.`
    : "Token has no kid and the JWKS has more than one key. Refusing to try every key; add a kid to the token or pin one key." };
  const key = candidates[0];
  if (key.kty === "oct" || key.d || key.p || key.q || key.oth)
    return { valid: false, alg, kid, reason: "Selected JWKS entry carries symmetric or private key material. Refusing to verify with it." };
  if (key.use !== undefined && key.use !== "sig")
    return { valid: false, alg, kid, reason: `Selected key is labelled use "${sanitizeText(key.use)}", not "sig". Refusing to verify signatures with an encryption key.` };
  if (key.alg !== undefined && key.alg !== alg && !(key.alg === "EdDSA" && ["Ed25519","Ed448"].includes(alg)))
    return { valid: false, alg, kid, reason: `Selected key is bound to alg ${sanitizeText(key.alg)} but the token uses ${sanitizeText(alg)}. Refusing algorithm substitution.` };
  const result = await verifyAsymmetric(token, key);
  return { ...result, kid: key.kid ?? kid };
}
