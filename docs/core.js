// JOSE Lab core analysis. Pure functions, no network, runs in browser and Node.
export function b64urlToBytes(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("invalid base64url characters");
  let t = s.replace(/-/g, "+").replace(/_/g, "/");
  while (t.length % 4) t += "=";
  const bin = typeof atob === "function" ? atob(t) : Buffer.from(t, "base64").toString("binary");
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}
export function b64urlToText(s) { return new TextDecoder().decode(b64urlToBytes(s)); }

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
  // JSON.parse silently accepts nothing for NaN/Infinity, flag raw tokens too
  const nonFinite = /(^|[^"\\])\b(NaN|Infinity|-Infinity)\b/.test(text);
  return { value, error, duplicates, nonFinite };
}

const JWS_ALGS = ["HS256","HS384","HS512","RS256","RS384","RS512","PS256","PS384","PS512","ES256","ES256K","ES384","ES512","EdDSA","none"];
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
function f(level, message) { return { level, message }; }
function checkHeaderCommon(header, findings, kind) {
  if (header.typ !== undefined && typeof header.typ !== "string") findings.push(f("high","typ must be a string."));
  if (header.kid !== undefined) {
    if (typeof header.kid !== "string" || !header.kid) findings.push(f("high","kid must be a non-empty string."));
    else if (/['"\\;]|--|\.\.\//.test(header.kid)) findings.push(f("high","kid contains characters often used in SQL injection or path traversal. Treat kid as an opaque lookup key, never as a query or file path."));
  }
  if (header.jku || header.x5u) findings.push(f("high","Header carries jku/x5u. Never fetch keys from a URL supplied by the token itself. Pin trusted key sources server side."));
  if (header.jwk) findings.push(f("critical","Header embeds a jwk. Accepting an attacker supplied key is a classic signature bypass. Ignore embedded keys unless the key is pinned and verified out of band."));
  if (header.x5c) findings.push(f("medium","Header embeds x5c certificates. Validate the full chain to a trusted root, do not trust the leaf alone."));
  checkCrit(header, findings);
}

export function analyzeJWT(token, nowSeconds = Math.floor(Date.now() / 1000)) {
  const findings = []; const parts = String(token).trim().split(".");
  if (parts.length !== 3) return { kind: "JWT", error: `Expected 3 parts separated by dots, found ${parts.length}.`, findings };
  let headerText, payloadText, header, payload;
  try { headerText = b64urlToText(parts[0]); payloadText = b64urlToText(parts[1]); }
  catch (e) { return { kind: "JWT", error: "Header or payload is not valid base64url UTF-8.", findings }; }
  const hp = parseJSONStrict(headerText), pp = parseJSONStrict(payloadText);
  header = hp.value; payload = pp.value;
  for (const [label, p] of [["header", hp], ["payload", pp]]) {
    if (p.error) findings.push(f("critical",`${label} is not valid JSON: ${p.error}`));
    for (const d of p.duplicates) findings.push(f("critical",`Duplicate JSON key "${d}" in ${label}. Parsers disagree on first versus last value, which enables smuggling between services.`));
    if (p.nonFinite) findings.push(f("critical",`${label} contains NaN or Infinity. These are not valid JSON numbers and NumericDate checks must reject them.`));
  }
  if (header && typeof header === "object") {
    checkHeaderCommon(header, findings, "JWT");
    if (!header.alg) findings.push(f("critical","Missing alg in header."));
    else if (header.alg === "none") findings.push(f("critical",'alg is "none". Unsigned tokens must be rejected unless the application explicitly expects them, which it almost never should.'));
    else if (!JWS_ALGS.includes(header.alg)) findings.push(f("high",`Unknown alg "${header.alg}". Reject algorithms outside an explicit allowlist.`));
    if (typeof header.alg === "string" && header.alg.startsWith("HS")) findings.push(f("medium","HMAC algorithm. Key confusion risk: never let an RSA/EC public key be used as an HMAC secret. Bind each key to one algorithm family server side."));
    if (parts[2] === "" && header.alg !== "none") findings.push(f("critical","Signature part is empty but alg is not none."));
    if (parts[2] !== "" && header.alg === "none") findings.push(f("high",'alg is "none" but a signature part is present. Reject this mismatch.'));
    if (header.typ && String(header.typ).toUpperCase() !== "JWT" && String(header.typ).toLowerCase() !== "at+jwt") findings.push(f("low",`typ is "${header.typ}", not JWT. Confirm the token type matches what this endpoint expects.`));
  }
  if (payload && typeof payload === "object") {
    for (const claim of ["exp","nbf","iat"]) {
      if (!(claim in payload)) { if (claim === "exp") findings.push(f("high","No exp claim. Tokens without expiry live forever if leaked.")); continue; }
      const v = payload[claim];
      if (typeof v !== "number" || !Number.isFinite(v)) findings.push(f("critical",`${claim} must be a finite NumericDate number, found ${JSON.stringify(v)}. NaN, Infinity and strings must be rejected.`));
      else if (claim === "exp" && v <= nowSeconds) findings.push(f("high",`Token expired at ${new Date(v * 1000).toISOString()}.`));
      else if (claim === "nbf" && v > nowSeconds) findings.push(f("medium",`Token is not valid before ${new Date(v * 1000).toISOString()}.`));
      else if (claim === "iat" && v > nowSeconds + 300) findings.push(f("medium","iat is in the future. Check clock skew handling."));
    }
    if (typeof payload.exp === "number" && typeof payload.iat === "number" && payload.exp - payload.iat > 86400 * 30)
      findings.push(f("medium","Token lifetime is longer than 30 days. Long lived bearer tokens raise the cost of a leak."));
    if (!payload.iss) findings.push(f("low","No iss claim. Validate the issuer against an allowlist when present."));
    if (!payload.aud) findings.push(f("low","No aud claim. Validate the audience so tokens minted for another service are rejected here."));
  }
  if (!findings.length) findings.push(f("ok","No structural issues found. Signature verification still has to happen server side with a pinned key and algorithm allowlist."));
  return { kind: "JWT", header, payload, signatureBytes: safeLen(parts[2]), findings };
}
function safeLen(s) { try { return b64urlToBytes(s).length; } catch { return -1; } }

export function analyzeJWE(token) {
  const findings = []; const parts = String(token).trim().split(".");
  if (parts.length !== 5) return { kind: "JWE", error: `Expected 5 parts for compact JWE, found ${parts.length}.`, findings };
  let headerText; try { headerText = b64urlToText(parts[0]); } catch { return { kind: "JWE", error: "Protected header is not valid base64url UTF-8.", findings }; }
  const hp = parseJSONStrict(headerText); const header = hp.value;
  if (hp.error) findings.push(f("critical",`Header is not valid JSON: ${hp.error}`));
  for (const d of hp.duplicates) findings.push(f("critical",`Duplicate JSON key "${d}" in header.`));
  const sizes = { encryptedKey: safeLen(parts[1]), iv: safeLen(parts[2]), ciphertext: safeLen(parts[3]), tag: safeLen(parts[4]) };
  if (header && typeof header === "object") {
    checkHeaderCommon(header, findings, "JWE");
    if (!JWE_ALGS.includes(header.alg)) findings.push(f("high",`Unknown or missing key management alg "${header.alg}". Use an explicit allowlist.`));
    if (header.alg === "RSA1_5") findings.push(f("critical","RSA1_5 is vulnerable to Bleichenbacher padding oracle attacks. Use RSA-OAEP instead."));
    if (!JWE_ENCS.includes(header.enc)) findings.push(f("high",`Unknown or missing enc "${header.enc}".`));
    if (header.zip !== undefined && header.zip !== "DEF") findings.push(f("high",`Unknown zip value "${header.zip}". Only DEF is defined, and decompression needs a size limit.`));
    if (header.zip === "DEF") findings.push(f("medium","zip DEF compression is enabled. Enforce a maximum decompressed size to avoid zip bombs."));
    if (typeof header.alg === "string" && header.alg.startsWith("PBES2")) {
      if (typeof header.p2c !== "number" || !Number.isInteger(header.p2c) || header.p2c <= 0) findings.push(f("critical","PBES2 p2c must be a positive integer. Booleans, floats and strings must be rejected."));
      else if (header.p2c < 1000) findings.push(f("high",`PBES2 p2c is ${header.p2c}. RFC 7518 recommends at least 1000 iterations, modern guidance is far higher.`));
      const saltLen = typeof header.p2s === "string" ? safeLen(header.p2s) : -1;
      if (saltLen < 8) findings.push(f("critical",`PBES2 salt p2s decodes to ${saltLen} octets. RFC 7518 requires at least 8 octets of salt input.`));
    }
    if (typeof header.enc === "string" && header.enc.endsWith("GCM")) {
      if (sizes.iv !== 12) findings.push(f("critical",`AES-GCM IV is ${sizes.iv} octets. RFC 7518 requires a 96 bit (12 octet) IV. Reject other lengths instead of passing them to the cipher.`));
      if (sizes.tag !== 16) findings.push(f("critical",`AES-GCM tag is ${sizes.tag} octets. RFC 7518 requires a 128 bit (16 octet) tag. Truncated tags weaken authentication.`));
    }
    if (typeof header.enc === "string" && header.enc.includes("CBC") && sizes.iv !== 16)
      findings.push(f("high",`AES-CBC IV is ${sizes.iv} octets, expected 16.`));
    if (header.alg === "dir" && sizes.encryptedKey !== 0) findings.push(f("high","alg dir must have an empty encrypted key part."));
  }
  if (!findings.length) findings.push(f("ok","No structural issues found. Decryption still needs a pinned key, algorithm allowlist and constant time error handling."));
  return { kind: "JWE", header, sizes, findings };
}

const CURVES = ["P-256","P-384","P-521","secp256k1","Ed25519","Ed448","X25519","X448"];
export function analyzeJWK(text) {
  const findings = []; const p = parseJSONStrict(String(text).trim());
  if (p.error) return { kind: "JWK", error: `Not valid JSON: ${p.error}`, findings };
  for (const d of p.duplicates) findings.push(f("critical",`Duplicate JSON key "${d}".`));
  const keys = Array.isArray(p.value?.keys) ? p.value.keys : [p.value];
  const kids = new Set();
  keys.forEach((key, idx) => {
    const at = keys.length > 1 ? `keys[${idx}] ` : "";
    if (!key || typeof key !== "object") { findings.push(f("critical",`${at}is not an object.`)); return; }
    if (!["RSA","EC","OKP","oct","AKP"].includes(key.kty)) findings.push(f("high",`${at}unknown or missing kty "${key.kty}".`));
    if (key.kid !== undefined) {
      if (kids.has(key.kid)) findings.push(f("critical",`Duplicate kid "${key.kid}" in key set. Lookup by kid becomes ambiguous.`));
      kids.add(key.kid);
    } else if (keys.length > 1) findings.push(f("medium",`${at}has no kid in a multi key set.`));
    if ((key.kty === "EC" || key.kty === "OKP") && !CURVES.includes(key.crv)) findings.push(f("high",`${at}unknown crv "${key.crv}".`));
    if (key.kty === "RSA" && (!key.n || !key.e)) findings.push(f("high",`${at}RSA key is missing n or e.`));
    if (key.kty === "EC" && (!key.x || !key.y)) findings.push(f("high",`${at}EC key is missing x or y.`));
    if (key.kty === "oct") findings.push(f("critical",`${at}is a symmetric oct key. Publishing it in a JWKS hands the secret to everyone.`));
    if (key.d || key.p || key.q || key.dp || key.dq || key.qi) findings.push(f("critical",`${at}contains private key material. Never publish private parameters.`));
    if (key.use && !["sig","enc"].includes(key.use)) findings.push(f("medium",`${at}use "${key.use}" is not sig or enc.`));
    if (key.alg && key.kty === "RSA" && String(key.alg).startsWith("HS")) findings.push(f("critical",`${at}binds an RSA key to an HMAC alg. That is the key confusion pattern.`));
  });
  if (!findings.length) findings.push(f("ok","No structural issues found in this key material."));
  return { kind: "JWK", keys, findings };
}

export function analyze(input) {
  const text = String(input).trim();
  if (text.startsWith("{")) return analyzeJWK(text);
  const parts = text.split(".");
  if (parts.length === 5) return analyzeJWE(text);
  return analyzeJWT(text);
}
export function reportText(result) {
  const lines = [`JOSE Lab report: ${result.kind}`];
  if (result.error) lines.push("Error: " + result.error);
  for (const item of result.findings || []) lines.push(`[${item.level.toUpperCase()}] ${item.message}`);
  lines.push("Analyzed locally in the browser. No token was sent anywhere.");
  return lines.join("\n");
}
