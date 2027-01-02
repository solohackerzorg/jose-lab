import assert from "node:assert";
import { analyze, analyzeJWT, analyzeJWE, analyzeJWK, findDuplicateKeys } from "../docs/core.js";
let n = 0; const ok = (c, m) => { assert.ok(c, m); n++; };
const has = (r, s) => r.findings.some(x => x.message.includes(s));

ok(findDuplicateKeys('{"a":1,"a":2,"b":{"c":1,"c":2}}').join() === "a,b.c", "dup keys");
const good = analyzeJWT("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0xIn0.eyJzdWIiOiIxMjMiLCJuYW1lIjoiRGVtbyIsImlhdCI6MTczNTY4OTYwMCwiZXhwIjo0MTAyNDQ0ODAwfQ.ZGVtby1zaWduYXR1cmUtbm90LXJlYWw", 1735689600);
ok(good.payload.sub === "123", "decode payload");
const none = analyzeJWT("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsImV4cCI6NDEwMjQ0NDgwMH0.");
ok(has(none, 'alg is "none"'), "none warning");
const dup = analyzeJWT("eyJhbGciOiJIUzI1NiIsImFsZyI6Im5vbmUiLCJ0eXAiOiJKV1QifQ.eyJzdWIiOiJhIiwic3ViIjoiYWRtaW4iLCJleHAiOjQxMDI0NDQ4MDB9.eA");
ok(has(dup, 'Duplicate JSON key "alg"') && has(dup, 'Duplicate JSON key "sub"'), "dup token");
const exp = analyzeJWT("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InJzYS0yMDI0In0.eyJzdWIiOiIxMjMiLCJleHAiOjE2MDAwMDAwMDAsIm5iZiI6MTcwMDAwMDAwMCwiaWF0IjoidG9tb3Jyb3cifQ.c2ln", 1735689600);
ok(has(exp, "expired") && has(exp, "iat must be a finite NumericDate"), "dates");
const jwe = analyzeJWE("eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJlbmMiOiJBMTI4R0NNIiwicDJjIjoxMDAsInAycyI6ImMyaHZjblEiLCJ6aXAiOiJERUYiLCJjcml0IjpbImV4cCJdLCJleHAiOjF9.d3JhcHBlZA.MTIzNDU2Nzg.Y2lwaGVy.dGFnMTIz");
ok(has(jwe, "p2c is 100") && has(jwe, "salt") && has(jwe, "AES-GCM IV is 8") && has(jwe, "tag is 6"), "jwe checks");
const jwk = analyzeJWK('{"keys":[{"kty":"RSA","kid":"a","n":"abc","e":"AQAB"},{"kty":"EC","kid":"a","crv":"P-999","x":"x","y":"y"},{"kty":"oct","kid":"b","k":"c2VjcmV0"}]}');
ok(has(jwk, 'Duplicate kid "a"') && has(jwk, 'unknown crv') && has(jwk, "symmetric oct"), "jwk checks");
ok(analyze('{"kty":"oct","k":"AA"}').kind === "JWK", "auto detect");
console.log(`${n} tests passed`);

// v2 features
import { signHS, verifyHS, verifyAsymmetric, buildToken, generateJWK, pemToJwk, jwkToPem, jwkThumbprint, checkClaimPolicy, ATTACK_LIBRARY, encodeShareableFindings, decodeShareableFindings, analyzeX5c, x5cValidity, detectNestedJWT } from "../docs/core.js";
const signed = await signHS({alg:"HS256",typ:"JWT"},{sub:"1",iss:"https://issuer.example",aud:"api",exp:4102444800},"test-secret");
ok((await verifyHS(signed,"test-secret")).valid===true,"hs verify");
ok((await verifyHS(signed,"wrong")).valid===false,"hs reject wrong");
const built = await buildToken({payload:{sub:"2",exp:4102444800},secret:"s3cret"});
ok((await verifyHS(built,"s3cret")).valid,"builder");
const ec = await generateJWK("EC");
ok(ec.publicJwk.kty==="EC"&&ec.privateJwk.d,"ec generate");
const pem = await jwkToPem(ec.publicJwk);
ok(pem.includes("BEGIN PUBLIC KEY"),"jwk to pem");
const back = await pemToJwk(pem,"ES256");
ok(back.x===ec.publicJwk.x&&back.y===ec.publicJwk.y,"pem to jwk roundtrip");
const rsa = await generateJWK("RSA");
ok(rsa.publicJwk.kty==="RSA"&&rsa.publicJwk.n,"rsa generate");
const oct = await generateJWK("oct");
ok(oct.privateJwk.kty==="oct"&&oct.privateJwk.k.length>=40,"oct generate");
const thumb = await jwkThumbprint({kty:"oct",k:"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"});
ok(typeof thumb==="string"&&thumb.length===43,"thumbprint shape");
ok(checkClaimPolicy({sub:"1"},{required:["iss","aud","sub","exp"]}).length===3,"policy missing");
ok(checkClaimPolicy({iss:"i",aud:["a","api"],sub:"1",exp:9},{iss:"i",aud:"api"}).some(x=>x.level==="ok"),"policy pass");
ok(ATTACK_LIBRARY.length>=7&&ATTACK_LIBRARY.every(a=>analyze(a.token).findings.length>0),"attack library analyzes");
const shared=decodeShareableFindings(encodeShareableFindings(analyze(ATTACK_LIBRARY[0].token)));
ok(shared.findings.length>0&&!JSON.stringify(shared).includes(ATTACK_LIBRARY[0].token),"share findings no token");
ok(detectNestedJWT({cty:"JWT"},{}).length===1,"nested cty");
// ES256 sign with generated key via WebCrypto then verifyAsymmetric
{
  const pair=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
  const pub=await crypto.subtle.exportKey("jwk",pair.publicKey);
  const { textToB64url, bytesToB64url } = await import("../docs/core.js");
  const input=textToB64url('{"alg":"ES256","typ":"JWT"}')+"."+textToB64url('{"sub":"1","exp":4102444800}');
  const sig=await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},pair.privateKey,new TextEncoder().encode(input));
  const tok=input+"."+bytesToB64url(new Uint8Array(sig));
  ok((await verifyAsymmetric(tok,pub)).valid===true,"es256 verify jwk");
  ok((await verifyAsymmetric(tok,await jwkToPem(pub))).valid===true,"es256 verify pem");
}
const x5c="MIIDETCCAfmgAwIBAgIUOMpkivhekybuFvD9TMVDi3rz7dMwDQYJKoZIhvcNAQELBQAwGDEWMBQGA1UEAwwNam9zZS1sYWItdGVzdDAeFw0yNjEyMjkwNTE4NDZaFw0zNjEyMjYwNTE4NDZaMBgxFjAUBgNVBAMMDWpvc2UtbGFiLXRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDPi2ZEtXxNqU6xh4MtN2RPXK7tyK3RivaX5rwofF0xIgVOzGtEwZBeIvsRDN+0O4DvG18Qslt7Wswp4Y9HWpsg+JTD51LhwR9313j1A1TiEHPNfYSEOwJ1PQjNYZVh0dxhmKd/d09ZXKRdIWaeXceVSSSpUV0RV7YmKX9iUHhRIhguVLMuxlJnEzGvVBjJMc5dmpVGBxz0+ATM7WMMXeADsXrJ1eA7hieMKrA/TR3h70ITREYUVUZ1ldAyFdpYZ/I5Qc8kDshArmEgm0xvjSZX82KokgoB++Cfu5DUaWvq0xO5cvsOL0sGlb08JpcVyTQvttRRmieLGNsIn8vLmfbTAgMBAAGjUzBRMB0GA1UdDgQWBBSr56/sUM/glaelpM6+pOMJl6ozYDAfBgNVHSMEGDAWgBSr56/sUM/glaelpM6+pOMJl6ozYDAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAmbt9bV613yni0dI+5EjLqd8cRIvcl1aD7J8gAsKEMan071ct9VWR4AKZWVTfjWuj7lz4w/KetliMLuxDz/G6VMlwivONrLpjNduTHcnqO7uqGtvwiq/AaNoj+6Y0eVf/7BloMFyC3h6DOeBdq1B4GhBI4KaJQzaAaxdbWxZeL66LBb127OUtMpI/7y1n6E993pX83P7z0mw+zAua+sXXksaTyYsDoJ61VMze1EiPLp0zaMdR0Xg6GeXLMmok2g+FrvT13H/fG3CWoxDZFpZXtziT3Mwh8fSfICJrL3vzxWaHvlH4/Eyc+k2CIWRJ4/yf9iIymy3ypFt5gaQDM4uT9";
const validity=x5cValidity(x5c);
ok(validity.notAfter>validity.notBefore,"x5c validity parse");
ok(analyzeX5c({x5c:[x5c]},new Date("2100-01-01")).some(x=>x.message.includes("expired")),"x5c expired finding");
console.log(`v2 ok, total ${n} tests passed`);

// Cycle 2 hardening regressions
{
  const { textToB64url } = await import("../docs/core.js");
  const tok = (h, p) => textToB64url(JSON.stringify(h)) + "." + textToB64url(JSON.stringify(p)) + ".eA";
  // Shared-findings link must not carry attacker-controlled level into innerHTML
  const evil = decodeShareableFindings(textToB64url(JSON.stringify({kind:"JWT",findings:[{level:'x"><img src=x onerror=alert(1)>',message:"hi"}]})));
  ok(evil.findings[0].level === "low", "shared level sanitized");
  ok(Array.isArray(decodeShareableFindings(textToB64url('{"kind":"x","findings":"nope"}')).findings), "shared findings coerced to array");
  // Huge NumericDate must not crash date formatting
  ok(has(analyzeJWT(tok({alg:"HS256"},{exp:-1e20})), "outside the representable date range"), "huge exp no crash");
  ok(has(analyzeJWT(tok({alg:"HS256"},{exp:4102444800,nbf:1e20})), "outside the representable date range"), "huge nbf no crash");
  // NaN/Infinity words inside string claims are not raw JSON tokens
  ok(!has(analyzeJWT(tok({alg:"HS256"},{sub:"x NaN Infinity y",exp:4102444800,iss:"i",aud:"a"})), "contains NaN"), "string NaN not flagged");
  ok(has(analyzeJWT(textToB64url('{"alg":"HS256"}') + "." + textToB64url('{"exp":NaN}') + ".eA"), "contains NaN"), "raw NaN flagged");
  // Non-object header/payload must never report ok
  const scalar = analyzeJWT(tok("x", 123));
  ok(has(scalar, "header must be a JSON object") && has(scalar, "payload must be a JSON object"), "scalar header/payload rejected");
  ok(!analyzeJWT(tok(null, null)).findings.some(x => x.level === "ok"), "null header/payload not ok");
  // Unknown HMAC alg fails closed instead of throwing
  ok((await verifyHS(tok({alg:"HS999"},{sub:1}), "s")).valid === false, "HS999 refused");
  // Policy alg allowlist fails closed when token alg is not supplied, and checks it when supplied
  ok(checkClaimPolicy({iss:"i",aud:"a",sub:"1",exp:1},{algAllowlist:["RS256"]}).some(x => x.level === "critical"), "policy alg fail closed");
  ok(checkClaimPolicy({iss:"i",aud:"a",sub:"1",exp:1},{algAllowlist:["RS256"],alg:"HS256"}).some(x => x.message.includes("outside the policy allowlist")), "policy alg checked");
  // Builder refuses an unsigned token labelled with a signing alg; thumbprint needs required members
  let threw = false; try { await buildToken({payload:{sub:1},header:{alg:"HS256"}}); } catch { threw = true; }
  ok(threw, "unsigned HS256 build refused");
  threw = false; try { await jwkThumbprint({kty:"EC",crv:"P-256",y:"y"}); } catch { threw = true; }
  ok(threw, "thumbprint missing member refused");
}
console.log(`cycle2 ok, total ${n} tests passed`);
// v3 advancements
{
 const {scoreFindings,riskyClaims,checkWeakHSSecret,ecdsaSignatureCheck,analyzeJWK,analyzeJWT,signHS}=await import("../docs/core.js");
 assert.equal(scoreFindings([{level:"critical"}]).grade,"C");
 assert.ok(riskyClaims({admin:true,role:"admin"}).length>=2);
 const t=await signHS({alg:"HS256",typ:"JWT"},{sub:"1"},"secret");
 const w=await checkWeakHSSecret(t); assert.equal(w.weak,true); assert.equal(w.secret,"secret");
 assert.ok(ecdsaSignatureCheck("ES256","AAAA").length>=1);
 const weakRsa=analyzeJWK(JSON.stringify({kty:"RSA",kid:"x",n:"AQAB",e:"AQAB"}));
 assert.ok(weakRsa.findings.some(x=>/below 2048/.test(x.message)));
 const b64=analyzeJWT(Buffer.from('{"alg":"HS256","b64":false,"crit":["b64"]}').toString('base64url')+"."+Buffer.from('{"sub":"1","exp":4102444800}').toString('base64url')+".eA");
 assert.ok(b64.findings.some(x=>/RFC 7797/.test(x.message)));
 assert.ok(b64.score!==undefined&&b64.fingerprint.length);
 console.log("v3 ok");
}

// v3.1 suggestions: JWKS fetch, diff, history, commands, fuzz, large JWKS performance
{
  const core = await import("../docs/core.js");
  const { fetchJWKS, diffTokens, createHistoryEntry, addHistoryEntry, sanitizeHistory, filterCommands, analyze, textToB64url } = core;

  // Live JWKS fetch with injected fetch: success, rotation, CORS honesty, guards
  const jwksDoc = { keys: [
    { kty: "RSA", kid: "k1", n: "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUMUzewgfBWep4bRNLq7h-9Ql9pQzU7Cj7xOa7sE3p8r7h0", e: "AQAB" },
    { kty: "EC", kid: "k2", crv: "P-256", x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0" },
  ]};
  const fakeFetch = async () => ({ ok: true, status: 200, headers: { get: () => null }, text: async () => JSON.stringify(jwksDoc) });
  const fetched = await fetchJWKS("https://issuer.example/.well-known/jwks.json", { fetchImpl: fakeFetch, previousKids: ["k1", "old"] });
  assert.equal(fetched.keyCount, 2); assert.deepEqual(fetched.kids, ["k1", "k2"]);
  assert.deepEqual(fetched.rotation.added, ["k2"]); assert.deepEqual(fetched.rotation.removed, ["old"]);
  assert.ok(fetched.analysis.findings.length > 0, "fetched JWKS analyzed");
  let msg = ""; try { await fetchJWKS("http://issuer.example/jwks.json", { fetchImpl: fakeFetch }); } catch (e) { msg = e.message; }
  assert.match(msg, /must use https/, "plaintext JWKS refused");
  msg = ""; try { await fetchJWKS("https://issuer.example/jwks.json", { fetchImpl: async () => { throw new TypeError("Failed to fetch"); } }); } catch (e) { msg = e.message; }
  assert.match(msg, /CORS/, "CORS failure explained honestly");
  msg = ""; try { await fetchJWKS("https://issuer.example/jwks.json", { fetchImpl: async () => ({ ok: true, status: 200, headers: { get: () => null }, text: async () => '{"nope":1}' }) }); } catch (e) { msg = e.message; }
  assert.match(msg, /keys.*array/, "non-JWKS JSON refused");
  msg = ""; try { await fetchJWKS("not a url", { fetchImpl: fakeFetch }); } catch (e) { msg = e.message; }
  assert.match(msg, /valid JWKS URL/, "bad URL refused");

  // Token diff
  const tokA = textToB64url('{"alg":"HS256","typ":"JWT","kid":"a"}') + "." + textToB64url('{"sub":"1","role":"user","exp":4102444800}') + ".eA";
  const tokB = textToB64url('{"alg":"none","typ":"JWT","kid":"b"}') + "." + textToB64url('{"sub":"1","role":"admin","aud":"api","exp":4102444800}') + ".";
  const d = diffTokens(tokA, tokB);
  assert.ok(d.changes.some(c => c.path === "header.alg" && c.before === "HS256" && c.after === "none"), "diff alg");
  assert.ok(d.changes.some(c => c.path === "payload.role" && c.type === "changed"), "diff role");
  assert.ok(d.changes.some(c => c.path === "payload.aud" && c.type === "added"), "diff added claim");
  assert.ok(d.scoreDelta < 0, "diff score drops for alg none");
  assert.equal(diffTokens(tokA, tokA).changes.length, 0, "identical tokens no diff");
  const kd = diffTokens(JSON.stringify({ keys: [{ kty: "RSA", kid: "a", n: "abc", e: "AQAB" }] }),
                        JSON.stringify({ keys: [{ kty: "RSA", kid: "b", n: "abc", e: "AQAB" }] }));
  assert.ok(kd.changes.some(c => c.path === "keys.kid" && c.type === "added" && c.after === "b"), "diff kid rotation");

  // History helpers: dedupe, cap, sanitize hostile stored data
  let hist = [];
  const e1 = createHistoryEntry(tokA, analyze(tokA), new Date("2026-12-29T00:00:00Z"));
  hist = addHistoryEntry(hist, e1); hist = addHistoryEntry(hist, e1);
  assert.equal(hist.length, 1, "history dedupes exact input");
  for (let i = 0; i < 30; i++) hist = addHistoryEntry(hist, createHistoryEntry(tokA + i, analyze(tokA)));
  assert.equal(hist.length, 20, "history capped at 20");
  const clean = sanitizeHistory([{ input: "x", kind: "<script>", score: "bad" }, { input: 42 }, null, "junk"]);
  assert.equal(clean.length, 1); assert.equal(clean[0].score, null, "history sanitize coerces score");

  // Command palette filtering
  const cmds = [{ title: "Analyze main input", hint: "Ctrl Enter" }, { title: "Toggle theme", hint: "Alt T" }, { title: "Fetch live JWKS", hint: "CORS" }];
  assert.equal(filterCommands(cmds, "").length, 3);
  assert.equal(filterCommands(cmds, "jwks")[0].title, "Fetch live JWKS");
  assert.equal(filterCommands(cmds, "tgl")[0].title, "Toggle theme", "fuzzy subsequence match");
  assert.equal(filterCommands(cmds, "zzzz").length, 0);

  // Fuzz robustness: seeded mutations and hostile shapes never throw
  let seed = 123456789;
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=.{}[]\"':,NaNInfinitytruefalsenull \n\t\x00\xff";
  for (let i = 0; i < 600; i++) {
    const len = Math.floor(rnd() * 400);
    let s = ""; for (let j = 0; j < len; j++) s += alphabet[Math.floor(rnd() * alphabet.length)];
    if (i % 3 === 0) s = tokA.split("").map(c => rnd() < 0.08 ? alphabet[Math.floor(rnd() * alphabet.length)] : c).join("");
    const r = analyze(s);
    assert.ok(r && Array.isArray(r.findings), "fuzz analyze returns findings, case " + i);
  }
  for (const hostile of ["", "   ", ".", "..", "....", "{}", "[]", '{"keys":"nope"}', '{"keys":[null,42,"x",[]]}',
      "[".repeat(5000), "{".repeat(5000), "a".repeat(300000), textToB64url("[".repeat(2000)) + ".eA.eA",
      '{"kty":"RSA","kid":{},"n":123,"e":[]}', null, undefined, 42, {}]) {
    const r = analyze(hostile);
    assert.ok(r && Array.isArray(r.findings), "hostile input handled: " + String(hostile).slice(0, 30));
  }
  assert.match(analyze("a".repeat(2100000)).error, /2 MB/, "oversized input refused");

  // Performance: large JWKS (2000 RSA keys) stays responsive
  const bigN = Buffer.alloc(256, 0xb7).toString("base64url");
  const big = JSON.stringify({ keys: Array.from({ length: 2000 }, (_, i) => ({ kty: "RSA", kid: "k" + i, n: bigN, e: "AQAB", use: "sig", alg: "RS256" })) });
  const t0 = performance.now();
  const bigResult = analyze(big);
  const elapsed = performance.now() - t0;
  assert.equal(bigResult.keys.length, 2000, "large JWKS all keys analyzed");
  assert.ok(elapsed < 5000, `large JWKS analyzed in ${elapsed.toFixed(0)} ms (limit 5000 ms)`);
  console.log(`v3.1 ok (large JWKS 2000 keys in ${elapsed.toFixed(0)} ms)`);
}

// Cycle 7: false-clean hardening, CBC/ECDH JWE params, same-kid rotation diff
{
  const core = await import("../docs/core.js");
  const { analyzeJWT, analyzeJWE, analyzeJWK, diffTokens, checkWeakHSSecret, verifyHS, fetchJWKS, textToB64url, bytesToB64url } = core;
  const has = (r, s) => r.findings.some(x => x.message.includes(s));
  const tok = (h, p, s = "eA") => textToB64url(JSON.stringify(h)) + "." + textToB64url(JSON.stringify(p)) + "." + s;

  // Empty or malformed key sets must never score clean
  assert.ok(has(analyzeJWK('{"keys":[]}'), "empty"), "empty JWKS flagged");
  assert.ok(!analyzeJWK('{"keys":[]}').findings.some(x => x.level === "ok"), "empty JWKS not ok");
  assert.ok(has(analyzeJWK('{"keys":{}}'), "keys must be an array"), "non-array keys flagged");
  assert.ok(has(analyzeJWK('{"kty":"RSA","kid":"x","n":"!!!","e":"AQAB"}'), "not valid base64url"), "invalid RSA modulus flagged");
  assert.ok(has(analyzeJWK('{"kty":"OKP","crv":"Ed25519","kid":"x"}'), "missing x"), "OKP missing x flagged");
  assert.ok(has(analyzeJWK(JSON.stringify({kty:"OKP",crv:"Ed25519",kid:"x",x:bytesToB64url(new Uint8Array(10))})), "expected 32"), "OKP x length flagged");
  assert.ok(has(analyzeJWK('{"kty":"EC","crv":"P-256","kid":"x","x":"AAAA","y":"AAAA","alg":"RS256"}'), "key confusion"), "EC key bound to RS256 flagged");
  assert.ok(has(analyzeJWK('{"kty":"RSA","kid":123,"n":"abc","e":"AQAB"}'), "kid must be a non-empty string"), "non-string kid flagged");

  // Invalid signature encoding and invalid UTF-8 must not pass as clean
  assert.ok(has(analyzeJWT(tok({alg:"HS256",typ:"JWT"},{sub:"1",iss:"i",aud:"a",exp:4102444800},"A")), "Signature is not valid base64url"), "invalid signature encoding flagged");
  const badUtf8 = textToB64url('{"alg":"HS256"}') + "." + bytesToB64url(new Uint8Array([123,34,115,117,98,34,58,34,255,34,125])) + ".eA";
  assert.ok(analyzeJWT(badUtf8).error, "invalid UTF-8 payload rejected");
  assert.throws(() => core.b64urlToBytes("A"), /base64url/, "length mod 4 == 1 rejected");

  // Claim types and date consistency
  const claims = analyzeJWT(tok({alg:"HS256"},{iss:123,aud:[123,""],sub:{},exp:1000,iat:2000,nbf:3000}), 500);
  assert.ok(has(claims, "iss must be a non-empty string"), "iss type flagged");
  assert.ok(has(claims, "aud must be"), "aud type flagged");
  assert.ok(has(claims, "sub must be a non-empty string"), "sub type flagged");
  assert.ok(has(claims, "nbf is after exp"), "nbf after exp flagged");
  assert.ok(has(claims, "iat is after exp"), "iat after exp flagged");

  // JWE CBC tag/ciphertext and ECDH-ES epk / wrapped-key presence
  const cbc = analyzeJWE(textToB64url('{"alg":"RSA-OAEP","enc":"A256CBC-HS512"}') + ".eA." + bytesToB64url(new Uint8Array(16)) + "." + bytesToB64url(new Uint8Array(10)) + "." + bytesToB64url(new Uint8Array(5)));
  assert.ok(has(cbc, "AES-CBC tag is 5 octets, expected 32"), "CBC tag length flagged");
  assert.ok(has(cbc, "ciphertext is 10 octets"), "CBC ciphertext block size flagged");
  const ecdh = analyzeJWE(textToB64url('{"alg":"ECDH-ES","enc":"A128GCM"}') + ".." + bytesToB64url(new Uint8Array(12)) + ".eA." + bytesToB64url(new Uint8Array(16)));
  assert.ok(has(ecdh, "epk"), "ECDH-ES missing epk flagged");
  const noWrap = analyzeJWE(textToB64url('{"alg":"RSA-OAEP","enc":"A128GCM"}') + ".." + bytesToB64url(new Uint8Array(12)) + ".eA." + bytesToB64url(new Uint8Array(16)));
  assert.ok(has(noWrap, "encrypted key part is empty"), "missing wrapped key flagged");
  const badPart = analyzeJWE(textToB64url('{"alg":"RSA-OAEP","enc":"A128GCM"}') + ".!!!." + bytesToB64url(new Uint8Array(12)) + ".eA." + bytesToB64url(new Uint8Array(16)));
  assert.ok(has(badPart, "not valid base64url"), "invalid JWE part flagged");

  // Same-kid key material rotation is a diff (values never echoed)
  const rot = diffTokens('{"keys":[{"kty":"RSA","kid":"a","n":"abc","e":"AQAB"}]}',
                         '{"keys":[{"kty":"RSA","kid":"a","n":"xyz","e":"AQAB"}]}');
  assert.ok(rot.changes.some(c => c.path === "keys.a" && c.type === "changed"), "same-kid rotation detected");
  assert.ok(!JSON.stringify(rot).includes("xyz"), "diff does not echo key material");

  // Weak-secret check is honest on non-HMAC tokens; duplicate header keys fail verify closed
  const weakRs = await checkWeakHSSecret(tok({alg:"RS256"},{sub:1}));
  assert.equal(weakRs.checked, 0, "weak check does not claim tries on RS256");
  assert.ok(weakRs.skipped, "weak check reports skipped");
  const dupAlg = textToB64url('{"alg":"none","alg":"HS256"}') + "." + textToB64url('{"sub":1}') + ".eA";
  assert.equal((await verifyHS(dupAlg, "secret")).valid, false, "duplicate alg verify refused");
  assert.match((await verifyHS(dupAlg, "secret")).reason, /[Dd]uplicate/, "duplicate alg reason given");

  // JWKS fetch timeout covers a slow response body, and credentialed URLs are refused
  let msg = "";
  try {
    await fetchJWKS("https://issuer.example/jwks.json", { timeoutMs: 50,
      fetchImpl: async () => ({ ok: true, status: 200, headers: { get: () => null },
        text: () => new Promise(r => setTimeout(() => r('{"keys":[]}'), 400)) }) });
  } catch (e) { msg = e.message; }
  assert.match(msg, /timed out/, "slow JWKS body times out");
  msg = "";
  try { await fetchJWKS("https://user:pass@issuer.example/jwks.json", { fetchImpl: async () => { throw new Error("must not fetch"); } }); }
  catch (e) { msg = e.message; }
  assert.match(msg, /credentials/, "credentialed JWKS URL refused");
  console.log("cycle7 core ok");
}

// Cycle 13: false-clean JWK/JWE params, signature lengths, fail-closed verify,
// Ed25519 verification, Bearer paste, diff redaction, CLI/Python hardening
{
  const core = await import("../docs/core.js");
  const { analyze, analyzeJWT, analyzeJWE, analyzeJWK, diffTokens, verifyHS, verifyAsymmetric,
    generateJWK, jwkToPem, pemToJwk, checkClaimPolicy, fetchJWKS, signHS, textToB64url, bytesToB64url } = core;
  const has = (r, s) => r.findings.some(x => x.message.includes(s));
  const tok = (h, p, s = "eA") => textToB64url(JSON.stringify(h)) + "." + textToB64url(JSON.stringify(p)) + "." + s;
  const goodP = { sub: "1", iss: "https://i.example", aud: "api", iat: 1700000000, exp: 4102444800 };
  const b64n = n => bytesToB64url(new Uint8Array(n));

  // Signature lengths that can never verify must not score clean
  assert.ok(has(analyzeJWT(tok({ alg: "HS256", typ: "JWT", kid: "k" }, goodP)), "HS256 signature is 1 octets, expected 32"), "HS256 short sig flagged");
  assert.ok(has(analyzeJWT(tok({ alg: "EdDSA", typ: "JWT", kid: "k" }, goodP)), "EdDSA signature is 1 octets"), "EdDSA short sig flagged");
  assert.ok(has(analyzeJWT(tok({ alg: "RS256", typ: "JWT", kid: "k" }, goodP)), "RS256 signature is 1 octets"), "RS256 short sig flagged");
  assert.ok(!has(analyzeJWT(tok({ alg: "HS256", typ: "JWT", kid: "k" }, goodP, b64n(32))), "signature is"), "HS256 32-octet sig not length-flagged");

  // JWK curve/kty compatibility, on-curve EC point, RSA parity, alg none, oth, key_ops
  assert.ok(has(analyzeJWK(JSON.stringify({ kty: "EC", crv: "Ed25519", kid: "x", x: b64n(32), y: b64n(32) })), "not an EC curve"), "EC with OKP curve flagged");
  assert.ok(has(analyzeJWK(JSON.stringify({ kty: "OKP", crv: "P-256", kid: "x", x: b64n(32) })), "not an OKP curve"), "OKP with EC curve flagged");
  const one = new Uint8Array(32); one[31] = 1;
  assert.ok(has(analyzeJWK(JSON.stringify({ kty: "EC", crv: "P-256", kid: "x", x: bytesToB64url(one), y: bytesToB64url(one) })), "not on the P-256 curve"), "off-curve EC point flagged");
  assert.ok(!has(analyzeJWK(JSON.stringify({ kty: "EC", crv: "P-256", kid: "x", x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0" })), "not on the"), "valid P-256 point accepted");
  const evenN = new Uint8Array(256).fill(0xb7); evenN[255] = 0xb6;
  const rsaBad = analyzeJWK(JSON.stringify({ kty: "RSA", kid: "x", n: bytesToB64url(evenN), e: "AQAB", alg: "none", oth: [{ r: "AA" }] }));
  assert.ok(has(rsaBad, "modulus is even"), "even RSA modulus flagged");
  assert.ok(has(rsaBad, 'alg "none"'), "JWK alg none flagged");
  assert.ok(has(rsaBad, "private key material"), "oth private material flagged");
  assert.ok(has(analyzeJWK(JSON.stringify({ kty: "EC", crv: "P-256", kid: "x", use: "sig", key_ops: ["encrypt", "bogus"], x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0" })), "key_ops"), "key_ops conflict flagged");
  assert.ok(has(analyzeJWK('[{"kty":"oct","k":"AA"}]'), "must be a JSON object"), "top-level array JWK flagged");
  assert.equal(analyze('[{"kty":"oct","k":"AA"}]').kind, "JWK", "array input routed to JWK analysis");

  // JWE key-wrap parameters
  const jwe = (h, ek = 16, iv = 12, ct = 16, tag = 16) =>
    textToB64url(JSON.stringify(h)) + "." + b64n(ek) + "." + b64n(iv) + "." + b64n(ct) + "." + b64n(tag);
  assert.ok(has(analyzeJWE(jwe({ alg: "A128GCMKW", enc: "A128GCM" })), "A128GCMKW requires iv and tag"), "GCMKW missing iv/tag flagged");
  assert.ok(!analyzeJWE(jwe({ alg: "A128GCMKW", enc: "A128GCM", iv: b64n(12), tag: b64n(16) })).findings.some(x => x.level !== "ok"), "valid GCMKW accepted");
  assert.ok(has(analyzeJWE(jwe({ alg: "A128KW", enc: "A128GCM" }, 5)), "wrapped key is 5 octets, expected 24"), "KW wrapped length flagged");
  assert.ok(!analyzeJWE(jwe({ alg: "A128KW", enc: "A128GCM" }, 24)).findings.some(x => x.level !== "ok"), "valid KW accepted");
  assert.ok(has(analyzeJWE(jwe({ alg: "PBES2-HS256+A128KW", enc: "A128GCM", p2c: 999999999, p2s: b64n(16) }, 24)), "p2c is implausibly large"), "PBES2 huge p2c flagged");
  assert.ok(has(analyzeJWE(jwe({ alg: "ECDH-ES", enc: "A128GCM", epk: { kty: "EC", crv: "Ed25519", x: "AA", y: "AA" } }, 0)), "epk"), "ECDH epk curve mismatch flagged");

  // Terminal escape injection through token-controlled finding text
  const esc = analyzeJWT(tok({ alg: "\u001b[31mPWNED\u001b[0m", typ: "JWT" }, goodP));
  assert.ok(!esc.findings.some(x => x.message.includes("\u001b")), "control chars stripped from findings");
  assert.ok(!core.reportText(esc).includes("\u001b"), "control chars stripped from report");

  // Error results carry score 0 and a critical finding, never an empty clean view
  const bad = analyze("hello");
  assert.equal(bad.score, 0, "malformed input scores 0");
  assert.ok(bad.findings.some(x => x.level === "critical"), "malformed input has critical finding");

  // Bearer prefix paste (Authorization header) works for analyze and verify
  const signed = await signHS({ alg: "HS256", typ: "JWT" }, goodP, "s3cret");
  assert.equal(analyze("Bearer " + signed).payload.sub, "1", "Bearer prefix analyzed");
  assert.equal((await verifyHS("Bearer " + signed, "s3cret")).valid, true, "Bearer prefix verified");

  // Verify fails closed instead of throwing or accepting duplicate payload keys
  assert.equal((await verifyHS("!!!.eA.eA", "s")).valid, false, "verifyHS bad header returns invalid");
  assert.match((await verifyHS("!!!.eA.eA", "s")).reason, /base64url|JSON/, "verifyHS bad header reason");
  const dupPayloadInput = signed.split(".")[0] + "." + textToB64url('{"sub":"user","sub":"admin"}');
  const hmac = await crypto.subtle.importKey("raw", new TextEncoder().encode("s3cret"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const dupSig = await crypto.subtle.sign("HMAC", hmac, new TextEncoder().encode(dupPayloadInput));
  const dupVerify = await verifyHS(dupPayloadInput + "." + bytesToB64url(new Uint8Array(dupSig)), "s3cret");
  assert.equal(dupVerify.valid, false, "duplicate payload keys refused even with valid signature");
  assert.match(dupVerify.reason, /[Dd]uplicate/, "duplicate payload reason");
  const badKey = await verifyAsymmetric(tok({ alg: "ES256" }, goodP), "{not json");
  assert.equal(badKey.valid, false, "bad key returns invalid instead of throwing");
  assert.match(badKey.reason, /key/i, "bad key reason");
  assert.equal((await verifyHS(signed, 123)).valid, false, "non-string secret refused");

  // Ed25519 feature: generate, PEM roundtrip, verify EdDSA token
  const ed = await generateJWK("Ed25519");
  assert.equal(ed.publicJwk.kty, "OKP"); assert.equal(ed.publicJwk.crv, "Ed25519");
  const edPem = await jwkToPem(ed.publicJwk);
  assert.match(edPem, /BEGIN PUBLIC KEY/, "Ed25519 JWK to PEM");
  assert.equal((await pemToJwk(edPem, "EdDSA")).x, ed.publicJwk.x, "Ed25519 PEM to JWK roundtrip");
  const edPriv = await crypto.subtle.importKey("jwk", ed.privateJwk, { name: "Ed25519" }, false, ["sign"]);
  const edInput = textToB64url('{"alg":"EdDSA","typ":"JWT"}') + "." + textToB64url(JSON.stringify(goodP));
  const edSig = await crypto.subtle.sign({ name: "Ed25519" }, edPriv, new TextEncoder().encode(edInput));
  const edToken = edInput + "." + bytesToB64url(new Uint8Array(edSig));
  assert.equal((await verifyAsymmetric(edToken, ed.publicJwk)).valid, true, "EdDSA verify with JWK");
  assert.equal((await verifyAsymmetric(edToken, edPem)).valid, true, "EdDSA verify with PEM");
  assert.equal((await verifyAsymmetric(edInput + "." + (edToken.split(".")[2][0] === "A" ? "B" : "A") + edToken.split(".")[2].slice(1), ed.publicJwk)).valid, false, "EdDSA tampered signature rejected");
  let threw = false; try { await generateJWK("bogus"); } catch { threw = true; }
  assert.ok(threw, "unknown generateJWK kind refused");

  // Policy shape hardening
  assert.ok(checkClaimPolicy({ iss: "i" }, { required: "iss" }).some(x => x.level === "critical" && /required must be an array/.test(x.message)), "policy required string refused");
  assert.ok(checkClaimPolicy({ iss: "i" }, null).some(x => x.level === "critical"), "null policy fails closed");
  assert.ok(checkClaimPolicy({ iss: null }, { required: ["iss"] }).some(x => /requires claim "iss"/.test(x.message)), "null required claim counts missing");

  // Risky privilege claims with string/number truthy values
  assert.ok(core.riskyClaims({ admin: "true" }).length >= 1, "admin string true flagged");
  assert.ok(core.riskyClaims({ is_admin: 1 }).length >= 1, "is_admin 1 flagged");

  // b64 header parameter type and crit consistency
  assert.ok(has(analyzeJWT(tok({ alg: "HS256", b64: "false" }, goodP, b64n(32))), "b64 must be a boolean"), "b64 string flagged");
  assert.ok(has(analyzeJWT(tok({ alg: "HS256", b64: false, crit: ["exp"], exp: 1 }, goodP, b64n(32))), "crit must list b64"), "b64=false without crit b64 flagged");

  // Diff: redaction, same-kid alg/use change, no-kid rotation
  const dJwk = diffTokens(tok({ alg: "HS256" }, goodP), tok({ alg: "HS256", jwk: { kty: "oct", k: "c2VjcmV0LXZhbHVl" } }, goodP));
  assert.ok(!JSON.stringify(dJwk).includes("c2VjcmV0LXZhbHVl"), "diff does not echo embedded key material");
  const dAlg = diffTokens('{"keys":[{"kty":"RSA","kid":"a","n":"abc","e":"AQAB","alg":"RS256","use":"sig"}]}',
                          '{"keys":[{"kty":"RSA","kid":"a","n":"abc","e":"AQAB","alg":"PS256","use":"enc"}]}');
  assert.ok(dAlg.changes.length >= 1, "same-kid alg/use change detected");
  const dNoKid = diffTokens('{"keys":[{"kty":"RSA","n":"abc","e":"AQAB"}]}', '{"keys":[{"kty":"RSA","n":"xyz","e":"AQAB"}]}');
  assert.ok(dNoKid.changes.length >= 1 && !JSON.stringify(dNoKid).includes("xyz"), "no-kid rotation detected without echo");

  // JWKS fetch: redirect downgrade and invalid timeout refused
  let msg = "";
  try {
    await fetchJWKS("https://issuer.example/jwks.json", { fetchImpl: async () => ({ ok: true, status: 200, url: "http://evil.example/jwks.json", headers: { get: () => null }, text: async () => '{"keys":[]}' }) });
  } catch (e) { msg = e.message; }
  assert.match(msg, /redirect|https/i, "JWKS redirect downgrade refused");
  msg = "";
  try { await fetchJWKS("https://issuer.example/jwks.json", { timeoutMs: 0, fetchImpl: async () => { throw new Error("must not fetch"); } }); }
  catch (e) { msg = e.message; }
  assert.match(msg, /timeout/i, "JWKS invalid timeout refused");
  console.log("cycle13 core ok");
}

// Cycle 13 CLI + Python hardening (spawned; python skipped only if python3 absent)
{
  const { spawnSync } = await import("node:child_process");
  const cli = new URL("../cli/jose-lab.mjs", import.meta.url).pathname;
  const good = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwiaXNzIjoiaSIsImF1ZCI6ImFwaSIsImV4cCI6NDEwMjQ0NDgwMH0." + "A".repeat(43);
  let r = spawnSync(process.execPath, [cli, good, "--file", "README.md"], { encoding: "utf8" });
  assert.equal(r.status, 2, "CLI positional plus --file is a usage error");
  r = spawnSync(process.execPath, [cli, "--file", "-"], { input: good, encoding: "utf8" });
  assert.equal(r.status, 0, "CLI reads token from stdin with --file -");
  r = spawnSync(process.execPath, [cli, "-"], { input: "Bearer " + good, encoding: "utf8" });
  assert.equal(r.status, 0, "CLI reads Bearer token from stdin with -");
  const { writeFileSync } = await import("node:fs");
  writeFileSync("/tmp/jose-lab-policy-array.json", "[]");
  r = spawnSync(process.execPath, [cli, good, "--policy", "/tmp/jose-lab-policy-array.json"], { encoding: "utf8" });
  assert.equal(r.status, 2, "CLI non-object policy is a usage error");
  const py = spawnSync("python3", ["-m", "unittest", "discover", "-s", "tests", "-p", "test_python.py"], { encoding: "utf8" });
  if (py.error && py.error.code === "ENOENT") console.log("python3 not found, Python tests skipped");
  else assert.equal(py.status, 0, "Python tests pass:\n" + py.stdout + py.stderr);
  console.log("cycle13 cli/python ok");
}

// Cycle 18: alg/kty/crv binding, x5t, stray JWE params, diff redaction, at+jwt, JWKS verify
{
  const core = await import("../docs/core.js");
  const gx = "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY", gy = "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";
  const ec = { kty: "EC", crv: "P-256", x: gx, y: gy, kid: "a" };
  assert.ok(core.analyzeJWK(JSON.stringify({ ...ec, use: "sig", alg: "Ed25519" })).score < 100, "EC key labelled Ed25519 flagged");
  assert.ok(core.analyzeJWK(JSON.stringify({ kty: "OKP", crv: "X25519", x: "A".repeat(43), use: "sig", alg: "EdDSA", kid: "a" })).score < 100, "X25519 signing key flagged");
  assert.ok(core.analyzeJWK(JSON.stringify({ kty: "OKP", crv: "Ed25519", x: "A".repeat(43), use: "enc", alg: "ECDH-ES", kid: "a" })).score < 100, "Ed25519 encryption key flagged");
  assert.ok(core.analyzeJWK(JSON.stringify({ ...ec, use: "enc", alg: "RSA-OAEP" })).score < 100, "EC key labelled RSA-OAEP flagged");
  const pair384 = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"]);
  const ec384 = await crypto.subtle.exportKey("jwk", pair384.publicKey);
  assert.ok(core.analyzeJWK(JSON.stringify({ ...ec384, alg: "ES256", use: "sig", kid: "a" })).score < 100, "P-384 key labelled ES256 flagged");
  assert.equal(core.analyzeJWK(JSON.stringify({ ...ec384, alg: "ES384", use: "sig", kid: "a" })).score, 100, "P-384 ES384 stays clean");
  const badX5t = core.textToB64url(JSON.stringify({ alg: "RS256", typ: "JWT", x5t: "!!!", "x5t#S256": "AA" })) + "." +
    core.textToB64url(JSON.stringify({ iss: "https://i.example", aud: "api", sub: "u", exp: 4102444800, iat: 1700000000 })) + "." + core.bytesToB64url(new Uint8Array(256));
  assert.ok(core.analyzeJWT(badX5t).findings.some(f => /x5t/.test(f.message)), "malformed x5t flagged");
  const stray = core.textToB64url(JSON.stringify({ alg: "RSA-OAEP", enc: "A256GCM", p2c: 1, iv: "AA", tag: "AA", apu: "AA" })) + "." +
    [256, 12, 16, 16].map(n => core.bytesToB64url(new Uint8Array(n).fill(7))).join(".");
  assert.ok(core.analyzeJWE(stray).findings.some(f => /p2c|iv|apu/.test(f.message) && f.level !== "ok"), "stray JWE header params flagged");
  const mk = p => core.textToB64url('{"alg":"HS256","typ":"JWT"}') + "." + core.textToB64url(JSON.stringify(p)) + ".eA";
  const diff = core.diffTokens(mk({ sub: "u", user: { password: "hunter2secret" }, access_token: "abc123tokenvalue" }),
                               mk({ sub: "u", user: { password: "otherpass" }, access_token: "zzz999tokenvalue" }));
  assert.ok(!diff.summary.join(" ").includes("hunter2secret") && !diff.summary.join(" ").includes("abc123tokenvalue"), "diff redacts nested secrets and tokens");
  const atJwt = core.textToB64url('{"alg":"RS256","typ":"at+jwt"}') + "." +
    core.textToB64url(JSON.stringify({ iss: "https://i.example", aud: "api", exp: 4102444800 })) + "." + core.bytesToB64url(new Uint8Array(256));
  assert.ok(core.analyzeJWT(atJwt).findings.some(f => /9068|client_id/.test(f.message)), "at+jwt missing RFC 9068 claims flagged");
  const authTime = core.textToB64url('{"alg":"RS256","typ":"JWT"}') + "." +
    core.textToB64url(JSON.stringify({ iss: "https://i.example", aud: "api", sub: "u", exp: 4102444800, iat: 1700000000, auth_time: "yesterday" })) + "." + core.bytesToB64url(new Uint8Array(256));
  assert.ok(core.analyzeJWT(authTime).findings.some(f => /auth_time/.test(f.message)), "string auth_time flagged");
  // Feature: verify a token against a JWKS, selecting by kid, fail closed
  const { publicJwk, privateJwk } = await core.generateJWK("Ed25519");
  const priv = await crypto.subtle.importKey("jwk", privateJwk, { name: "Ed25519" }, false, ["sign"]);
  const signingInput = core.textToB64url(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: "key-1" })) + "." +
    core.textToB64url(JSON.stringify({ sub: "u", exp: 4102444800 }));
  const sig = await crypto.subtle.sign("Ed25519", priv, new TextEncoder().encode(signingInput));
  const signed = signingInput + "." + core.bytesToB64url(new Uint8Array(sig));
  const jwks = { keys: [{ ...publicJwk, kid: "other" }, { ...publicJwk, kid: "key-1" }] };
  const verified = await core.verifyWithJWKS(signed, jwks);
  assert.equal(verified.valid, true, "verifyWithJWKS selects kid and verifies");
  assert.equal(verified.kid, "key-1");
  assert.equal((await core.verifyWithJWKS(signed, { keys: [{ ...publicJwk, kid: "nope" }] })).valid, false, "unknown kid fails closed");
  assert.equal((await core.verifyWithJWKS(signed, { keys: [{ kty: "oct", k: "c2VjcmV0", kid: "key-1" }] })).valid, false, "oct key in JWKS refused");
  const tampered = signingInput + "." + core.bytesToB64url(new Uint8Array(64));
  assert.equal((await core.verifyWithJWKS(tampered, jwks)).valid, false, "bad signature fails");
  // JWKS fetch body cap enforced while streaming, not after full download
  let cancelled = false;
  const bigBody = new ReadableStream({ pull(ctrl) { ctrl.enqueue(new TextEncoder().encode("x".repeat(65536))); },
    cancel() { cancelled = true; } });
  let msg = "";
  try {
    await core.fetchJWKS("https://issuer.example/jwks.json", { maxBytes: 1000, fetchImpl: async () => ({
      ok: true, status: 200, url: "https://issuer.example/jwks.json", headers: { get: () => null }, body: bigBody,
      text: async () => { throw new Error("text() must not be used when a stream is available"); } }) });
  } catch (e) { msg = e.message; }
  assert.match(msg, /larger than 1000/, "streaming JWKS cap enforced");
  assert.equal(cancelled, true, "oversized JWKS stream cancelled");
  console.log("cycle18 core ok");
}
