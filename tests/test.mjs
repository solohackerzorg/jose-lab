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
