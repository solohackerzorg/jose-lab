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
