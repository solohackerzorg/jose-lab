# JOSE Lab

A client side playground for auditing JWT, JWE and JWK material. Paste a token, get the decoded structure and a plain language list of the mistakes that real parsers and real applications get wrong.

**Live demo:** https://solohackerzorg.github.io/jose-lab/

Nothing you paste leaves your browser. Analysis runs entirely in local JavaScript, with no network calls, no storage and no tracking.

## What it checks

**JWT / JWS**
- Header, payload and signature decoding
- `alg` allowlist, `alg: none`, empty signature mismatches
- `crit` rules from RFC 7515 section 4.1.11: duplicates, self reference, standard parameters, missing extensions
- `kid` injection patterns, embedded `jwk`, token supplied `jku` / `x5u` key URLs
- Duplicate JSON keys in header and payload, the parser differential behind claim smuggling
- `exp`, `nbf`, `iat` as finite NumericDate values, with NaN, Infinity and string dates rejected
- HMAC key confusion guidance when an asymmetric public key could be abused as a shared secret

**JWE**
- Key management and content encryption allowlists, `RSA1_5` padding oracle warning
- PBES2 `p2c` iteration count and `p2s` salt length from RFC 7518
- AES-GCM IV length (96 bit) and tag length (128 bit), AES-CBC IV length
- `zip` compression warnings and decompression size limits

**JWK / JWKS**
- `kty` and `crv` validation, duplicate `kid` values in a key set
- Private key material and symmetric `oct` keys in published key sets
- Algorithm binding mistakes such as an RSA key bound to an HMAC algorithm

## Samples

The demo ships with a clean JWT, an `alg: none` token, a duplicate key token, expired and malformed dates, a weak PBES2 JWE and a broken JWKS. Load one and read the findings.

## Run locally

```bash
git clone https://github.com/solohackerzorg/jose-lab.git
cd jose-lab
python3 -m http.server --directory docs 8000
node tests/test.mjs
```

## Limits

JOSE Lab is a structural auditor, not a verifier. It does not check signatures or decrypt content, because doing that in a web page with pasted secrets would teach exactly the wrong habit. Verify signatures server side with pinned keys, an explicit algorithm allowlist, and issuer and audience validation.

## Author

Muhammad Naseer, application security and cryptography engineer, collaborator on [latchset/jwcrypto](https://github.com/latchset/jwcrypto). More work at [github.com/solohackerzorg](https://github.com/solohackerzorg).

## License

MIT
