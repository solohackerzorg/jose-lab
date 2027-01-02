<p align="center"><img src="docs/logo.svg" alt="JOSE Lab logo" width="560"></p>

# JOSE Lab: JWT, JWE and JWK Security Analyzer

JOSE Lab is a free, open-source JWT decoder and JOSE security analyzer for auditing JSON Web Tokens (JWT/JWS), JSON Web Encryption (JWE) and JSON Web Keys (JWK/JWKS) entirely in your browser. Paste a token or key set to decode its structure and get plain-language findings for the mistakes real parsers and applications get wrong, including `alg: none`, duplicate JSON keys, `crit` abuse, key confusion, weak PBES2 parameters and unsafe AES-GCM settings.

**[Open the live JOSE Lab JWT security analyzer](https://solohackerzorg.github.io/jose-lab/)** or use the [command-line interface and GitHub Action](#cli-and-github-action) in CI.

Nothing you paste leaves your browser. Analysis runs entirely in local JavaScript with no tracking. Two explicit exceptions: the optional live JWKS fetch (only when you enter an issuer URL and press Fetch) and opt-in local history (off by default, stored only in your browser).

## What it checks

**JWT / JWS**
- Header, payload and signature decoding
- `alg` allowlist, `alg: none`, empty signature mismatches
- `crit` rules from RFC 7515 section 4.1.11: duplicates, self reference, standard parameters, missing extensions
- `kid` injection patterns, embedded `jwk`, token supplied `jku` / `x5u` key URLs
- Duplicate JSON keys in header and payload, the parser differential behind claim smuggling
- `exp`, `nbf`, `iat` as finite NumericDate values, with NaN, Infinity and string dates rejected
- Signature lengths that can never verify for the declared `alg` (HS, EdDSA, RS/PS, ECDSA r/s range)
- HMAC key confusion guidance when an asymmetric public key could be abused as a shared secret
- Paste a full `Authorization: Bearer ...` value; the prefix is stripped locally

**JWE**
- Key management and content encryption allowlists, `RSA1_5` padding oracle warning
- PBES2 `p2c` iteration count and `p2s` salt length from RFC 7518
- AES-GCM IV length (96 bit) and tag length (128 bit), AES-CBC IV, tag and ciphertext block lengths
- ECDH-ES `epk` ephemeral key requirement (curve must match `kty`, exact coordinate lengths) and wrapped-key presence for key-wrapping algorithms
- AES-GCM key wrapping (`A128GCMKW` and friends) `iv`/`tag` header parameters and exact wrapped-key lengths for AES key wrap and GCM key wrap
- Implausibly large PBES2 `p2c` values that would stall a decryptor
- `zip` compression warnings and decompression size limits

**JWK / JWKS**
- `kty` and `crv` validation, duplicate `kid` values in a key set
- Private key material and symmetric `oct` keys in published key sets
- Algorithm binding mistakes such as an RSA key bound to an HMAC algorithm
- Empty key sets, missing required members and invalid base64url key material never score clean
- EC/OKP curve mismatches, EC points that are not on their named curve, even RSA moduli, `alg: "none"` key bindings, `oth` private material and `use`/`key_ops` conflicts
- Full alg/kty/crv binding: ES curve matching (P-384 labelled ES256), Ed25519/Ed448 and JWE key-management families, OKP curve purpose (X25519 cannot sign, Ed25519 cannot encrypt), malformed `x5t`/`x5t#S256` thumbprints

## Tools

- **Sign and verify** HS256/384/512 signing and verification, RS/PS/ES and Ed25519 (EdDSA) verification with a public key PEM or JWK via WebCrypto. HMAC verification refuses asymmetric tokens, so key confusion cannot sneak through this UI. Verification fails closed on duplicate header or payload keys.
- **Token builder** claims JSON in, signed token out.
- **Key tools** generate EC, RSA, Ed25519 and oct JWKs, convert PEM to JWK and JWK to PEM, compute RFC 7638 thumbprints.
- **Claim policy** required claims, issuer, audience, maximum lifetime and algorithm allowlist.
- **x5c and nested JWT** leaf certificate validity dates parsed from DER, nested tokens flagged for separate audit.
- **Attack library** alg none, duplicate keys, kid traversal and SQL injection, crit bypass, embedded jwk and key confusion setup, each with the lesson and defense.
- **Shareable findings** a link that carries findings only, never the token, claims or key material.
- **Live JWKS fetch and verify** enter an issuer JWKS URL to fetch and analyze its keys, with key rotation (added/removed `kid`) against the previous fetch, then verify the main-input token against the fetched key set selected by `kid`. Verification fails closed on unknown or duplicate `kid`, symmetric/private or encryption-labelled keys, and refuses HMAC/`none` tokens. Honest CORS limit: if the issuer does not send `Access-Control-Allow-Origin` for the page, the browser blocks the read and JOSE Lab says so, with paste-the-JSON as fallback. Plaintext http key URLs are refused except localhost.
- **Token diff** compare two tokens or key sets: header, payload, `kid`, same-`kid` key material rotation and `alg`/`use` changes, and score changes. Embedded key material, nested secrets and token claims are redacted in diff output.
- **Local history** opt-in, off by default. When enabled, the last 20 analyzed inputs are kept in browser localStorage on your device only, with one-click restore and clear.
- **Theme, shortcuts, command palette** light/dark theme, `Ctrl/Cmd+K` command palette with arrow-key navigation, `Ctrl+Enter` to analyze, `Alt+T` for theme. Skip link, labelled controls, visible focus and screen-reader announcements for score and findings.
- **Robustness** fuzz-tested analyzer: malformed, deeply nested and oversized inputs are rejected with findings instead of crashing. A 2,000-key JWKS analyzes in well under a second.

## CLI and GitHub Action

```bash
node cli/jose-lab.mjs "<token>" --fail-on high
node cli/jose-lab.mjs --file token.txt --json --policy policy.json
echo "$TOKEN" | node cli/jose-lab.mjs --file -
node cli/jose-lab.mjs --attacks
```

Use it in CI as a GitHub Action:

```yaml
- uses: solohackerzorg/jose-lab@main
  with:
    token: ${{ secrets.SAMPLE_TOKEN }}
    fail-on: high
```

## VS Code extension

The extension in `vscode-extension/` analyzes a selected token or clipboard token locally in the editor. Marketplace publishing needs the publisher account token, see the extension folder.

## Samples

The demo ships with a well-formed JWT, an `alg: none` token, a duplicate key token, expired and malformed dates, a weak PBES2 JWE and a broken JWKS. Load one and read the findings.

## Run locally

```bash
git clone https://github.com/solohackerzorg/jose-lab.git
cd jose-lab
python3 -m http.server --directory docs 8000
node tests/test.mjs
```

## Frequently asked questions

### Is JOSE Lab a JWT decoder?
Yes. It decodes JWT/JWS headers, payloads and signatures, and also analyzes compact JWE tokens and JWK/JWKS key sets. Decoding is not verification: use the sign and verify tools or your server-side verifier with pinned keys before trusting a token.

### Does JOSE Lab upload my token?
No. Token and key analysis runs locally in your browser with no tracking. The only network feature is the optional live JWKS fetch, which runs only when you enter an issuer URL and press Fetch. Local history is opt-in, off by default, and stored only in your browser.

### What JWT security problems can it detect?
It checks algorithm allowlists, `alg: none`, empty signatures, duplicate JSON keys, `crit` header rules, `kid` injection patterns, embedded keys, token-supplied key URLs, invalid NumericDate claims and HMAC key-confusion risks, among other structural issues listed above.

### Can I use JOSE Lab in CI?
Yes. The repository includes a Node.js CLI and a GitHub Action that can fail a build on findings at a chosen severity. See [CLI and GitHub Action](#cli-and-github-action).

### Does JOSE Lab decrypt JWE tokens?
No. JWE decryption is intentionally not offered. JOSE Lab audits JWE headers and cryptographic parameters, such as PBES2 iteration counts and AES-GCM IV and tag lengths.

## Limits

JOSE Lab audits structure and can verify signatures locally for learning and debugging. Never paste production secrets or private keys into any website. Production verification belongs server side with pinned keys, an explicit algorithm allowlist, and issuer and audience validation. JWE decryption is intentionally not offered.

## Author

Muhammad Naseer, application security and cryptography engineer, collaborator on [latchset/jwcrypto](https://github.com/latchset/jwcrypto). More open-source security work by Muhammad Naseer is on [his GitHub profile](https://github.com/solohackerzorg).

## License

MIT
