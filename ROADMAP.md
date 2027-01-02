# Roadmap
- Done v3.4: verify against JWKS by kid, full alg/kty/crv binding, x5t and stray-parameter checks, nested diff redaction, streaming JWKS size cap.
- Done v3.3: Ed25519 verification/generation, Bearer paste, off-curve EC and curve-mismatch checks, GCMKW/wrapped-key lengths, fail-closed verify, diff redaction, CLI stdin, Python parity hardening.
- Done v3.2: false-clean hardening (empty JWKS, invalid encoding, CBC/ECDH-ES parameters), same-kid rotation diff, CLI/Python hardening.
- Done v3.1: live JWKS fetch, token diff, local history, theme, shortcuts/command palette, accessibility, fuzz and large-JWKS performance.
- Done v3: score grade, RFC references and fixes, print/PDF report, mobile polish, EC/RSA key checks, ECDSA range, weak HS secret checker, risky claims, fingerprint, b64=false, ML-DSA/HPKE draft detection.
- Next: JWE decrypt demo with generated keys, COSE/CBOR, Burp and browser extensions, npm/PyPI publication after maintainer tokens.
