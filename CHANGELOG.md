# Changelog
## 3.2.0
False-clean hardening: empty or malformed JWKS, invalid base64url key material and signature parts, invalid UTF-8, claim type and NumericDate consistency checks. JWE AES-CBC tag and ciphertext block checks, ECDH-ES epk requirement, wrapped-key presence. Token diff now detects key material rotation under the same kid. JWKS fetch timeout covers the response body and credentialed URLs are refused. Weak-secret check reports honestly on non-HMAC tokens; duplicate header keys fail verification closed. CLI validates flags and recomputes the score after policy checks. Python package hardened against malformed input and now detects duplicate keys.
## 3.1.0
Live JWKS fetch with honest CORS errors and key-rotation diff, token diff, opt-in local history, light/dark theme, keyboard shortcuts and command palette, accessibility pass (skip link, labels, focus, live regions), fuzz robustness tests and large-JWKS performance (fast RSA/EC key checks, findings cap, 2 MB input limit).
## 3.0.0
Score and grade, RFC references with fix examples, print/PDF report, mobile polish, EC/RSA checks, ECDSA signature range, weak HMAC secret checker, risky claims, token fingerprint, detached b64=false guidance, ML-DSA/HPKE draft detection, Docker, npm and PyPI package layouts.
## 2.0.1
Sign/verify/build, keys, policy, attack library, CLI, GitHub Action, VS Code extension.
