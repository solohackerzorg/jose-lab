# JOSE Lab (Python)

Local structural checks for JSON Web Tokens: duplicate JSON keys, `alg` allowlist and `alg: none`, `crit` rules, token-supplied `jku`/`x5u` and embedded `jwk`, `kid` injection patterns, empty-signature and signature-length mismatches, finite `exp`/`nbf`/`iat` NumericDate values with claim-type and date-consistency checks, expiry, and risky admin claims. A leading `Bearer ` prefix is accepted. Malformed input returns findings instead of raising.

This package audits structure only; it does not verify signatures. Production verification belongs server side with pinned keys and an explicit algorithm allowlist.

The full JOSE Lab, with JWE/JWK analysis, sign/verify tools and an attack library, runs in the browser at https://solohackerzorg.github.io/jose-lab/ and in the repository at https://github.com/solohackerzorg/jose-lab.

```python
from jose_lab import analyze_jwt

result = analyze_jwt(token)
for finding in result["findings"]:
    print(finding["level"], finding["message"])
```

MIT license. By Muhammad Naseer.
