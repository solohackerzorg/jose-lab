# JOSE Lab for VS Code

Decode and audit JWT, JWE and JWK material without leaving your editor, and without sending tokens anywhere.

Select a token, right click, choose **JOSE Lab: Analyze Selected Token**. Or run **JOSE Lab: Analyze Token from Clipboard** from the command palette.

Checks include duplicate JSON keys, `crit` abuse, `alg: none`, embedded `jwk`, `kid` injection patterns, finite NumericDate validation, signature lengths, PBES2 salt and iteration rules, AES-GCM IV and tag lengths, AES-GCM key wrapping parameters, off-curve EC points, duplicate `kid` values and private key material in published key sets.

Web playground: https://solohackerzorg.github.io/jose-lab/

By Muhammad Naseer, collaborator on latchset/jwcrypto. MIT license.
