"""JOSE Lab Python checks: duplicate keys, alg allowlist, NumericDate, risky claims.

Structural audit only. It never verifies signatures; production verification
belongs server side with pinned keys and an explicit algorithm allowlist.
Malformed input returns findings instead of raising.
"""
import base64
import binascii
import json
import math
import re
import time

JWS_ALGS = {
    "HS256", "HS384", "HS512", "RS256", "RS384", "RS512",
    "PS256", "PS384", "PS512", "ES256", "ES256K", "ES384", "ES512",
    "EdDSA", "Ed25519", "Ed448", "none",
}
_STANDARD_CRIT = {
    "alg", "enc", "zip", "jku", "jwk", "kid", "x5u", "x5c", "x5t",
    "x5t#S256", "typ", "cty", "crit",
}
_B64URL = re.compile(r"^[A-Za-z0-9_-]*$")


def _b64(s):
    if not _B64URL.match(s) or len(s) % 4 == 1:
        raise ValueError("invalid base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _parse_json_object(raw, label, findings):
    duplicates = []

    def hook(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                duplicates.append(key)
            obj[key] = value
        return obj

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=hook)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        findings.append({"level": "critical",
                         "message": f"{label} is not valid UTF-8 JSON: {exc}"})
        return None
    for key in duplicates:
        findings.append({"level": "critical",
                         "message": f'duplicate JSON key "{key}" in {label}',
                         "rfc": "RFC 8259 section 4"})
    if not isinstance(value, dict):
        findings.append({"level": "critical",
                         "message": f"{label} must be a JSON object"})
        return None
    return value


def analyze_jwt(token, now=None):
    findings = []
    if not isinstance(token, str):
        return {"error": "token must be a string", "findings": findings}
    text = token.strip()
    if text[:7].lower() == "bearer ":
        text = text[7:].strip()
    parts = text.split(".")
    if len(parts) != 3:
        return {"error": "expected 3 parts", "findings": findings}
    try:
        header_raw, payload_raw = _b64(parts[0]), _b64(parts[1])
        if parts[2]:
            _b64(parts[2])
    except (ValueError, binascii.Error):
        findings.append({"level": "critical",
                         "message": "a token part is not valid base64url"})
        return {"error": "invalid base64url", "findings": findings}
    header = _parse_json_object(header_raw, "header", findings)
    payload = _parse_json_object(payload_raw, "payload", findings)
    if header is None or payload is None:
        return {"header": header, "payload": payload, "findings": findings}

    alg = header.get("alg")
    if alg is not None and not isinstance(alg, str):
        findings.append({"level": "critical",
                         "message": "alg must be a string",
                         "rfc": "RFC 7515 section 4.1.1"})
        alg = None
    if alg is None and "alg" not in header:
        findings.append({"level": "critical", "message": "missing alg",
                         "rfc": "RFC 8725 section 3.1"})
    elif alg == "none":
        findings.append({"level": "critical", "message": "alg none",
                         "rfc": "RFC 8725 section 3.1"})
        if parts[2]:
            findings.append({"level": "high",
                             "message": "alg none but a signature part is present"})
    elif alg is not None and alg not in JWS_ALGS:
        findings.append({"level": "high",
                         "message": f"unknown alg {alg!r}; reject outside an allowlist"})
    if alg != "none" and not parts[2]:
        findings.append({"level": "critical",
                         "message": "signature part is empty but alg is not none"})

    # Header parameters that must never be trusted from the token itself.
    if header.get("jku") or header.get("x5u"):
        findings.append({"level": "high",
                         "message": "header carries jku/x5u; never fetch keys "
                                    "from a URL supplied by the token itself",
                         "rfc": "RFC 8725 sections 3.5 to 3.7"})
    if header.get("jwk"):
        findings.append({"level": "critical",
                         "message": "header embeds a jwk; accepting an "
                                    "attacker supplied key is a signature bypass",
                         "rfc": "RFC 8725 section 3.5"})
    for _name, _want in (("x5t", 20), ("x5t#S256", 32)):
        if _name in header:
            _v = header[_name]
            try:
                _ok = isinstance(_v, str) and len(_b64(_v)) == _want
            except (ValueError, binascii.Error):
                _ok = False
            if not _ok:
                findings.append({"level": "high",
                                 "message": f"{_name} must be the base64url "
                                            f"{_want} octet certificate thumbprint",
                                 "rfc": "RFC 7515 sections 4.1.7 and 4.1.8"})
    if header.get("x5c"):
        findings.append({"level": "medium",
                         "message": "header embeds x5c certificates; validate "
                                    "the chain to a trusted root"})
    kid = header.get("kid")
    if kid is not None:
        if not isinstance(kid, str) or not kid:
            findings.append({"level": "high",
                             "message": "kid must be a non-empty string"})
        elif re.search(r"['\"\\;]|--|\.\./", kid):
            findings.append({"level": "high",
                             "message": "kid contains characters often used in "
                                        "SQL injection or path traversal; treat "
                                        "kid as an opaque lookup key",
                             "rfc": "RFC 8725 section 3.10"})
    if "crit" in header:
        crit = header["crit"]
        if not isinstance(crit, list) or not crit:
            findings.append({"level": "critical",
                             "message": "crit must be a non-empty array of strings",
                             "rfc": "RFC 7515 section 4.1.11"})
        else:
            seen = set()
            for name in crit:
                if not isinstance(name, str) or not name:
                    findings.append({"level": "critical",
                                     "message": "crit contains a non-string or empty value"})
                elif name in seen:
                    findings.append({"level": "critical",
                                     "message": f'crit lists "{name}" twice'})
                elif name in _STANDARD_CRIT:
                    findings.append({"level": "high",
                                     "message": f'crit lists standard parameter "{name}"'})
                elif name not in header:
                    findings.append({"level": "critical",
                                     "message": f'crit lists "{name}" but that '
                                                "parameter is not present"})
                if isinstance(name, str):
                    seen.add(name)
    if "b64" in header and not isinstance(header["b64"], bool):
        findings.append({"level": "high", "message": "b64 must be a boolean"})
    elif header.get("b64") is False:
        crit = header.get("crit")
        if not isinstance(crit, list) or "b64" not in crit:
            findings.append({"level": "critical",
                             "message": "b64=false but crit does not list b64",
                             "rfc": "RFC 7797"})

    # Signature lengths that can never verify for the declared alg.
    if parts[2]:
        sig_len = len(_b64(parts[2]))
        hs_sizes = {"HS256": 32, "HS384": 48, "HS512": 64}
        if alg in hs_sizes and sig_len != hs_sizes[alg]:
            findings.append({"level": "critical",
                             "message": f"{alg} signature is {sig_len} octets, "
                                        f"expected {hs_sizes[alg]}"})
        elif alg == "EdDSA" and sig_len not in (64, 114):
            findings.append({"level": "critical",
                             "message": f"EdDSA signature is {sig_len} octets, "
                                        "expected 64 or 114"})
        elif alg == "Ed25519" and sig_len != 64:
            findings.append({"level": "critical",
                             "message": f"Ed25519 signature is {sig_len} octets, "
                                        "expected 64"})
        elif alg == "Ed448" and sig_len != 114:
            findings.append({"level": "critical",
                             "message": f"Ed448 signature is {sig_len} octets, "
                                        "expected 114"})

    now = time.time() if now is None else now
    for claim in ("exp", "nbf", "iat"):
        if claim not in payload:
            if claim == "exp":
                findings.append({"level": "high", "message": "no exp claim",
                                 "rfc": "RFC 7519 section 4.1.4"})
            continue
        value = payload[claim]
        if isinstance(value, bool) or not isinstance(value, (int, float)) \
                or not math.isfinite(value):
            findings.append({"level": "critical",
                             "message": f"{claim} must be a finite NumericDate number"})
        elif claim == "exp" and value <= now:
            findings.append({"level": "high", "message": "token is expired"})
        elif claim == "nbf" and value > now:
            findings.append({"level": "medium",
                             "message": "token is not valid yet (nbf)"})
    for claim in ("auth_time", "updated_at"):
        if claim in payload:
            _v = payload[claim]
            if isinstance(_v, bool) or not isinstance(_v, (int, float)) \
                    or not math.isfinite(_v):
                findings.append({"level": "high",
                                 "message": f"{claim} must be a finite "
                                            "NumericDate number"})
    if str(header.get("typ") or "").lower() == "at+jwt":
        _missing = [c for c in ("iss", "exp", "aud", "sub", "client_id",
                                "iat", "jti")
                    if payload.get(c) in (None, "")]
        if _missing:
            findings.append({"level": "high",
                             "message": "typ is at+jwt but required RFC 9068 "
                                        "claims are missing: "
                                        + ", ".join(_missing),
                             "rfc": "RFC 9068 section 2.2"})
    for claim in ("iss", "sub", "jti"):
        if claim in payload and (not isinstance(payload[claim], str)
                                 or not payload[claim]):
            findings.append({"level": "high",
                             "message": f"{claim} must be a non-empty string"})
    if "aud" in payload:
        aud = payload["aud"]
        if not ((isinstance(aud, str) and aud) or
                (isinstance(aud, list) and aud and
                 all(isinstance(a, str) and a for a in aud))):
            findings.append({"level": "high",
                             "message": "aud must be a non-empty string or an "
                                        "array of non-empty strings"})
    if not payload.get("iss"):
        findings.append({"level": "low", "message": "no iss claim"})
    if not payload.get("aud"):
        findings.append({"level": "low", "message": "no aud claim"})
    exp, nbf, iat = payload.get("exp"), payload.get("nbf"), payload.get("iat")
    def _num(v):
        return isinstance(v, (int, float)) and not isinstance(v, bool) \
            and math.isfinite(v)
    if _num(nbf) and _num(exp) and nbf > exp:
        findings.append({"level": "high",
                         "message": "nbf is after exp, so the token can never be valid"})
    if _num(iat) and _num(exp) and iat > exp:
        findings.append({"level": "high",
                         "message": "iat is after exp, so the token was issued "
                                    "already expired"})
    for claim in ("admin", "is_admin", "isAdmin", "superuser", "root"):
        value = payload.get(claim)
        if value is True or value == 1 and not isinstance(value, bool) or \
                (isinstance(value, str) and value.strip().lower() in ("true", "yes", "1")):
            findings.append({"level": "high",
                             "message": f"risky admin claim {claim}={value!r}"})
            break
    return {"header": header, "payload": payload, "findings": findings}
