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
    "EdDSA", "none",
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
    parts = token.strip().split(".")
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
    if alg is None:
        findings.append({"level": "critical", "message": "missing alg",
                         "rfc": "RFC 8725 section 3.1"})
    elif alg == "none":
        findings.append({"level": "critical", "message": "alg none",
                         "rfc": "RFC 8725 section 3.1"})
        if parts[2]:
            findings.append({"level": "high",
                             "message": "alg none but a signature part is present"})
    elif alg not in JWS_ALGS:
        findings.append({"level": "high",
                         "message": f"unknown alg {alg!r}; reject outside an allowlist"})
    if alg != "none" and not parts[2]:
        findings.append({"level": "critical",
                         "message": "signature part is empty but alg is not none"})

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
    if payload.get("admin") is True or payload.get("is_admin") is True:
        findings.append({"level": "high", "message": "risky admin claim"})
    return {"header": header, "payload": payload, "findings": findings}
