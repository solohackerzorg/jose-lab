import base64
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
from jose_lab import analyze_jwt  # noqa: E402


def b64(obj):
    raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def tok(header, payload, sig="eA"):
    return b64(header) + "." + b64(payload) + "." + sig


GOOD = {"sub": "1", "iss": "https://i.example", "aud": "api", "exp": 4102444800}


class AnalyzeJwtHardening(unittest.TestCase):
    def messages(self, result):
        return " | ".join(f["message"] for f in result["findings"])

    def test_unhashable_alg_does_not_crash(self):
        for alg in ([], {}, 123, True):
            result = analyze_jwt(tok({"alg": alg}, GOOD))
            self.assertIn("alg", self.messages(result))

    def test_crit_jku_kid_and_admin_string_flagged(self):
        result = analyze_jwt(tok(
            {"alg": "HS256", "crit": ["exp"], "jku": "https://evil.example/k",
             "kid": "../../etc/passwd"},
            dict(GOOD, admin="true")))
        text = self.messages(result)
        self.assertIn("crit", text)
        self.assertIn("jku", text)
        self.assertIn("kid", text)
        self.assertIn("admin", text)

    def test_embedded_jwk_and_claim_types_flagged(self):
        result = analyze_jwt(tok(
            {"alg": "HS256", "jwk": {"kty": "oct", "k": "AA"}},
            {"iss": 123, "aud": [123], "sub": {}, "exp": 1000, "iat": 2000, "nbf": 3000}))
        text = self.messages(result)
        self.assertIn("jwk", text)
        self.assertIn("iss must be", text)
        self.assertIn("aud must be", text)
        self.assertIn("nbf is after exp", text)

    def test_short_hmac_signature_flagged(self):
        result = analyze_jwt(tok({"alg": "HS256"}, GOOD))
        self.assertIn("HS256 signature is 1 octets, expected 32", self.messages(result))

    def test_bearer_prefix(self):
        result = analyze_jwt("Bearer " + tok({"alg": "HS256"}, GOOD, "A" * 43))
        self.assertEqual(result["payload"]["sub"], "1")


if __name__ == "__main__":
    unittest.main()


class Cycle18Parity(unittest.TestCase):
    def messages(self, result):
        return " | ".join(f["message"] for f in result["findings"])

    def test_bad_x5t_flagged(self):
        result = analyze_jwt(tok({"alg": "RS256", "typ": "JWT", "x5t": "!!!",
                                  "x5t#S256": "AA"}, GOOD, "A" * 342))
        self.assertIn("x5t", self.messages(result))

    def test_string_auth_time_flagged(self):
        result = analyze_jwt(tok({"alg": "RS256", "typ": "JWT"},
                                 {**GOOD, "auth_time": "yesterday"}, "A" * 342))
        self.assertIn("auth_time", self.messages(result))

    def test_at_jwt_missing_claims_flagged(self):
        result = analyze_jwt(tok({"alg": "RS256", "typ": "at+jwt"},
                                 {"iss": "https://i.example", "aud": "api",
                                  "exp": 4102444800}, "A" * 342))
        self.assertIn("9068", self.messages(result))
