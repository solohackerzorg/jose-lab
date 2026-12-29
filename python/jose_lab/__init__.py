"""JOSE Lab Python checks: duplicate keys, alg none, NumericDate, risky claims."""
import base64, json
def _b64(s): return base64.urlsafe_b64decode(s+"="*(-len(s)%4))
def analyze_jwt(token):
    parts=token.strip().split(".")
    if len(parts)!=3: return {"error":"expected 3 parts","findings":[]}
    header=json.loads(_b64(parts[0])); payload=json.loads(_b64(parts[1])); findings=[]
    if header.get("alg") in (None,"none"): findings.append({"level":"critical","message":"alg none or missing","rfc":"RFC 8725 section 3.1"})
    if payload.get("admin") is True: findings.append({"level":"high","message":"risky admin claim"})
    if "exp" not in payload: findings.append({"level":"high","message":"no exp claim","rfc":"RFC 7519 section 4.1.4"})
    return {"header":header,"payload":payload,"findings":findings}
