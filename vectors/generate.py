"""Regenerates jwks.json and cases.json. Needs: pip install "cryptography>=51".

The keys are throwaway test keys: never trust them anywhere.
"""
import base64
import json
import pathlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

HERE = pathlib.Path(__file__).parent
ISS, AUD, NONCE, NOW = "https://sso.example.test/oauth2", "test-client", "n-123", 1_800_000_000
HYBRID, LEGACY = "WHYDAH-ML-DSA-65-Ed25519", "ML-DSA-65-Ed25519"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def seg(obj) -> str:
    return b64(json.dumps(obj, separators=(",", ":")).encode())


def raw(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


mldsa = MLDSA65PrivateKey.from_seed_bytes(bytes([1]) * 32)
ed = Ed25519PrivateKey.from_private_bytes(bytes([2]) * 32)
rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
n = rsa_key.public_key().public_numbers()

jwks = {"keys": [
    {"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "rsa",
     "n": b64(n.n.to_bytes(256, "big")), "e": b64(n.e.to_bytes(3, "big"))},
    {"kty": "AKP", "alg": HYBRID, "use": "sig", "kid": "hybrid", "pub": b64(raw(mldsa) + raw(ed))},
    {"kty": "AKP", "alg": LEGACY, "use": "sig", "kid": "legacy", "pub": b64(raw(mldsa) + raw(ed))},
    {"kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "kid": "mldsa", "pub": b64(raw(mldsa))},
]}


def claims(**changes):
    c = {"iss": ISS, "aud": AUD, "sub": "alice", "nonce": NONCE, "iat": NOW - 10, "exp": NOW + 600}
    c.update(changes)
    return {k: v for k, v in c.items() if v is not None}


def sign(alg, message: bytes) -> bytes:
    if alg == "RS256":
        return rsa_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    if alg == "ML-DSA-65":
        return mldsa.sign(message)
    return mldsa.sign(message) + ed.sign(message)


KIDS = {"RS256": "rsa", HYBRID: "hybrid", LEGACY: "legacy", "ML-DSA-65": "mldsa"}


def token(alg=HYBRID, body=None, header=None):
    h = seg({"alg": alg, "typ": "JWT", "kid": KIDS[alg], **(header or {})})
    p = seg(body if body is not None else claims())
    return f"{h}.{p}.{b64(sign(alg, f'{h}.{p}'.encode()))}"


def parts(t):
    h, p, s = t.split(".")
    return h, p, base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def with_sig(t, sig):
    h, p, _ = parts(t)
    return f"{h}.{p}.{b64(sig)}"


def flip(data: bytes, i: int) -> bytes:
    return data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]


good = token()
_, good_p, good_sig = parts(good)
cases = []


def case(name, t, ok, accept=(HYBRID,), nonce=NONCE):
    cases.append({"name": name, "token": t, "accept": list(accept), "nonce": nonce, "valid": ok})


case("hybrid", good, True)
case("legacy name, asked for", token(LEGACY), True, accept=[LEGACY])
case("legacy name, not asked for", token(LEGACY), False)
case("plain ML-DSA-65", token("ML-DSA-65"), True, accept=["ML-DSA-65"])
case("RS256", token("RS256"), True, accept=["RS256"])
case("RS256 during migration", token("RS256"), True, accept=["RS256", HYBRID])
case("RS256 refused by a strict app", token("RS256"), False)
case("aud list with azp", token(body=claims(aud=[AUD, "other"], azp=AUD)), True)
case("aud list without azp", token(body=claims(aud=[AUD, "other"])), False)
case("tampered claims", f"{parts(good)[0]}.{seg(claims(sub='mallory'))}.{b64(good_sig)}", False)
case("bit flipped in ML-DSA half", with_sig(good, flip(good_sig, 100)), False)
case("bit flipped in Ed25519 half", with_sig(good, flip(good_sig, 3309 + 10)), False)
case("ML-DSA half stripped", with_sig(good, good_sig[3309:]), False)
case("Ed25519 half stripped", with_sig(good, good_sig[:3309]), False)
case("stripped and relabelled EdDSA", f"{seg({'alg': 'EdDSA', 'kid': 'hybrid'})}.{good_p}.{b64(good_sig[3309:])}", False)
case("alg none", f"{seg({'alg': 'none', 'kid': 'hybrid'})}.{good_p}.", False, accept=[HYBRID, "RS256"])
case("key of another alg", token(header={"kid": "mldsa"}), False)
case("unknown kid", token(header={"kid": "nope"}), False)
case("crit header", token(header={"crit": ["x"], "x": 1}), False)
case("padded base64", good + "=", False)
case("expired", token(body=claims(exp=NOW - 120)), False)
case("no exp", token(body=claims(exp=None)), False)
case("not yet valid", token(body=claims(nbf=NOW + 120)), False)
case("wrong issuer", token(body=claims(iss="https://evil.example.test")), False)
case("wrong audience", token(body=claims(aud="someone-else")), False)
case("wrong nonce", token(body=claims(nonce="other")), False)

(HERE / "jwks.json").write_text(json.dumps(jwks, indent=1) + "\n")
(HERE / "cases.json").write_text(json.dumps(
    {"issuer": ISS, "clientId": AUD, "now": NOW, "cases": cases}, indent=1) + "\n")
print(f"{len(cases)} cases")
