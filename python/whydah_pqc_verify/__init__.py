"""Verify Whydah ID tokens: RS256, ML-DSA-65 and the experimental Whydah hybrid.

See spec/whydah-hybrid-v1.md. Verification only; this library never signs.
"""
import base64
import json
import re
import threading
import time
import urllib.request
import warnings

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

RS256 = "RS256"
ML_DSA_65 = "ML-DSA-65"
WHYDAH_HYBRID = "WHYDAH-ML-DSA-65-Ed25519"
#: The name Whydah-OAuth2Service 4.0.0 emits. Deprecated.
WHYDAH_HYBRID_4_0_0 = "ML-DSA-65-Ed25519"

_HYBRIDS = (WHYDAH_HYBRID, WHYDAH_HYBRID_4_0_0)
_SUPPORTED = (RS256, ML_DSA_65) + _HYBRIDS
_MLDSA_PUB, _ED_PUB, _MLDSA_SIG, _ED_SIG = 1952, 32, 3309, 64
_SKEW = 60
_KEY_TTL, _MIN_REFETCH = 3600, 60
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+\Z")


class InvalidToken(Exception):
    """The token was rejected. The message never contains the token."""


def _decode(part: str) -> bytes:
    if not _BASE64URL.match(part) or len(part) % 4 == 1:
        raise InvalidToken("not base64url")
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _object(data: bytes) -> dict:
    try:
        value = json.loads(data)
    except ValueError:
        raise InvalidToken("not JSON") from None
    if not isinstance(value, dict):
        raise InvalidToken("not a JSON object")
    return value


def _http_jwks(url: str):
    if not url.startswith(("https://", "http://localhost", "http://127.0.0.1")):
        raise ValueError("the JWKS must be fetched over https")

    def fetch() -> str:
        with urllib.request.urlopen(url, timeout=10) as response:
            # a redirect could lead anywhere, so the answer must come from the address asked for
            if response.geturl() != url:
                raise ValueError("the JWKS request was redirected")
            return response.read().decode()

    return fetch


class Verifier:
    """``accept`` is required: list only the algorithms this application should trust."""

    def __init__(self, issuer: str, client_id: str, accept, jwks=None, clock=time.time):
        accept = frozenset(accept)
        if not issuer or not client_id or not accept:
            raise ValueError("issuer, client_id and accept are required")
        if accept - set(_SUPPORTED):
            raise ValueError(f"unsupported algorithms: {sorted(accept - set(_SUPPORTED))}")
        if RS256 in accept and len(accept) > 1:
            warnings.warn("RS256 is accepted next to a post-quantum algorithm: a forger only "
                          "needs to break RS256. Remove it when the migration is done.", stacklevel=2)
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self.accept = accept
        self._fetch = jwks or _http_jwks(self.issuer + "/.well-known/jwks.json")
        self._clock = clock
        self._keys: dict = {}
        self._fetched = None
        self._lock = threading.Lock()

    def verify(self, token: str, nonce=None) -> dict:
        """Returns the claims, or raises InvalidToken."""
        pieces = token.split(".") if isinstance(token, str) else []
        if len(pieces) != 3:
            raise InvalidToken("not a compact JWS")
        header = _object(_decode(pieces[0]))
        alg, kid = header.get("alg"), header.get("kid")
        if not isinstance(alg, str) or alg not in self.accept:
            raise InvalidToken("algorithm not accepted")
        if "crit" in header:
            raise InvalidToken("critical headers are not supported")
        if not isinstance(kid, str):
            raise InvalidToken("no kid")
        signature = _decode(pieces[2])
        self._check_signature(alg, self._key(kid), f"{pieces[0]}.{pieces[1]}".encode(), signature)
        claims = _object(_decode(pieces[1]))
        self._check_claims(claims, nonce)
        return claims

    def _check_signature(self, alg, jwk, message, signature):
        key_alg = jwk.get("alg")
        if key_alg != alg and not (alg == RS256 and key_alg is None):
            raise InvalidToken("key is for another algorithm")
        if jwk.get("kty") != ("RSA" if alg == RS256 else "AKP"):
            raise InvalidToken("wrong key type")
        try:
            if alg == RS256:
                numbers = rsa.RSAPublicNumbers(int.from_bytes(_decode(jwk["e"]), "big"),
                                               int.from_bytes(_decode(jwk["n"]), "big"))
                if numbers.n.bit_length() < 2048:
                    raise InvalidToken("RSA key too small")
                numbers.public_key().verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
                return
            pub = _decode(jwk["pub"])
            if alg == ML_DSA_65:
                if len(pub) != _MLDSA_PUB or len(signature) != _MLDSA_SIG:
                    raise InvalidToken("wrong key or signature length")
                MLDSA65PublicKey.from_public_bytes(pub).verify(signature, message)
                return
            if len(pub) != _MLDSA_PUB + _ED_PUB or len(signature) != _MLDSA_SIG + _ED_SIG:
                raise InvalidToken("wrong key or signature length")
            # both must verify: either failure raises
            MLDSA65PublicKey.from_public_bytes(pub[:_MLDSA_PUB]).verify(signature[:_MLDSA_SIG], message)
            Ed25519PublicKey.from_public_bytes(pub[_MLDSA_PUB:]).verify(signature[_MLDSA_SIG:], message)
        except InvalidToken:
            raise
        except Exception:
            raise InvalidToken("signature invalid") from None

    def _check_claims(self, claims, nonce):
        now = self._clock()
        issuer = claims.get("iss")
        if not isinstance(issuer, str) or issuer.rstrip("/") != self.issuer:
            raise InvalidToken("wrong issuer")
        audience = claims.get("aud")
        audiences = audience if isinstance(audience, list) else [audience]
        if self.client_id not in audiences:
            raise InvalidToken("wrong audience")
        if (len(audiences) > 1 or "azp" in claims) and claims.get("azp") != self.client_id:
            raise InvalidToken("wrong authorized party")
        expires, not_before = claims.get("exp"), claims.get("nbf")
        if not isinstance(expires, (int, float)) or expires + _SKEW <= now:
            raise InvalidToken("expired or no exp")
        if isinstance(not_before, (int, float)) and not_before - _SKEW > now:
            raise InvalidToken("not yet valid")
        if nonce is not None and claims.get("nonce") != nonce:
            raise InvalidToken("wrong nonce")

    def _key(self, kid):
        with self._lock:
            now = time.monotonic()
            age = None if self._fetched is None else now - self._fetched
            if age is None or age >= _KEY_TTL or (kid not in self._keys and age >= _MIN_REFETCH):
                self._fetched = now
                try:
                    keys = json.loads(self._fetch())["keys"]
                    # replaced as a whole, so a withdrawn key stops working
                    self._keys = {k["kid"]: k for k in keys
                                  if isinstance(k, dict) and isinstance(k.get("kid"), str)}
                except Exception as error:
                    if age is None or age >= _KEY_TTL:
                        self._keys, self._fetched = {}, None
                    raise InvalidToken(f"cannot read the JWKS ({type(error).__name__})") from None
            if kid not in self._keys:
                raise InvalidToken("unknown kid")
            return self._keys[kid]
