# Whydah hybrid ID token, version 1

**Status: experimental, pre-standard.** This is Whydah's own format. It is not the IETF
JOSE composite format (`draft-ietf-jose-pq-composite-sigs`) and no IETF draft defines it.
It is meant to be replaced by a standard one.

## Algorithm names

| `alg` | Meaning |
|---|---|
| `WHYDAH-ML-DSA-65-Ed25519` | This specification. **Proposed name**: no Whydah server emits it yet. |
| `ML-DSA-65-Ed25519` | The same bytes, as emitted by Whydah-OAuth2Service 4.0.0. Deprecated. |

The old name was used by earlier revisions of the IETF draft for a differently built
signature. A verifier MUST NOT accept it unless the application asked for it explicitly.

## Token

A JWS in compact serialisation.

- Header: `alg` (above), `kid` (required). `crit` is not supported.
- Signing input: the ASCII bytes of `BASE64URL(header) "." BASE64URL(claims)`.
- Signature: ML-DSA-65 signature (3309 bytes) followed by Ed25519 signature (64 bytes).
  - ML-DSA-65: FIPS 204, pure mode, empty context string.
  - Ed25519: RFC 8032.
  - Both sign the signing input. No prefix, label or pre-hash.
- Base64url is unpadded.

## Key (JWKS)

```json
{ "kty": "AKP", "alg": "<the token's alg>", "kid": "...", "use": "sig", "pub": "..." }
```

`pub` is the ML-DSA-65 public key (1952 bytes) followed by the Ed25519 public key (32 bytes).

## Verification

1. The token's `alg` MUST be in the set the application accepts.
2. The key is found by `kid`. Its `kty` MUST fit the `alg`, and its `alg` MUST equal the token's
   (an RSA key may omit `alg`, for `RS256` only).
3. The signature MUST be exactly 3373 bytes and **both** halves MUST verify.
4. Only then are the claims read: `iss` equals the expected issuer, `aud` contains the client
   id (with several audiences, `azp` equals the client id), `exp` is present and in the future,
   `nbf` (if present) is not in the future, `nonce` equals the expected nonce if one was sent.
   Allowed clock skew: 60 seconds.

## Other algorithms a library handles

| `alg` | Source | Key |
|---|---|---|
| `RS256` | RFC 7518 | `kty` `RSA` |
| `ML-DSA-65` | RFC 9964 | `kty` `AKP`, `pub` 1952 bytes |

## Security note

A hybrid signature protects an application only if it **refuses** `RS256` and other classical
algorithms for that issuer, and fetches the key over a channel the forger cannot tamper with.
Accepting `RS256` next to a post-quantum algorithm is a migration state, not protection.
