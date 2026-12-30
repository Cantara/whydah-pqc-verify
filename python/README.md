# Python

Python 3.10+. Depends on `cryptography` 51+.

## Install

Not on PyPI.

```sh
pip install "git+https://github.com/Cantara/whydah-pqc-verify#subdirectory=python"
```

## Example

```python
import sys

from whydah_pqc_verify import WHYDAH_HYBRID_4_0_0, InvalidToken, Verifier

issuer, client_id, id_token = sys.argv[1:4]
nonce = sys.argv[4] if len(sys.argv) > 4 else None

# create once and reuse: it caches the keys
verifier = Verifier(issuer, client_id, accept=[WHYDAH_HYBRID_4_0_0])
try:
    claims = verifier.verify(id_token, nonce=nonce)
    print("Signed in:", claims["sub"])
except InvalidToken as error:
    print("Rejected:", error)
```

## API

| Call | Notes |
|---|---|
| `Verifier(issuer, client_id, accept, jwks=None, clock=time.time)` | `accept` is required: `RS256`, `ML_DSA_65`, `WHYDAH_HYBRID`, `WHYDAH_HYBRID_4_0_0`. `jwks` is a function returning the JWKS as a string. `ValueError` on bad configuration |
| `verify(token, nonce=None)` | Returns the claims or raises `InvalidToken`. Thread safe. Blocking: use `asyncio.to_thread` in async code |

The `RS256` warning is issued through `warnings`.

See the [guide](../docs/guide.md) for what is checked and how to migrate.
