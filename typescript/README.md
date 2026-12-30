# TypeScript and JavaScript

Two entry points with the same API:

| Import | For | Runtime dependencies |
|---|---|---|
| `@cantara/whydah-pqc-verify` | Node 24.7+ | none |
| `@cantara/whydah-pqc-verify/portable` | React Native, older Node (20.19+) | `@noble/*` |

ES modules only.

## Install

Not on npm, and npm cannot install a subdirectory of a Git repository. Pack it:

```sh
git clone https://github.com/Cantara/whydah-pqc-verify
cd whydah-pqc-verify/typescript && npm install && npm pack
# then, in your project
npm install /path/to/cantara-whydah-pqc-verify-0.1.0-dev.0.tgz
```

## Example

```ts
import { InvalidTokenError, Verifier, WHYDAH_HYBRID_4_0_0 } from "@cantara/whydah-pqc-verify";

const [issuer, clientId, idToken, nonce] = process.argv.slice(2);

// create once and reuse: it caches the keys
const verifier = new Verifier({ issuer: issuer!, clientId: clientId!, accept: [WHYDAH_HYBRID_4_0_0] });
try {
  const claims = await verifier.verify(idToken!, nonce);
  console.log("Signed in:", claims.sub);
} catch (error) {
  if (!(error instanceof InvalidTokenError)) throw error;
  console.log("Rejected:", error.message);
}
```

## API

| Call | Notes |
|---|---|
| `new Verifier({ issuer, clientId, accept, jwks?, clock? })` | `accept` is required: `RS256`, `ML_DSA_65`, `WHYDAH_HYBRID`, `WHYDAH_HYBRID_4_0_0`. `jwks` returns the JWKS as a string. `clock` returns seconds |
| `verify(token, nonce?)` | Resolves to the claims or rejects with `InvalidTokenError` |

## React Native

```ts
import { Verifier, WHYDAH_HYBRID_4_0_0 } from "@cantara/whydah-pqc-verify/portable";
```

```sh
npm install @noble/post-quantum @noble/curves @noble/hashes
```

- **Not run on a device.** It passes the tests on Node.
- Needs BigInt, and Metro with package exports (the default from React Native 0.79).
- React Native's `fetch` may follow redirects. If that matters, pass your own `jwks`.
- The authors of `@noble/post-quantum` say it has not been independently audited.
- Verifying is pure JavaScript; measure it on your slowest phone.

See the [guide](../docs/guide.md) for what is checked and how to migrate.
