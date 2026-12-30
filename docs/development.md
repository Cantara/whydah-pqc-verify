# Development

## Layout

| Path | Contents |
|---|---|
| `spec/` | The token format |
| `vectors/` | Keys, valid tokens and forged tokens every implementation must agree on |
| `java/`, `python/`, `typescript/`, `dotnet/`, `swift/`, `dart/` | One implementation each |
| `Package.swift` | At the root because Swift Package Manager requires it |

## Test everything

```sh
(cd java && mvn test)
pip install ./python && python -m unittest discover -s python/tests
(cd typescript && npm ci && npm test)
dotnet test dotnet/test/Whydah.PqcVerify.Tests
swift test
(cd dart && dart pub get && dart analyze && dart test)
```

CI runs the same (`.github/workflows/test.yml`).

## Test vectors

`vectors/cases.json` holds `issuer`, `clientId`, the time `now` to verify at, and a list of
cases: `name`, `token`, `accept` (algorithm names), `nonce`, `valid`. `vectors/jwks.json`
holds the matching public keys.

Regenerate with `python vectors/generate.py` (needs `cryptography` 51+). The keys in the
generator are throwaway test keys.

## Changing the rules

Change the spec first, then add cases to `generate.py` that fail on the old behaviour, then
change every implementation. A rule without a vector will drift between languages.

## Adding a language

Implement the guide's checks in order, then run every case in `vectors/`. Also verify one
real token from a Whydah server: generated vectors only prove that we agree with ourselves.
The vectors do not cover key fetching and caching, so test those separately.
