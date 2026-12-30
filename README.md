# whydah-pqc-verify

Verify ID tokens from [Whydah](https://getwhydah.com) through a change of signature
algorithm: `RS256` today, post-quantum next.

> **Experimental. Nothing is published to a package registry.** The hybrid format is Whydah's
> own and pre-standard. It will change when there is a standard to move to. The code has not
> been independently reviewed.

## Why

- **Getting started.** Standard JWT libraries do not verify the Whydah hybrid.
- **Surviving the change.** Your app says which algorithms it accepts. The formats live here,
  so a new standard should be a dependency upgrade and one line of configuration.

## Pick your platform

| Platform | Guide | Requires | Tested on |
|---|---|---|---|
| Java | [java/](java/README.md) | Java 17+ | JDK |
| Kotlin and Android | [java/](java/README.md#kotlin-and-android) | Android API 26+ | JVM and an API check; not on a device |
| Python | [python/](python/README.md) | Python 3.10+ | CPython |
| Node.js | [typescript/](typescript/README.md) | Node 24.7+ | Node |
| React Native | [typescript/](typescript/README.md#react-native) | BigInt, package exports | Node; not on a device |
| .NET | [dotnet/](dotnet/README.md) | .NET 8+ | Linux; not MAUI |
| Swift | [swift/](swift/README.md) | iOS 26+, macOS 26+ | Linux; not on Apple |
| Flutter and Dart | [dart/](dart/README.md) | Dart 3.10+, not web | Dart VM; not on a device |

## Algorithms

| Name in code (casing varies) | Token `alg` | Status |
|---|---|---|
| RS256 | `RS256` | Standard |
| ML-DSA-65 | `ML-DSA-65` | Standard (RFC 9964). Whydah does not issue it yet |
| Whydah hybrid | `WHYDAH-ML-DSA-65-Ed25519` | Proposed name. Whydah does not issue it yet |
| Whydah hybrid 4.0.0 | `ML-DSA-65-Ed25519` | What Whydah-OAuth2Service 4.0.0 issues. Deprecated |

**Against a 4.0.0 server today, accept "Whydah hybrid 4.0.0".**

## Documentation

- [Guide](docs/guide.md): where the token comes from, what is checked, migrating, security.
- [Development](docs/development.md): building, testing, adding a language.
- [Format specification](spec/whydah-hybrid-v1.md).

## Licence

[Apache 2.0](LICENSE).
