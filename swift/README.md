# Swift

iOS 26+ or macOS 26+, because ML-DSA comes from Apple's CryptoKit. Depends on
`apple/swift-crypto`. Tested on Linux; not yet on Apple hardware.

## Install

The manifest is at the repository root. There is no version tag yet:

```swift
.package(url: "https://github.com/Cantara/whydah-pqc-verify.git", branch: "main")
// and in your target
.product(name: "WhydahPQCVerify", package: "whydah-pqc-verify")
```

## Example

```swift
import Foundation
import WhydahPQCVerify

let args = CommandLine.arguments
let (issuer, clientId, idToken) = (args[1], args[2], args[3])
let nonce = args.count > 4 ? args[4] : nil

// create once and reuse: it caches the keys
let verifier = try TokenVerifier(issuer: issuer, clientId: clientId, accept: [.whydahHybrid400])
do {
    let claims = try await verifier.verify(idToken, expectedNonce: nonce)
    print("Signed in:", claims["sub"] ?? "")
} catch let error as InvalidToken {
    print("Rejected:", error.reason)
}
```

## API

| Call | Notes |
|---|---|
| `TokenVerifier(issuer:clientId:accept:jwks:clock:warn:)` | An actor. `accept` is required: `.rs256`, `.mlDsa65`, `.whydahHybrid`, `.whydahHybrid400`. `jwks` returns the JWKS as `Data` |
| `verify(_:expectedNonce:)` | Returns `Claims` or throws `InvalidToken` |

See the [guide](../docs/guide.md) for what is checked and how to migrate.
