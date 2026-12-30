# Flutter and Dart

Dart 3.10+. For mobile, desktop and server; **not Flutter web**. Tested on the Dart VM; not
yet on a device.

ML-DSA comes from [`pqcrypto`](https://pub.dev/packages/pqcrypto), pure Dart. We know of no
independent audit of it.

## Install

Not on pub.dev.

```yaml
dependencies:
  whydah_pqc_verify:
    git:
      url: https://github.com/Cantara/whydah-pqc-verify.git
      path: dart
```

## Example

```dart
import 'package:whydah_pqc_verify/whydah_pqc_verify.dart';

Future<void> main(List<String> args) async {
  final [issuer, clientId, idToken, ...rest] = args;

  // create once and reuse: it caches the keys
  final verifier = TokenVerifier(issuer, clientId, {Algorithm.whydahHybrid400});
  try {
    final claims = await verifier.verify(idToken, nonce: rest.firstOrNull);
    print('Signed in: ${claims['sub']}');
  } on InvalidToken catch (error) {
    print('Rejected: ${error.reason}');
  }
}
```

## API

| Call | Notes |
|---|---|
| `TokenVerifier(issuer, clientId, accept, {jwks, clock, warn})` | `accept` is required: `Algorithm.rs256`, `.mlDsa65`, `.whydahHybrid`, `.whydahHybrid400`. `ArgumentError` on bad configuration |
| `verify(token, {nonce})` | Returns the claims or throws `InvalidToken` |

In Flutter, verification runs on the calling isolate. If it causes dropped frames, move it to
another with `Isolate.run`, keeping in mind that each isolate has its own key cache.

See the [guide](../docs/guide.md) for what is checked and how to migrate.
