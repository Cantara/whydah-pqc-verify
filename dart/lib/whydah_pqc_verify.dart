/// Verify Whydah ID tokens: RS256, ML-DSA-65 and the experimental Whydah hybrid.
/// See spec/whydah-hybrid-v1.md. Verification only. For mobile and server; not for web.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;
import 'package:cryptography/dart.dart';
import 'package:cryptography/cryptography.dart' show KeyPairType, Signature, SimplePublicKey;
import 'package:pqcrypto/pqcrypto.dart' show DilithiumParams, MlDsa;

/// The algorithms an application can choose to accept.
enum Algorithm {
  rs256('RS256'),

  /// RFC 9964.
  mlDsa65('ML-DSA-65'),

  /// Experimental, pre-standard.
  whydahHybrid('WHYDAH-ML-DSA-65-Ed25519'),

  /// The name Whydah-OAuth2Service 4.0.0 emits. Deprecated.
  whydahHybrid400('ML-DSA-65-Ed25519');

  const Algorithm(this.jwsName);
  final String jwsName;
}

/// The token was rejected. The reason never contains the token.
class InvalidToken implements Exception {
  InvalidToken(this.reason);
  final String reason;
  @override
  String toString() => 'InvalidToken: $reason';
}

const _mlDsaPublic = 1952, _edPublic = 32, _mlDsaSignature = 3309, _edSignature = 64;
const _skew = 60;
const _keyLifetime = Duration(hours: 1), _minimumRefetch = Duration(minutes: 1);
final _base64Url = RegExp(r'^[A-Za-z0-9_-]+$');

/// DER prefix of a SHA-256 DigestInfo (RFC 8017, 9.2).
const _digestInfo = [
  0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, //
  0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
];

/// Verifies Whydah ID tokens.
class TokenVerifier {
  /// [accept] is required: list only the algorithms this application should trust.
  /// [jwks] returns the JWKS document; by default it is fetched from the issuer over https.
  TokenVerifier(
    String issuer,
    this.clientId,
    Set<Algorithm> accept, {
    Future<String> Function()? jwks,
    DateTime Function()? clock,
    void Function(String)? warn,
  })  : issuer = _trimSlash(issuer),
        accept = Set.unmodifiable(accept),
        _jwks = jwks ?? _httpJwks('${_trimSlash(issuer)}/.well-known/jwks.json'),
        _clock = clock ?? DateTime.now {
    if (this.issuer.isEmpty || clientId.isEmpty || accept.isEmpty) {
      throw ArgumentError('issuer, clientId and accept are required');
    }
    if (accept.contains(Algorithm.rs256) && accept.length > 1) {
      (warn ?? (m) => stderr.writeln('WARNING: $m'))(
          'RS256 is accepted next to a post-quantum algorithm: a forger only needs to break RS256. '
          'Remove it when the migration is done.');
    }
  }

  final String issuer;
  final String clientId;
  final Set<Algorithm> accept;
  final Future<String> Function() _jwks;
  final DateTime Function() _clock;
  Map<String, Map<String, dynamic>> _keys = {};
  Stopwatch? _age;
  Future<void>? _loading;

  /// Returns the claims, or throws [InvalidToken]. [nonce] is null if none was sent.
  Future<Map<String, dynamic>> verify(String token, {String? nonce}) async {
    final parts = token.split('.');
    if (parts.length != 3) throw InvalidToken('not a compact JWS');
    final header = _object(_decode(parts[0]));
    final alg = accept.where((a) => a.jwsName == header['alg']).firstOrNull;
    if (alg == null) throw InvalidToken('algorithm not accepted');
    if (header.containsKey('crit')) throw InvalidToken('critical headers are not supported');
    final kid = header['kid'];
    if (kid is! String) throw InvalidToken('no kid');
    final signature = _decode(parts[2]);
    final jwk = await _key(kid);
    await _check(alg, jwk, ascii.encode('${parts[0]}.${parts[1]}'), signature);
    final claims = _object(_decode(parts[1]));
    _checkClaims(claims, nonce);
    return claims;
  }

  Future<void> _check(Algorithm alg, Map<String, dynamic> jwk, Uint8List message, Uint8List signature) async {
    final rs256 = alg == Algorithm.rs256;
    if (!(jwk['alg'] == alg.jwsName || (rs256 && !jwk.containsKey('alg')))) {
      throw InvalidToken('key is for another algorithm');
    }
    if (jwk['kty'] != (rs256 ? 'RSA' : 'AKP')) throw InvalidToken('wrong key type');
    var valid = false;
    try {
      if (rs256) {
        valid = _rsa(_decode(jwk['n']), _decode(jwk['e']), message, signature);
      } else {
        final hybrid = alg != Algorithm.mlDsa65;
        final pub = _decode(jwk['pub']);
        if (pub.length != _mlDsaPublic + (hybrid ? _edPublic : 0) ||
            signature.length != _mlDsaSignature + (hybrid ? _edSignature : 0)) {
          throw InvalidToken('wrong key or signature length');
        }
        valid = MlDsa.verify(pub.sublist(0, _mlDsaPublic), message, signature.sublist(0, _mlDsaSignature),
            DilithiumParams.mlDsa65);
        if (hybrid) {
          // both are always computed; the token needs both
          final edValid = await DartEd25519().verify(message,
              signature: Signature(signature.sublist(_mlDsaSignature),
                  publicKey: SimplePublicKey(pub.sublist(_mlDsaPublic), type: KeyPairType.ed25519)));
          valid = valid && edValid;
        }
      }
    } on InvalidToken {
      rethrow;
    } catch (_) {
      valid = false;
    }
    if (!valid) throw InvalidToken('signature invalid');
  }

  /// RSASSA-PKCS1-v1_5 verification: builds the one valid encoding and compares all of it.
  bool _rsa(Uint8List n, Uint8List e, Uint8List message, Uint8List signature) {
    BigInt integer(List<int> bytes) => bytes.fold(BigInt.zero, (x, b) => (x << 8) | BigInt.from(b));
    final modulus = integer(n), exponent = integer(e), value = integer(signature);
    if (modulus.bitLength < 2048) throw InvalidToken('RSA key too small');
    if (signature.length != (modulus.bitLength + 7) ~/ 8 ||
        value >= modulus ||
        exponent < BigInt.from(3) ||
        exponent.bitLength > 32) {
      return false;
    }
    final tail = [..._digestInfo, ...sha256.convert(message).bytes];
    final expected = <int>[0, 1, ...List.filled(signature.length - tail.length - 3, 0xff), 0, ...tail];
    return value.modPow(exponent, modulus) == integer(expected);
  }

  void _checkClaims(Map<String, dynamic> claims, String? nonce) {
    final now = _clock().millisecondsSinceEpoch / 1000;
    final iss = claims['iss'], aud = claims['aud'], exp = claims['exp'], nbf = claims['nbf'];
    if (iss is! String || _trimSlash(iss) != issuer) throw InvalidToken('wrong issuer');
    final audiences = aud is List ? aud : [aud];
    if (!audiences.contains(clientId)) throw InvalidToken('wrong audience');
    if ((audiences.length > 1 || claims.containsKey('azp')) && claims['azp'] != clientId) {
      throw InvalidToken('wrong authorized party');
    }
    if (exp is! num || exp + _skew <= now) throw InvalidToken('expired or no exp');
    if (nbf is num && nbf - _skew > now) throw InvalidToken('not yet valid');
    if (nonce != null && claims['nonce'] != nonce) throw InvalidToken('wrong nonce');
  }

  Future<Map<String, dynamic>> _key(String kid) async {
    final age = _age?.elapsed;
    final stale = age == null || age >= _keyLifetime;
    if (_loading != null || stale || (!_keys.containsKey(kid) && age >= _minimumRefetch)) {
      // concurrent callers share one fetch
      await (_loading ??= _load(stale).whenComplete(() => _loading = null));
    }
    return _keys[kid] ?? (throw InvalidToken('unknown kid'));
  }

  Future<void> _load(bool stale) async {
    try {
      final list = (jsonDecode(await _jwks()) as Map<String, dynamic>)['keys'] as List;
      // replaced as a whole, so a withdrawn key stops working
      _keys = {
        for (final key in list.whereType<Map<String, dynamic>>())
          if (key['kid'] is String) key['kid'] as String: key
      };
      _age = Stopwatch()..start();
    } catch (e) {
      if (stale) _keys = {};
      _age = stale ? null : (Stopwatch()..start());
      throw InvalidToken('cannot read the JWKS');
    }
  }

  static String _trimSlash(String value) => value.replaceAll(RegExp(r'/+$'), '');

  static Uint8List _decode(Object? part) {
    if (part is! String || !_base64Url.hasMatch(part) || part.length % 4 == 1) {
      throw InvalidToken('not base64url');
    }
    return base64Url.decode(base64Url.normalize(part));
  }

  static Map<String, dynamic> _object(Uint8List data) {
    try {
      final value = jsonDecode(utf8.decode(data));
      if (value is Map<String, dynamic>) return value;
    } on FormatException {
      // reported below
    }
    throw InvalidToken('not a JSON object');
  }

  static Future<String> Function() _httpJwks(String address) {
    final url = Uri.parse(address);
    if (!(url.scheme == 'https' || (url.scheme == 'http' && ['localhost', '127.0.0.1'].contains(url.host)))) {
      throw ArgumentError('the JWKS must be fetched over https');
    }
    return () async {
      final client = HttpClient()..connectionTimeout = const Duration(seconds: 5);
      try {
        final request = await client.getUrl(url);
        request.followRedirects = false;
        final response = await request.close().timeout(const Duration(seconds: 10));
        if (response.statusCode != 200) throw HttpException('HTTP ${response.statusCode}');
        return await response.transform(utf8.decoder).join().timeout(const Duration(seconds: 10));
      } finally {
        client.close(force: true);
      }
    };
  }
}
