// The shared vectors: every language implementation must agree on them.
import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:whydah_pqc_verify/whydah_pqc_verify.dart';

void main() {
  final suite = jsonDecode(File('../vectors/cases.json').readAsStringSync()) as Map<String, dynamic>;
  final jwks = File('../vectors/jwks.json').readAsStringSync();
  final now = DateTime.fromMillisecondsSinceEpoch((suite['now'] as int) * 1000);

  for (final c in suite['cases'] as List) {
    test(c['name'], () async {
      final accept = {for (final n in c['accept']) Algorithm.values.firstWhere((a) => a.jwsName == n)};
      final verifier = TokenVerifier(suite['issuer'], suite['clientId'], accept,
          jwks: () async => jwks, clock: () => now, warn: (_) {});
      final result = verifier.verify(c['token'], nonce: c['nonce']);
      if (c['valid'] as bool) {
        expect((await result)['sub'], 'alice');
      } else {
        await expectLater(result, throwsA(isA<InvalidToken>()));
      }
    });
  }
}
