import 'dart:convert';
import 'dart:io';

import 'package:scomm_crypto/scomm_openpgp.dart';
import 'package:test/test.dart';

/// Needs the built library (SCOMM_CRYPTO_LIB).
void main() {
  final missing = !Platform.environment.containsKey('SCOMM_CRYPTO_LIB')
      ? 'SCOMM_CRYPTO_LIB is not set'
      : null;
  const fixtures = '../../crates/scomm-openpgp-sequoia/tests/fixtures/gnupg';

  test('reads recipients, signatures and keys', () {
    final pgp = ScommOpenPgp.instance;
    final key = File('$fixtures/nistp256.pub').readAsBytesSync();
    final certificate = pgp.inspectPackets(key);
    expect(certificate.where((p) => p.isKey).map((p) => (p.tag, p.algorithm)),
        [(6, 19), (14, 18)]);

    final message = pgp.encrypt(
      plaintext: utf8.encode('text'),
      recipientPublicKeys: [key],
      armored: true,
    );
    final recipient = pgp.inspectPackets(message).first;
    expect(recipient.isRecipient, isTrue);
    expect((recipient.version, recipient.algorithm), (3, 18));
    expect(recipient.id, pgp.inspectKey(key).subkeys.single.keyId.toLowerCase());

    final signature = pgp
        .inspectPackets(
          File('$fixtures/nistp256.armored-sig.asc').readAsBytesSync(),
        )
        .single;
    expect(signature.isSignature, isTrue);
    expect(signature.id, pgp.inspectKey(key).fingerprint.toLowerCase());
    expect(signature.hash, isNotNull);
  }, skip: missing);

  test('a recipient key with a removed algorithm is refused', () {
    final key = [
      ...File('$fixtures/nistp256.pub').readAsBytesSync(),
      // A version 4 RSA certification with RIPEMD-160.
      0xc2, 13, 4, 0x10, 1, 3, 0, 0, 0, 0, 1, 2, 0, 8, 0xab, //
    ];
    expect(
      () => ScommOpenPgp.instance.encrypt(
        plaintext: utf8.encode('text'),
        recipientPublicKeys: [key],
      ),
      throwsA(
        isA<ScommOpenPgpException>().having(
          (e) => e.code,
          'code',
          scommOpenPgpUnsupportedAlgorithm,
        ),
      ),
    );
  }, skip: missing);

  test('bytes that are not OpenPGP give nothing', () {
    expect(ScommOpenPgp.instance.inspectPackets(utf8.encode('hello')), isEmpty);
    expect(ScommOpenPgp.instance.inspectPackets(const []), isEmpty);
  }, skip: missing);
}
