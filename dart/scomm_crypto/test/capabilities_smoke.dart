// Run with a shared library built from this SDK in SCOMM_CRYPTO_LIB:
//   dart run test/capabilities_smoke.dart
// OpenPGP ABI 10 / S/MIME ABI 24: generate only the chosen capabilities.
import 'dart:convert';
import '../lib/scomm_openpgp.dart';
import '../lib/scomm_smime.dart';

void check(bool ok, String what) {
  if (!ok) throw StateError(what);
}

void main() {
  final pgp = ScommOpenPgp.instance;
  check(pgp.supportsCapabilityGeneration, 'OpenPGP ABI 10 required');
  final data = utf8.encode('capabilities');
  for (final profile in OpenPgpKeyProfile.values) {
    for (final (sign, encrypt) in [
      (true, true),
      (true, false),
      (false, true)
    ]) {
      final key = pgp.generateKey(
        userid: 'Caps <caps@example.com>',
        profile: profile,
        sign: sign,
        encrypt: encrypt,
      );
      final info = pgp.inspectKey(key.secret);
      final subCaps = [for (final s in info.subkeys) ...s.capabilities];
      // Certificate-wide usages: signing and encryption only when asked.
      check(info.capabilities.contains('signing') == sign,
          '$profile: certificate signing');
      check(info.capabilities.contains('encryption') == encrypt,
          '$profile: certificate encryption');
      check(info.subkeys.length == (sign ? 1 : 0) + (encrypt ? 1 : 0),
          '$profile $sign/$encrypt: subkey count');
      check(subCaps.contains('signing') == sign, '$profile: signing subkey');
      check(subCaps.contains('encryption') == encrypt,
          '$profile: encryption subkey');
      if (sign) {
        final sig = pgp.signDetached(data: data, privateKey: key.secret);
        check(
            pgp.verifyDetached(
                data: data, signature: sig, publicKey: key.public),
            '$profile: verify');
      } else {
        var refused = false;
        try {
          pgp.signDetached(data: data, privateKey: key.secret);
        } on ScommOpenPgpException {
          refused = true;
        }
        check(refused, '$profile: encryption-only key signed');
      }
      if (encrypt) {
        final ct =
            pgp.encrypt(plaintext: data, recipientPublicKeys: [key.public]);
        check(
            utf8.decode(pgp.decrypt(ciphertext: ct, privateKey: key.secret)) ==
                'capabilities',
            '$profile: decrypt');
      }
    }
    print('OpenPGP $profile passed');
  }
  var refused = false;
  try {
    pgp.generateKey(userid: 'x@example.com', sign: false, encrypt: false);
  } on ArgumentError {
    refused = true;
  }
  check(refused, 'OpenPGP: neither capability accepted');

  final smime = ScommSmime.instance;
  for (final profile in [
    SmimeKeyProfile.classicalP256,
    SmimeKeyProfile.classicalP384,
  ]) {
    final sign = smime.generateKey(
        userid: 'caps@example.com', profile: profile, encrypt: false);
    final enc = smime.generateKey(
        userid: 'caps@example.com', profile: profile, sign: false);
    check(smime.inspectKey(sign.secret).identities.length == 1,
        '$profile: signing-only entry count');
    check(smime.inspectKey(enc.secret).identities.length == 1,
        '$profile: encryption-only entry count');
    check(
        smime.inspectKey(sign.secret).identities.single.fingerprint !=
            smime.inspectKey(enc.secret).identities.single.fingerprint,
        '$profile: separate certificates');
    print('S/MIME $profile passed');
  }
  var blocked = false;
  try {
    smime.generateKey(
        userid: 'caps@example.com',
        profile: SmimeKeyProfile.classical,
        sign: false);
  } on ScommSmimeException {
    blocked = true;
  }
  check(blocked, 'S/MIME Curve25519 encryption-only accepted');
  print('S/MIME Curve25519 encryption-only refused');

  // PQC security profiles: Balanced (ML-DSA-65, ML-KEM-768 + X25519) and
  // High (ML-DSA-87, ML-KEM-1024 + X448).
  for (final (signProfile, encProfile, signAlg, encAlg) in [
    (
      SmimeKeyProfile.pqcSigning,
      SmimeKeyProfile.pqcEncryption,
      'pqc-mldsa65',
      'smime-mlkem768-x25519',
    ),
    (
      SmimeKeyProfile.pqcSigningHigh,
      SmimeKeyProfile.pqcEncryptionHigh,
      'pqc-mldsa87',
      'smime-mlkem1024-x448',
    ),
  ]) {
    final sign = smime.generateKey(
        userid: 'pq@example.com', profile: signProfile, encrypt: false);
    final enc = smime.generateKey(
        userid: 'pq@example.com', profile: encProfile, sign: false);
    String alg(List<int> bundle) =>
        ((jsonDecode(utf8.decode(bundle)) as Map)['entries'] as List)
            .single['alg'] as String;
    check(alg(sign.public) == signAlg, '$signProfile: $signAlg');
    check(alg(enc.public) == encAlg, '$encProfile: $encAlg');
    final sig = smime.sign(
        data: data, privateKey: sign.secret, algorithm: signAlg);
    check(smime.verify(data: data, signature: sig, publicKey: sign.public),
        '$signProfile: verify');
    check(!smime.verify(
            data: utf8.encode('changed'),
            signature: sig,
            publicKey: sign.public),
        '$signProfile: tampered data verified');
    check(smime.popSignMldsa(data: data, privateKey: sign.secret).isNotEmpty,
        '$signProfile: PoP signature');
    final ct = smime.encrypt(
        plaintext: data, recipientPublicKeys: [enc.public]);
    check(smime.inspectMessage(ct).pqc, '$encProfile: message is PQC');
    check(
        utf8.decode(smime.decrypt(ciphertext: ct, privateKey: enc.secret)) ==
            'capabilities',
        '$encProfile: decrypt');
    print('S/MIME $signProfile + $encProfile passed');
  }
}
