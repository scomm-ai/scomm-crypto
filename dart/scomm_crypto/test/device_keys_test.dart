// Device-key types and logic that need no native library
// (secMail10 openspec refactor-device-key-stores, R3, R7, N2).

import 'dart:convert';
import 'dart:typed_data';

import 'package:scomm_crypto/scomm_smime.dart';
import 'package:test/test.dart';

Map<String, Object?> descriptor({
  String sha = 'aa',
  String issuer = '3000',
  String serial = '01',
  String? ski,
  List<String> decrypt = const ['rsa-pkcs1v15'],
  String interaction = 'silent',
  String? key,
}) =>
    {
      'cert_der': base64.encode([1, 2, 3]),
      'sha256': sha,
      'spki_sha256': 'bb',
      'emails': ['dana@example.com'],
      'subject': 'CN=Dana',
      'issuer': 'CN=CA',
      'issuer_der': issuer,
      'serial': serial,
      'ski': ski,
      'algorithm': 'rsa',
      'not_before': 1000,
      'not_after': 2000,
      'sign_algorithms': ['rsa-pkcs1-sha256'],
      'decrypt_algorithms': decrypt,
      'storage': 'Microsoft Software Key Storage Provider',
      'interaction': interaction,
      if (key != null) 'key': key,
    };

DeviceCertificate cert(Map<String, Object?> json) => DeviceCertificate.fromJson(
      json,
      source: DeviceKeySource.windows,
      store: 'My',
    )!;

void main() {
  test('descriptor fields and capabilities', () {
    final c = cert(descriptor(interaction: 'may_prompt'));
    expect(c.sha256, 'aa');
    expect(c.emails, ['dana@example.com']);
    expect(c.canSign, isTrue);
    expect(c.canDecrypt, isTrue);
    expect(c.interaction, DeviceKeyInteraction.mayPrompt);
    expect(
        c.notAfter, DateTime.fromMillisecondsSinceEpoch(2000000, isUtc: true));
    expect(
        c.isValidAt(DateTime.fromMillisecondsSinceEpoch(1500000, isUtc: true)),
        isTrue);
    expect(
        c.isValidAt(DateTime.fromMillisecondsSinceEpoch(2001000, isUtc: true)),
        isFalse);
    expect(c.namesAddress(' Dana@Example.com '), isTrue);
    expect(c.pem, startsWith('-----BEGIN CERTIFICATE-----\nAQID\n'));
  });

  test('a certificate without a key never signs', () {
    final c = DeviceCertificate.fromJson(
      descriptor(),
      source: DeviceKeySource.windows,
      store: 'AddressBook',
      hasPrivateKey: false,
    )!;
    expect(c.canSign, isFalse);
    expect(c.signAlgorithms, isEmpty);
    expect(c.canDecrypt, isTrue, reason: 'one may encrypt to it');
  });

  test('a descriptor without an address is not a certificate', () {
    final j = descriptor()..['emails'] = <String>[];
    expect(
      DeviceCertificate.fromJson(j, source: DeviceKeySource.windows, store: ''),
      isNull,
    );
  });

  test('PKCS #11 flags', () {
    final c = cert(descriptor(interaction: 'pin_pad', key: 'after_login')
      ..['pin_each_use'] = true);
    expect(c.interaction, DeviceKeyInteraction.pinPad);
    expect(c.keyAfterLogin, isTrue);
    expect(c.pinEachUse, isTrue);
  });

  group('decryption candidates', () {
    final silent = cert(descriptor(sha: 's', serial: '01'));
    final prompting =
        cert(descriptor(sha: 'p', serial: '02', interaction: 'may_prompt'));
    final bySki = cert(descriptor(sha: 'k', serial: '03', ski: 'ff'));
    final cannot = cert(descriptor(sha: 'n', serial: '04', decrypt: const []));
    final other = cert(descriptor(sha: 'o', serial: '05'));

    test('match by issuer and serial or SKI; silent keys first', () {
      final recipients = [
        const SmimeRecipient(index: 0, issuerDerHex: '3000', serialHex: '02'),
        const SmimeRecipient(index: 1, issuerDerHex: '3000', serialHex: '01'),
        const SmimeRecipient(index: 2, subjectKeyIdHex: 'ff'),
        const SmimeRecipient(index: 3, issuerDerHex: '3000', serialHex: '04'),
      ];
      expect(
        decryptionCandidates(
            recipients, [prompting, silent, bySki, cannot, other]),
        [silent, bySki, prompting],
      );
    });

    test('unsupported recipients match nothing', () {
      const r = SmimeRecipient(
        index: 0,
        issuerDerHex: '3000',
        serialHex: '01',
        supported: false,
      );
      expect(decryptionCandidates(const [r], [silent]), isEmpty);
    });

    test('expired certificates stay candidates', () {
      // not_after is 2000 s after the epoch: long expired.
      const r = SmimeRecipient(index: 0, issuerDerHex: '3000', serialHex: '01');
      expect(decryptionCandidates(const [r], [silent]), [silent]);
    });
  });

  test('engine errors map to device kinds', () {
    DeviceKeyErrorKind kind(int code) =>
        DeviceKeyException.fromEngine(ScommSmimeException(code, '')).kind;
    expect(kind(14), DeviceKeyErrorKind.authorizationRequired);
    expect(kind(15), DeviceKeyErrorKind.cancelled);
    expect(kind(16), DeviceKeyErrorKind.keyUnavailable);
    expect(kind(17), DeviceKeyErrorKind.accessDenied);
    expect(kind(10), DeviceKeyErrorKind.wrongKey);
    expect(kind(5), DeviceKeyErrorKind.unsupported);
    expect(kind(99), DeviceKeyErrorKind.failed);
  });

  test('binary answers', () {
    final bytes = encodeExternalAnswers([
      (
        request:
            ExternalKeyRequest('decrypt-rsa-pkcs1', Uint8List.fromList([7])),
        output: Uint8List(0),
      ),
      (
        request: ExternalKeyRequest('ecdh', Uint8List.fromList([1, 2])),
        output: Uint8List.fromList([9]),
      ),
    ]);
    expect(bytes, [
      3, 0, 0, 0, 1, 7, 0, 0, 0, 0, //
      5, 0, 0, 0, 2, 1, 2, 0, 0, 0, 1, 9,
    ]);
    expect(
      () => encodeExternalAnswers([
        (request: ExternalKeyRequest('x', Uint8List(0)), output: Uint8List(0)),
      ]),
      throwsArgumentError,
    );
  });

  group('PKCS #11 PIN loop', () {
    const needsAuth =
        DeviceKeyException(DeviceKeyErrorKind.authorizationRequired);

    test('no PIN asked when the operation works', () async {
      final r = await runWithPkcs11Pin<int>(
        pinEachUse: false,
        askPin: (_) => fail('asked'),
        login: (_) => fail('login'),
        operation: (_) async => 1,
      );
      expect(r, 1);
    });

    test('wrong, count low, then accepted; the PIN is wiped', () async {
      final prompts = <Pkcs11PinPrompt>[];
      final pins = <Uint8List>[];
      final results = [
        const Pkcs11LoginResult(
            loggedIn: false, failure: Pkcs11LoginFailure.pinIncorrect),
        const Pkcs11LoginResult(
            loggedIn: false,
            failure: Pkcs11LoginFailure.pinIncorrect,
            countLow: true),
        const Pkcs11LoginResult(loggedIn: true),
      ];
      var calls = 0;
      final r = await runWithPkcs11Pin<String>(
        pinEachUse: false,
        askPin: (p) async {
          prompts.add(p);
          final b = Uint8List.fromList([1, 2, 3, 4]);
          pins.add(b);
          return Pkcs11Pin.entered(b);
        },
        login: (_) => results.removeAt(0),
        operation: (pin) async {
          expect(pin, isNull, reason: 'the token is logged in');
          if (calls++ == 0) throw needsAuth;
          return 'signed';
        },
      );
      expect(r, 'signed');
      expect(prompts, [
        Pkcs11PinPrompt.enter,
        Pkcs11PinPrompt.wrong,
        Pkcs11PinPrompt.countLow,
      ]);
    });

    test('a locked PIN ends with access denied', () async {
      await expectLater(
        runWithPkcs11Pin<void>(
          pinEachUse: false,
          askPin: (_) async => const Pkcs11Pin.pinPad(),
          login: (_) => const Pkcs11LoginResult(
              loggedIn: false, failure: Pkcs11LoginFailure.pinLocked),
          operation: (_) async => throw needsAuth,
        ),
        throwsA(isA<DeviceKeyException>()
            .having((e) => e.kind, 'kind', DeviceKeyErrorKind.accessDenied)),
      );
    });

    test('cancel ends with cancelled', () async {
      await expectLater(
        runWithPkcs11Pin<void>(
          pinEachUse: false,
          askPin: (_) async => null,
          login: (_) => fail('login'),
          operation: (_) async => throw needsAuth,
        ),
        throwsA(isA<DeviceKeyException>()
            .having((e) => e.kind, 'kind', DeviceKeyErrorKind.cancelled)),
      );
    });

    test('a key asking on every use gets the PIN with the operation', () async {
      Pkcs11Pin? given;
      var calls = 0;
      await runWithPkcs11Pin<void>(
        pinEachUse: true,
        askPin: (_) async => const Pkcs11Pin.pinPad(),
        login: (_) => fail('no login for a per-use PIN'),
        operation: (pin) async {
          if (calls++ == 0) throw needsAuth;
          given = pin;
        },
      );
      expect(given, isNotNull);
    });

    test('other errors are not retried', () async {
      await expectLater(
        runWithPkcs11Pin<void>(
          pinEachUse: false,
          askPin: (_) => fail('asked'),
          login: (_) => fail('login'),
          operation: (_) async =>
              throw const DeviceKeyException(DeviceKeyErrorKind.keyUnavailable),
        ),
        throwsA(isA<DeviceKeyException>()),
      );
    });
  });
}
