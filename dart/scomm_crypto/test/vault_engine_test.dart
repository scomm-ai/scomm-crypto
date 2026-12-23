import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:scomm_crypto/scomm_crypto.dart';
import 'package:test/test.dart';

/// Needs the built library (SCOMM_CRYPTO_LIB) and the system's key store.
void main() {
  const engine = VaultEngine();
  final missing = !Platform.environment.containsKey('SCOMM_CRYPTO_LIB')
      ? 'SCOMM_CRYPTO_LIB is not set'
      : null;

  Future<(VaultCreated, VaultSession)> newVault() async {
    final made = await engine.create(email: 'alice@example.com', deviceId: 'd');
    addTearDown(() => engine.forget(made.deviceKey));
    final session = await engine.open(
      container: made.container,
      deviceKey: made.deviceKey,
    );
    addTearDown(session.lock);
    return (made, session);
  }

  Future<Map<String, Object?>> newKey() => engine.stage({
        'kind': 'openpgp_generate',
        'userid': 'alice@example.com',
        'profile': 0,
      }, secret: utf8.encode('words'));

  Map<String, Object?> importOf(Map<String, Object?> key) => {
        'op': 'import',
        'staged': key['staged'],
        'purpose': ['sign', 'encrypt'],
        'algorithm': 'openpgp',
        'meta': <String, Object?>{},
        'prefer_as': ['sign', 'encrypt'],
      };

  test('a key is stored, signs and decrypts', () async {
    final (made, session) = await newVault();
    final key = await newKey();
    final change = await session.apply([importOf(key)]);
    session.commit();
    expect(change.container, isNotNull);
    final id = change.results.single['key']! as String;

    final again = await engine.open(
      container: change.container!,
      deviceKey: made.deviceKey,
    );
    addTearDown(again.lock);
    final listed = await again.list();
    expect((listed['keys']! as List).single['absolute_key_id'], id);
    expect(jsonEncode(listed), isNot(contains('private_key')));

    final message = Uint8List(3 << 20)..fillRange(0, 3 << 20, 65);
    final public = utf8.encode(key['public_key']! as String);
    final sealed = ScommOpenPgp.instance.encrypt(
      plaintext: message,
      recipientPublicKeys: [public],
    );
    final opened = await Future.wait([
      for (var i = 0; i < 4; i++) again.decrypt(sealed, smime: false),
    ]);
    for (final one in opened) {
      expect(one.plaintext, message);
      expect(one.keyId, id);
      expect(one.signature, isEmpty);
    }
    final signed = await again.sign(message, keyId: id);
    expect(utf8.decode(signed.signature), contains('BEGIN PGP SIGNATURE'));

    // Nothing to store.
    final same = await again.apply([
      {'op': 'reactivate', 'key': id},
    ]);
    expect(same.container, isNull);
  }, skip: missing);

  test('errors say what happened', () async {
    final (made, session) = await newVault();
    Future<void> fails(Future<Object?> call, VaultErrorCode code) =>
        expectLater(
          call,
          throwsA(
            isA<VaultException>().having((e) => e.code, 'code', code),
          ),
        );
    await fails(
      session.sign([1], keyId: 'nope'),
      VaultErrorCode.keyNotFound,
    );
    await fails(
      session.mskSign('artifact_pop', utf8.encode('x')),
      VaultErrorCode.refused,
    );
    final garbage = utf8.encode('no message');
    await fails(
      session.decrypt(garbage, smime: false),
      VaultErrorCode.noMatchingKey,
    );
    await expectLater(
      engine.stage({'kind': 'openpgp_import'}, data: garbage),
      throwsA(isA<ScommOpenPgpException>()),
    );
    final smime = await engine.stage({
      'kind': 'smime_generate',
      'userid': 'alice@example.com',
      'profile': 4,
    });
    final bundle =
        jsonDecode(smime['public_key']! as String) as Map<String, Object?>;
    final entry = (bundle['entries']! as List).firstWhere(
      (e) => (e as Map)['purpose'] == 'encryption',
    ) as Map<String, Object?>;
    await session.apply([
      {
        'op': 'import',
        'staged': smime['staged'],
        'purpose': ['encrypt'],
        'algorithm': 'smime',
        'meta': <String, Object?>{},
        'prefer_as': ['encrypt'],
        'public_key': base64Url
            .encode(base64Decode(entry['spki_b64']! as String))
            .replaceAll('=', ''),
      },
    ]);
    session.commit();
    await expectLater(
      session.decrypt(garbage, smime: true),
      throwsA(isA<ScommSmimeException>()),
    );
    expect(
      await session.publicKey('${((await session.list())['keys']! as List).first['absolute_key_id']}'),
      contains('BEGIN'),
    );
    await fails(
      session.export({'kind': 'backup'}, password: ''),
      VaultErrorCode.invalidArgument,
    );
    final damaged =
        made.container.replaceFirst('"generation":1', '"generation":2');
    await expectLater(
      engine.open(container: damaged, deviceKey: made.deviceKey),
      throwsA(
        isA<VaultException>()
            .having((e) => e.containerCode, 'code', startsWith('ERR_')),
      ),
    );
    VaultEngine.lockAll();
    await fails(session.list(), VaultErrorCode.locked);
  }, skip: missing);

  test('a change that was not stored is dropped', () async {
    final (_, session) = await newVault();
    final key = await newKey();
    await session.apply([importOf(key)]);
    session.abort();
    expect((await session.list())['keys'], isEmpty);
    expect(session.commit, throwsA(isA<VaultException>()));
    // The key is still staged.
    await session.apply([importOf(key)]);
    session.commit();
    expect((await session.list())['keys'], hasLength(1));
  }, skip: missing);

  test('a backup opens as a new vault with its password only', () async {
    final (_, session) = await newVault();
    final key = await newKey();
    await session.apply([importOf(key)]);
    session.commit();
    final file = await session.export({'kind': 'backup'}, password: 'pass');
    await expectLater(
      engine.stage({'kind': 'backup'}, data: file, secret: utf8.encode('no')),
      throwsA(isA<VaultException>()),
    );
    final backup = await engine.stage(
      {'kind': 'backup'},
      data: file,
      secret: utf8.encode('pass'),
    );
    final made = await engine.create(
      email: 'alice@example.com',
      deviceId: 'd2',
      stagedBackup: backup['staged']! as String,
    );
    addTearDown(() => engine.forget(made.deviceKey));
    final restored = await engine.open(
      container: made.container,
      deviceKey: made.deviceKey,
    );
    addTearDown(restored.lock);
    expect((await restored.list())['keys'], (await session.list())['keys']);
  }, skip: missing);
}
