// Device certificates from plain Dart (no Flutter):
//
//   dart run example/device_keys.dart list
//   dart run example/device_keys.dart public dana@example.com
//   dart run example/device_keys.dart sign <sha256> <in> <out.p7s> [--interactive]
//   dart run example/device_keys.dart decrypt <in.p7m> <out> [--interactive]
//   dart run example/device_keys.dart selftest <sha256> [--interactive]
//
// Set SCOMM_CRYPTO_LIB to the native library. On Windows, --store=<name>
// reads another CurrentUser store. `dart compile exe` works the
// same way. Windows uses CurrentUser\My, macOS the user's keychains, Linux
// PKCS #11 tokens.

import 'dart:convert';
import 'dart:io';

import 'package:scomm_crypto/scomm_smime.dart';

DeviceKeyStore _store(String? windowsStore) {
  if (Platform.isWindows) {
    return SystemKeyStore.windows(store: windowsStore ?? 'My');
  }
  if (Platform.isMacOS) return const SystemKeyStore.macos();
  if (Platform.isLinux) return const Pkcs11KeyStore();
  throw UnsupportedError('no device store on ${Platform.operatingSystem}');
}

Future<void> main(List<String> args) async {
  exitCode = await _run(args);
}

Future<int> _run(List<String> args) async {
  final interactive = args.contains('--interactive');
  final a = [
    for (final x in args)
      if (!x.startsWith('--')) x
  ];
  if (a.isEmpty) {
    stderr.writeln('commands: list, public, sign, decrypt, selftest');
    return 64;
  }
  // --store=<name>: another CurrentUser store on Windows (for tests).
  final named = [
    for (final x in args)
      if (x.startsWith('--store=')) x.substring(8),
  ];
  final store = _store(named.isEmpty ? null : named.single);
  if (!store.available) {
    stderr.writeln('the native library has no ${store.source.name} store');
    return 69;
  }
  try {
    switch (a.first) {
      case 'list':
        for (final c in await store.list()) {
          stdout.writeln(_describe(c));
        }
      case 'public' when a.length == 2 && store is SystemKeyStore:
        for (final c in await store.publicCertificates(a[1])) {
          stdout.writeln(_describe(c));
        }
      case 'sign' when a.length == 4:
        final c = await _find(store, a[1]);
        final sig = await store.sign(
          c,
          File(a[2]).readAsBytesSync(),
          interactive: interactive,
        );
        File(a[3]).writeAsBytesSync(sig.cmsDer);
        stdout.writeln('signed, micalg ${sig.micalg}');
      case 'decrypt' when a.length == 3:
        final message = File(a[1]).readAsBytesSync();
        final candidates = decryptionCandidates(
          smimeRecipientsOf(message),
          await store.list(),
        );
        stdout.writeln('candidates: ${candidates.length}');
        final r = await store.decrypt(
          message,
          candidates,
          interactive: interactive,
        );
        File(a[2]).writeAsBytesSync(r.plaintext);
        stdout.writeln('opened with ${r.certificate}, format ${r.format}');
      case 'selftest' when a.length == 2:
        return await _selftest(store, await _find(store, a[1]), interactive);
      default:
        stderr.writeln('bad command');
        return 64;
    }
  } on DeviceKeyException catch (e) {
    stderr.writeln(e);
    return 1;
  }
  return 0;
}

Future<DeviceCertificate> _find(DeviceKeyStore store, String sha) async {
  for (final c in await store.list()) {
    if (c.sha256 == sha.toLowerCase()) return c;
  }
  throw const DeviceKeyException(DeviceKeyErrorKind.keyUnavailable);
}

String _describe(DeviceCertificate c) => jsonEncode({
      'sha256': c.sha256,
      'emails': c.emails,
      'algorithm': c.algorithm,
      'not_after': c.notAfter.toIso8601String(),
      'sign': c.signAlgorithms,
      'decrypt': c.decryptAlgorithms,
      'interaction': c.interaction.name,
      'storage': c.storage,
      'store': c.store,
      'key': c.hasPrivateKey,
      if (c.chainPem case final chain?)
        'chain': 'BEGIN CERTIFICATE'.allMatches(chain).length,
    });

/// Signs and verifies, then encrypts to the certificate and opens the result
/// with the store key (RSA key transport or ECDH).
Future<int> _selftest(
  DeviceKeyStore store,
  DeviceCertificate c,
  bool interactive,
) async {
  final engine = ScommSmime.instance;
  final body = utf8.encode('Content-Type: text/plain\r\n\r\nself test\r\n');
  if (c.canSign) {
    final sig = await store.sign(c, body, interactive: interactive);
    final v = engine.verifyDetached(data: body, signature: sig.cmsDer);
    stdout.writeln('sign: ${sig.micalg}, ${v.validity.name}');
    if (v.validity != SmimeValidity.valid) return 1;
  }
  if (c.canDecrypt) {
    final message = engine.encrypt(
      plaintext: body,
      recipientPublicKeys: [utf8.encode(c.pem)],
      armored: false,
    );
    final r = await store.decrypt(message, [c], interactive: interactive);
    final ok = utf8.decode(r.plaintext) == utf8.decode(body);
    stdout.writeln('decrypt: ${r.format}, ${ok ? 'same' : 'DIFFERENT'}');
    if (!ok) return 1;
  }
  return 0;
}
