/// Device-certificate sources that need Flutter platform code
/// (secMail10 openspec `refactor-device-key-stores`, R2). Everything else,
/// including the stores themselves, is in `package:scomm_crypto`.
library;

import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:scomm_crypto/scomm_smime.dart';

export 'package:scomm_crypto/scomm_smime.dart';

const _keyChain = MethodChannel('ai.scomm.crypto/android_keychain');
const _managed = MethodChannel('ai.scomm.crypto/managed_identities');

/// Android KeyChain keys the user picked. The application keeps the picked
/// aliases (names only) where it keeps its preferences and passes them in.
/// Use with [ExternalKeyStore]: `ExternalKeyStore(AndroidKeyChain(...))`.
final class AndroidKeyChain implements ExternalKeySource {
  AndroidKeyChain({required List<String> Function() aliases})
      : _aliases = aliases;

  final List<String> Function() _aliases;

  /// Certificate DER → alias, from the last [certificates] call.
  final _alias = <String, String>{};
  bool _watching = false;
  bool _changed = true;

  @override
  String get storage => 'Android';

  /// The system chooser; the picked alias, or null when cancelled.
  static Future<String?> choose({String? preselect}) =>
      _keyChain.invokeMethod<String>('choose', {'alias': preselect});

  @override
  bool changed() {
    final c = _changed;
    _changed = false;
    return c;
  }

  /// The alias of a listed certificate, for the application to forget it.
  String? aliasOf(DeviceCertificate c) => _alias[_key(c.certificateDer)];

  @override
  Future<List<Uint8List>> certificates() async {
    if (!_watching) {
      _watching = true;
      _keyChain.setMethodCallHandler((call) async {
        if (call.method == 'changed') _changed = true;
      });
      try {
        await _keyChain.invokeMethod<void>('watch');
      } on PlatformException {
        _watching = false;
      }
    }
    _alias.clear();
    final out = <Uint8List>[];
    for (final alias in _aliases()) {
      final List<Uint8List>? chain;
      try {
        chain = await _keyChain.invokeListMethod<Uint8List>('chain', {
          'alias': alias,
        });
      } on PlatformException {
        continue;
      }
      if (chain == null || chain.isEmpty) continue;
      _alias[_key(chain.first)] = alias;
      out.add(chain.first);
    }
    return out;
  }

  @override
  Future<List<Uint8List>> perform(
    Uint8List certDer,
    List<ExternalKeyRequest> requests,
  ) async {
    final alias = _alias[_key(certDer)];
    if (alias == null) {
      throw const DeviceKeyException(
        DeviceKeyErrorKind.keyUnavailable,
        detail: 'certificate not picked or removed',
      );
    }
    try {
      final out = await _keyChain.invokeListMethod<Uint8List>('perform', {
        'alias': alias,
        'requests': [
          for (final r in requests) {'op': r.op, 'input': r.input},
        ],
      });
      return out ?? const [];
    } on PlatformException catch (e) {
      _changed = true;
      throw DeviceKeyException(
        e.code == 'unavailable'
            ? DeviceKeyErrorKind.keyUnavailable
            : DeviceKeyErrorKind.failed,
        detail: 'keychain ${e.code}',
      );
    }
  }

  static String _key(List<int> der) => base64.encode(der);
}

/// Identities device management gave the app on iOS 18.4 and later. They
/// reach the engine only after [refresh] and are listed by
/// `SystemKeyStore.ios()`; [clear] removes them from the engine.
abstract final class ManagedIdentities {
  /// Hands the current managed identities to the engine; their count, or
  /// -1 when the engine refused them.
  static Future<int> refresh() async =>
      await _managed.invokeMethod<int>('refresh') ?? -1;

  static Future<void> clear() => _managed.invokeMethod<int>('clear');
}
