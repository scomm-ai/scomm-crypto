import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'scomm_openpgp.dart';
import 'smime/types.dart';
import 'types.dart';

/// Runs a call away from the calling isolate, such as [Isolate.run].
typedef VaultRunner = Future<T> Function<T>(FutureOr<T> Function() call);

/// Why the engine refused: the codes of `scomm_vault.h`. OpenPGP and S/MIME
/// errors arrive as [ScommOpenPgpException] and [ScommSmimeException].
enum VaultErrorCode {
  invalidArgument(1),
  locked(2),

  /// The vault cannot be opened now. It is still there: never treat this as
  /// an empty vault.
  keystoreUnavailable(3),

  /// The system no longer has the key that opens this vault.
  keystoreLost(4),
  noMatchingKey(5),
  keyNotFound(6),

  /// The stored vault is not the one this session has: open it again.
  staleGeneration(7),
  changePending(8),
  refused(9),
  unsupported(10),
  keyRevoked(11),
  passphraseRequired(12),
  wrongPassword(13),
  identityMismatch(14),

  /// The container is damaged or of another version; see
  /// [VaultException.containerCode].
  container(15),

  /// The user deleted this private key. It comes back only with
  /// `restore_deleted`, and then retired.
  keyDeleted(16),
  internal(99);

  const VaultErrorCode(this.value);

  final int value;

  static VaultErrorCode of(int value) =>
      values.firstWhere((e) => e.value == value, orElse: () => internal);
}

class VaultException implements Exception {
  VaultException(this.code, this.message, {this.evidence});

  final VaultErrorCode code;

  /// For developers. May name a key; do not show or record it.
  final String message;

  /// What a failed S/MIME decryption saw of the message.
  final Map<String, Object?>? evidence;

  /// The `ERR_` code of a container error.
  String? get containerCode =>
      code == VaultErrorCode.container ? message.split(':').first.trim() : null;

  @override
  String toString() => 'VaultException(${code.name})';
}

/// A vault that was made or got the engine's unlock slot. Store both texts;
/// [deviceKey] is of no use on another device.
typedef VaultCreated = ({
  String container,
  String deviceKey,
  Map<String, Object?> info,
});

/// [signature]: the signature packets of an OpenPGP message. [meta]: S/MIME.
typedef VaultPlaintext = ({
  Uint8List plaintext,
  Uint8List signature,
  String keyId,
  Map<String, Object?>? evidence,
  Map<String, Object?>? meta,
});

/// [container] is null when nothing changed. Otherwise store it, then call
/// [VaultSession.commit], or [VaultSession.abort] when storing failed.
typedef VaultChange = ({
  String? container,
  List<Map<String, Object?>> results,
  Map<String, Object?> info,
});

/// The key vault of the engine. No call returns a private key.
///
/// Large inputs are copied once, into native memory, and released as soon as
/// the engine is done with them.
class VaultEngine {
  const VaultEngine({VaultRunner run = Isolate.run}) : _run = run;

  final VaultRunner _run;

  static const _abiVersion = 1;

  /// Whether the loaded library has this version of the vault.
  static bool get isAvailable =>
      _lib.providesSymbol('scomm_vault_abi_version') && _abi() == _abiVersion;

  /// A new vault; with [stagedBackup], one with that backup's content.
  Future<VaultCreated> create({
    required String email,
    required String deviceId,
    String? deviceName,
    bool hybridIdentityKey = false,
    String? stagedBackup,
  }) {
    final request = _json({
      'email': email,
      'device_id': deviceId,
      if (deviceName != null) 'device_name': deviceName,
      'msk': hybridIdentityKey ? 'hybrid' : 'ed25519',
      if (stagedBackup != null) 'staged_backup': stagedBackup,
    });
    return _call(_run, [request], 3, (i, o) {
      return _create(
        i[0].ptr, i[0].len, //
        o[0].ptr, o[0].len, o[1].ptr, o[1].len, o[2].ptr, o[2].len,
      );
    }, _created);
  }

  /// Gives the engine its own slot in a vault an earlier version made.
  /// [legacyKek] opens [slotId]; [replaceSlot] is an engine slot whose key
  /// the system lost.
  Future<VaultCreated> enroll({
    required String container,
    required String slotId,
    required Uint8List legacyKek,
    String? replaceSlot,
  }) {
    final request = _json({
      'slot_id': slotId,
      if (replaceSlot != null) 'replace_slot': replaceSlot
    });
    return _call(_run, [request, utf8.encode(container), legacyKek], 3, (i, o) {
      return _enroll(
        i[0].ptr, i[0].len, i[1].ptr, i[1].len, i[2].ptr, i[2].len, //
        o[0].ptr, o[0].len, o[1].ptr, o[1].len, o[2].ptr, o[2].len,
      );
    }, _created);
  }

  Future<VaultSession> open({
    required String container,
    required String deviceKey,
  }) async {
    final inputs = [utf8.encode(container), utf8.encode(deviceKey)];
    final id = await _call(_run, inputs, 1, (i, o) {
      // The session number goes where the first output's pointer would.
      return _open(i[0].ptr, i[0].len, i[1].ptr, i[1].len, o[0].ptr.cast());
    }, (o) => o[0].ptr.cast<Uint64>().value);
    return VaultSession._(id, _run);
  }

  /// Makes or reads a secret and keeps it in the engine until a change stores
  /// it. [request] is described in `scomm_vault.h`.
  Future<Map<String, Object?>> stage(
    Map<String, Object?> request, {
    List<int> data = const [],
    List<int> secret = const [],
  }) =>
      _stageIn(_run, 0, request, data, secret);

  /// [VaultSession.prove] for a staged key.
  Future<Uint8List> prove(Map<String, Object?> request, List<int> data) =>
      _proveIn(_run, 0, request, data);

  /// [VaultSession.testKey] for a staged key.
  Future<Map<String, Object?>> testKey(Map<String, Object?> request) =>
      _testKeyIn(_run, 0, request);

  /// Ends every session and forgets every staged secret.
  static void lockAll() {
    if (isAvailable) _lock(0);
  }

  /// Removes this vault's key from the system's key store.
  Future<void> forget(String deviceKey) => _call(
        _run,
        [utf8.encode(deviceKey)],
        0,
        (i, o) => _forget(i[0].ptr, i[0].len),
        (_) {},
      );

  /// Removes every vault key of this application from the key store.
  Future<void> forgetAll() =>
      _call(_run, const [], 0, (i, o) => _forgetAll(), (_) {});
}

/// An open vault. Valid on every isolate until it is locked.
class VaultSession {
  VaultSession._(this._id, this._run);

  final int _id;
  final VaultRunner _run;

  /// Everything in the vault that is not secret.
  Future<Map<String, Object?>> list() {
    final session = _id;
    return _call(
      _run,
      const [],
      1,
      (i, o) => _list(session, o[0].ptr, o[0].len),
      (o) => o[0].takeJson()!,
    );
  }

  /// Opens a message with the key it was written for, or with the first of
  /// [keys] that fits.
  Future<VaultPlaintext> decrypt(
    List<int> ciphertext, {
    required bool smime,
    List<String>? keys,
  }) {
    final session = _id;
    final request = _json({
      'family': smime ? 'smime' : 'openpgp',
      if (keys != null) 'keys': keys,
    });
    return _call(
      _run,
      [request, ciphertext],
      3,
      (i, o) => _decrypt(
        session, i[0].ptr, i[0].len, i[1].ptr, i[1].len, //
        o[0].ptr, o[0].len, o[1].ptr, o[1].len, o[2].ptr, o[2].len,
      ),
      (o) {
        final details = o[2].takeJson()!;
        return (
          plaintext: o[0].take(),
          signature: o[1].take(),
          keyId: details['key_id']! as String,
          evidence: details['evidence'] as Map<String, Object?>?,
          meta: details['meta'] as Map<String, Object?>?,
        );
      },
      failureDetails: 2,
    );
  }

  /// A detached mail signature, verified before it is returned. [details]
  /// has `algorithm` and `micalg` for S/MIME. [pqc] false signs with the
  /// classical key of a bundle that has both. [classicalKeyId] lends its
  /// classical signer to a post-quantum key that has none.
  Future<({Uint8List signature, Map<String, Object?> details})> sign(
    List<int> data, {
    required String keyId,
    bool? pqc,
    String? classicalKeyId,
  }) {
    final session = _id;
    final request = _json({
      'key': keyId,
      if (pqc != null) 'pqc': pqc,
      if (classicalKeyId != null) 'classical_key': classicalKeyId,
    });
    return _call(
      _run,
      [request, data],
      2,
      (i, o) => _sign(
        session, i[0].ptr, i[0].len, i[1].ptr, i[1].len, //
        o[0].ptr, o[0].len, o[1].ptr, o[1].len,
      ),
      (o) => (signature: o[0].take(), details: o[1].takeJson()!),
    );
  }

  /// Signs a key directory request with the identity key. [payload] must be
  /// the directory's request text for [operation].
  Future<Uint8List> mskSign(String operation, List<int> payload) {
    final session = _id;
    return _call(
      _run,
      [utf8.encode(operation), payload],
      1,
      (i, o) => _mskSign(
        session, i[0].ptr, i[0].len, i[1].ptr, i[1].len, o[0].ptr, o[0].len, //
      ),
      (o) => o[0].take(),
    );
  }

  /// Proves to the key directory that a key is here: a signature over
  /// [data], or the nonce of a challenge.
  Future<Uint8List> prove(Map<String, Object?> request, List<int> data) =>
      _proveIn(_run, _id, request, data);

  /// Uses a key on a probe message: `opened`, and `used` when it worked.
  Future<Map<String, Object?>> testKey(Map<String, Object?> request) =>
      _testKeyIn(_run, _id, request);

  /// [VaultEngine.stage] for a request that needs what is in this vault.
  Future<Map<String, Object?>> stage(
    Map<String, Object?> request, {
    List<int> data = const [],
    List<int> secret = const [],
  }) =>
      _stageIn(_run, _id, request, data, secret);

  /// Prepares [ops] as one new generation of the vault.
  Future<VaultChange> apply(
    List<Map<String, Object?>> ops, {
    String? expectGenerationHash,
    bool rotateVek = false,
  }) {
    final session = _id;
    final request = _json({
      'ops': ops,
      if (expectGenerationHash != null)
        'expect_generation_hash': expectGenerationHash,
      if (rotateVek) 'rotate_vek': true,
    });
    return _call(
      _run,
      [request],
      2,
      (i, o) => _apply(
        session, i[0].ptr, i[0].len, //
        o[0].ptr, o[0].len, o[1].ptr, o[1].len,
      ),
      (o) {
        final info = o[1].takeJson()!;
        final container = o[0].takeText();
        return (
          container: container.isEmpty ? null : container,
          results: (info['results']! as List).cast<Map<String, Object?>>(),
          info: info,
        );
      },
    );
  }

  /// The container of the last [apply] is stored: use it.
  void commit() => _check(_commit(_id));

  /// It was not stored: go on with the vault as it was.
  void abort() => _check(_abort(_id));

  /// The whole public key of [keyId], as others need it. The one in [list] is
  /// only what the container identifies the key by.
  Future<String> publicKey(String keyId) async => utf8.decode(
        await export({'kind': 'public', 'key': keyId}, password: ''),
      );

  /// Keys for the user to keep, encrypted under [password].
  Future<Uint8List> export(
    Map<String, Object?> request, {
    required String password,
  }) {
    final session = _id;
    return _call(
      _run,
      [_json(request), utf8.encode(password)],
      1,
      (i, o) => _export(
        session, i[0].ptr, i[0].len, i[1].ptr, i[1].len, o[0].ptr, o[0].len, //
      ),
      (o) => o[0].take(),
    );
  }

  void lock() => _lock(_id);
}

Future<Map<String, Object?>> _stageIn(
  VaultRunner run,
  int session,
  Map<String, Object?> request,
  List<int> data,
  List<int> secret,
) =>
    _call(
      run,
      [_json(request), data, secret],
      1,
      (i, o) => _stage(
        session, i[0].ptr, i[0].len, i[1].ptr, i[1].len, i[2].ptr, i[2].len, //
        o[0].ptr, o[0].len,
      ),
      (o) => o[0].takeJson()!,
    );

Future<Uint8List> _proveIn(
  VaultRunner run,
  int session,
  Map<String, Object?> request,
  List<int> data,
) =>
    _call(
      run,
      [_json(request), data],
      1,
      (i, o) => _prove(
        session, i[0].ptr, i[0].len, i[1].ptr, i[1].len, o[0].ptr, o[0].len, //
      ),
      (o) => o[0].take(),
    );

Future<Map<String, Object?>> _testKeyIn(
  VaultRunner run,
  int session,
  Map<String, Object?> request,
) =>
    _call(
      run,
      [_json(request)],
      1,
      (i, o) => _testKey(session, i[0].ptr, i[0].len, o[0].ptr, o[0].len),
      (o) => o[0].takeJson()!,
    );

VaultCreated _created(List<_Out> o) => (
      container: o[0].takeText(),
      deviceKey: o[1].takeText(),
      info: o[2].takeJson()!,
    );

Uint8List _json(Map<String, Object?> value) => utf8.encode(jsonEncode(value));

/// One input in native memory. Its address crosses isolates; a pointer
/// cannot.
final class _In extends Struct {
  external Pointer<Uint8> ptr;

  @Size()
  external int len;
}

class _Out {
  _Out(Arena arena)
      : ptr = arena<Pointer<Uint8>>(),
        len = arena<Size>();

  final Pointer<Pointer<Uint8>> ptr;
  final Pointer<Size> len;

  /// Copies the bytes and releases them.
  Uint8List take() {
    final native = ptr.value;
    if (native == nullptr) return Uint8List(0);
    final bytes = Uint8List.fromList(native.asTypedList(len.value));
    release();
    return bytes;
  }

  String takeText() {
    final native = ptr.value;
    if (native == nullptr) return '';
    final text = utf8.decode(native.asTypedList(len.value));
    release();
    return text;
  }

  Map<String, Object?>? takeJson() {
    final text = takeText();
    return text.isEmpty ? null : jsonDecode(text) as Map<String, Object?>;
  }

  void release() {
    if (ptr.value == nullptr) return;
    _free(ptr.value, len.value);
    ptr.value = nullptr;
  }
}

void _releaseInputs(Pointer<_In> inputs, int count) {
  for (var i = 0; i < count; i++) {
    final input = inputs[i];
    if (input.ptr == nullptr) continue;
    // Some are passwords.
    input.ptr.asTypedList(input.len).fillRange(0, input.len, 0);
    malloc.free(input.ptr);
    input.ptr = nullptr;
  }
}

/// Copies [inputs] to native memory, makes [call] on the runner's isolate,
/// releases them, and reads [outputs] results there. [failureDetails] is an
/// output that is also filled when the call fails.
Future<T> _call<T>(
  VaultRunner run,
  List<List<int>> inputs,
  int outputs,
  int Function(List<_In> inputs, List<_Out> outputs) call,
  T Function(List<_Out> outputs) read, {
  int? failureDetails,
}) async {
  final count = inputs.length;
  final native = calloc<_In>(count == 0 ? 1 : count);
  try {
    for (var i = 0; i < count; i++) {
      final bytes = inputs[i];
      if (bytes.isEmpty) continue;
      native[i].ptr = malloc<Uint8>(bytes.length);
      native[i].len = bytes.length;
      native[i].ptr.asTypedList(bytes.length).setAll(0, bytes);
    }
    return await run(
      _onWorker(native.address, count, outputs, call, read, failureDetails),
    );
  } finally {
    // Whatever the worker did not get to.
    _releaseInputs(native, count);
    calloc.free(native);
  }
}

/// A closure of its own scope, so it carries only what it needs.
T Function() _onWorker<T>(
  int address,
  int count,
  int outputs,
  int Function(List<_In> inputs, List<_Out> outputs) call,
  T Function(List<_Out> outputs) read,
  int? failureDetails,
) =>
    () => using((arena) {
          final native = Pointer<_In>.fromAddress(address);
          final out = [for (var i = 0; i < outputs; i++) _Out(arena)];
          final code = call([for (var i = 0; i < count; i++) native[i]], out);
          _releaseInputs(native, count);
          if (code == 0) return read(out);
          final details =
              failureDetails == null ? null : out[failureDetails].takeJson();
          throw _failure(code, details?['evidence'] as Map<String, Object?>?);
        });

void _check(int code) {
  if (code != 0) throw _failure(code, null);
}

Exception _failure(int code, Map<String, Object?>? evidence) {
  final message = using((arena) {
    final out = _Out(arena);
    return _lastError(out.ptr, out.len) == 0 ? out.takeText() : '';
  });
  if (code >= 200) {
    return ScommSmimeException(code - 200, message, evidence: evidence);
  }
  if (code >= 100) return ScommOpenPgpException(code - 100, message);
  return VaultException(
    VaultErrorCode.of(code),
    message,
    evidence: evidence,
  );
}

DynamicLibrary get _lib => ScommOpenPgp.instance.library;

typedef _AbiN = Uint32 Function();
typedef _AbiD = int Function();
typedef _LastErrorN = Int32 Function(
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _LastErrorD = int Function(
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _CreateN = Int32 Function(
  Pointer<Uint8>,
  Size,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _CreateD = int Function(
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _EnrollN = Int32 Function(
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _EnrollD = int Function(
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _ForgetN = Int32 Function(
  Pointer<Uint8>,
  Size,
);
typedef _ForgetD = int Function(
  Pointer<Uint8>,
  int,
);
typedef _ForgetAllN = Int32 Function();
typedef _ForgetAllD = int Function();
typedef _LockN = Void Function(
  Uint64,
);
typedef _LockD = void Function(
  int,
);
typedef _CommitN = Int32 Function(
  Uint64,
);
typedef _CommitD = int Function(
  int,
);
typedef _ListN = Int32 Function(
  Uint64,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _ListD = int Function(
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _TestKeyN = Int32 Function(
  Uint64,
  Pointer<Uint8>,
  Size,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _TestKeyD = int Function(
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _MskSignN = Int32 Function(
  Uint64,
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _MskSignD = int Function(
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _ApplyN = Int32 Function(
  Uint64,
  Pointer<Uint8>,
  Size,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _ApplyD = int Function(
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _SignN = Int32 Function(
  Uint64,
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _SignD = int Function(
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _DecryptN = Int32 Function(
  Uint64,
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _DecryptD = int Function(
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _StageN = Int32 Function(
  Uint64,
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _StageD = int Function(
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<Size>,
);
typedef _OpenN = Int32 Function(
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Pointer<Uint64>,
);
typedef _OpenD = int Function(
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint64>,
);
typedef _FreeN = Void Function(
  Pointer<Uint8>,
  Size,
);
typedef _FreeD = void Function(
  Pointer<Uint8>,
  int,
);

final _abi = _lib.lookupFunction<_AbiN, _AbiD>(
  'scomm_vault_abi_version',
);
final _lastError = _lib.lookupFunction<_LastErrorN, _LastErrorD>(
  'scomm_vault_last_error',
);
final _create = _lib.lookupFunction<_CreateN, _CreateD>(
  'scomm_vault_create',
);
final _enroll = _lib.lookupFunction<_EnrollN, _EnrollD>(
  'scomm_vault_enroll',
);
final _forget = _lib.lookupFunction<_ForgetN, _ForgetD>(
  'scomm_vault_forget',
);
final _forgetAll = _lib.lookupFunction<_ForgetAllN, _ForgetAllD>(
  'scomm_vault_forget_all',
);
final _lock = _lib.lookupFunction<_LockN, _LockD>(
  'scomm_vault_lock',
);
final _commit = _lib.lookupFunction<_CommitN, _CommitD>(
  'scomm_vault_commit',
);
final _abort = _lib.lookupFunction<_CommitN, _CommitD>(
  'scomm_vault_abort',
);
final _list = _lib.lookupFunction<_ListN, _ListD>(
  'scomm_vault_list',
);
final _testKey = _lib.lookupFunction<_TestKeyN, _TestKeyD>(
  'scomm_vault_test_key',
);
final _mskSign = _lib.lookupFunction<_MskSignN, _MskSignD>(
  'scomm_vault_msk_sign',
);
final _prove = _lib.lookupFunction<_MskSignN, _MskSignD>(
  'scomm_vault_prove',
);
final _export = _lib.lookupFunction<_MskSignN, _MskSignD>(
  'scomm_vault_export',
);
final _apply = _lib.lookupFunction<_ApplyN, _ApplyD>(
  'scomm_vault_apply',
);
final _sign = _lib.lookupFunction<_SignN, _SignD>(
  'scomm_vault_sign',
);
final _decrypt = _lib.lookupFunction<_DecryptN, _DecryptD>(
  'scomm_vault_decrypt',
);
final _stage = _lib.lookupFunction<_StageN, _StageD>(
  'scomm_vault_stage',
);
final _open = _lib.lookupFunction<_OpenN, _OpenD>(
  'scomm_vault_open',
);
final _free = _lib.lookupFunction<_FreeN, _FreeD>(
  'scomm_vault_buffer_free',
);
