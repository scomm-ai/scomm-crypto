import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'types.dart';

typedef _DetailsVerifyN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _DetailsVerifyD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _DetailsInspectN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Uint32,
  ffi.Uint32,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _DetailsInspectD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);

typedef _AbiVersionN = ffi.Uint32 Function();
typedef _AbiVersionD = int Function();
typedef _BufferFreeN = ffi.Void Function(ffi.Pointer<ffi.Uint8>, ffi.Size);
typedef _BufferFreeD = void Function(ffi.Pointer<ffi.Uint8>, int);
typedef _LastErrorN = ffi.Int32 Function(
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _LastErrorD = int Function(
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _InspectN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _InspectD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _Rfc9980ReadyN = ffi.Int32 Function();
typedef _Rfc9980ReadyD = int Function();
typedef _ExportN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _ExportD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _ArmorN = ffi.Int32 Function(
  ffi.Int32,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _ArmorD = int Function(
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _EncryptN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Int32,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _EncryptD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _VerifyN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Int32>,
);
typedef _VerifyD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Int32>,
);
typedef _Sha256N = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _Sha256D = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);

/// Bytes-in / bytes-out OpenPGP. Sequoia does not appear in this API.
class ScommOpenPgp {
  ScommOpenPgp._(this._lib)
      : _abiVersion = _lib.lookupFunction<_AbiVersionN, _AbiVersionD>(
          'scomm_openpgp_abi_version',
        ),
        _bufferFree = _lib.lookupFunction<_BufferFreeN, _BufferFreeD>(
          'scomm_openpgp_buffer_free',
        ),
        _opensslVersion = _lib.lookupFunction<_LastErrorN, _LastErrorD>(
          'scomm_openpgp_openssl_version',
        ),
        _lastError = _lib.lookupFunction<_LastErrorN, _LastErrorD>(
          'scomm_openpgp_last_error',
        ),
        _lastErrorKey = _lib.lookupFunction<_LastErrorN, _LastErrorD>(
          'scomm_openpgp_last_error_key_v1',
        ),
        _inspect = _lib.lookupFunction<_InspectN, _InspectD>(
          'scomm_openpgp_inspect',
        ),
        _inspectPackets = _lib.lookupFunction<_InspectN, _InspectD>(
          'scomm_openpgp_inspect_packets_v1',
        ),
        _rfc9980Ready = _lib.lookupFunction<_Rfc9980ReadyN, _Rfc9980ReadyD>(
          'scomm_openpgp_rfc9980_ready',
        ),
        _exportPublic = _lib.lookupFunction<_ExportN, _ExportD>(
          'scomm_openpgp_export_public',
        ),
        _armor = _lib.lookupFunction<_ArmorN, _ArmorD>(
          'scomm_openpgp_armor',
        ),
        _encrypt = _lib.lookupFunction<_EncryptN, _EncryptD>(
          'scomm_openpgp_encrypt',
        ),
        _verify = _lib.lookupFunction<_VerifyN, _VerifyD>(
          'scomm_openpgp_verify',
        ),
        _sha256 = _lib.lookupFunction<_Sha256N, _Sha256D>('scomm_prims_sha256');

  static ScommOpenPgp? _instance;

  static ScommOpenPgp get instance => _instance ??= ScommOpenPgp._(_open());

  /// The loaded `libscomm_crypto` handle. Other packages look symbols
  /// up on it; they do not open a second one.
  ffi.DynamicLibrary get library => _lib;

  final ffi.DynamicLibrary _lib;
  final int Function(
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  ) _sha256;
  final int Function() _abiVersion;
  final _InspectD _inspectPackets;
  final _LastErrorD _opensslVersion;
  final void Function(ffi.Pointer<ffi.Uint8>, int) _bufferFree;
  final int Function(
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  ) _lastError;
  final _LastErrorD _lastErrorKey;
  final int Function(
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  ) _inspect;
  final int Function() _rfc9980Ready;
  final int Function(
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  ) _exportPublic;
  final int Function(
    int,
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  ) _armor;
  final int Function(
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Uint8>,
    int,
    int,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  ) _encrypt;
  final int Function(
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Int32>,
  ) _verify;

  int get abiVersion => _abiVersion();

  bool get rfc9980Ready => _rfc9980Ready() != 0;

  /// Version text of the linked libcrypto, such as `OpenSSL 4.1.1 1 Dec 2026`.
  String get opensslVersion {
    return using((arena) {
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      _opensslVersion(outPtr, outLen);
      return utf8.decode(_take(outPtr.value, outLen.value));
    });
  }

  OpenPgpKeyInspect inspectKey(List<int> key) {
    return OpenPgpKeyInspect.fromJson(
      jsonDecode(utf8.decode(_call1(key, _inspect))) as Map<String, dynamic>,
    );
  }

  /// The packets of [data], a message, signature or certificate, binary or
  /// armored, up to the encrypted data. Armor may stand anywhere in a text.
  /// Nothing is decrypted or verified, and bytes that are not OpenPGP give an
  /// empty list.
  List<OpenPgpPacket> inspectPackets(List<int> data) => [
        for (final packet
            in jsonDecode(utf8.decode(_call1(data, _inspectPackets))) as List)
          OpenPgpPacket.fromJson(packet as Map<String, dynamic>),
      ];

  Uint8List exportPublicKey(List<int> secretOrPublic) {
    return _call1(secretOrPublic, _exportPublic);
  }

  String armorPublicKey(List<int> binary) {
    return utf8.decode(_callArmor(0, binary));
  }

  String armorSignature(List<int> binary) {
    return utf8.decode(_callArmor(2, binary));
  }

  String armorMessage(List<int> binary) {
    return utf8.decode(_callArmor(3, binary));
  }

  Uint8List encrypt({
    required List<int> plaintext,
    required List<List<int>> recipientPublicKeys,
    bool armored = false,
  }) {
    return using((arena) {
      final pt = _copy(arena, plaintext);
      final recips = _copy(arena, _encodeRecipients(recipientPublicKeys));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _encrypt(
        pt.ptr,
        pt.len,
        recips.ptr,
        recips.len,
        armored ? 1 : 0,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw _failure(code);
      }
      return _take(outPtr.value, outLen.value);
    });
  }

  bool verifyDetached({
    required List<int> data,
    required List<int> signature,
    required List<int> publicKey,
  }) {
    return using((arena) {
      final d = _copy(arena, data);
      final sig = _copy(arena, signature);
      final pk = _copy(arena, publicKey);
      final valid = arena<ffi.Int32>();
      final code = _verify(
        d.ptr,
        d.len,
        sig.ptr,
        sig.len,
        pk.ptr,
        pk.len,
        valid,
      );
      if (code != 0) {
        throw _failure(code);
      }
      return valid.value != 0;
    });
  }

  /// Looked up on first use, so older native libraries without it still
  /// load; calling it against one throws.
  late final int Function(
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  ) _verifyVerdict = _lib.lookupFunction<
      ffi.Int32 Function(
        ffi.Pointer<ffi.Uint8>,
        ffi.Size,
        ffi.Pointer<ffi.Uint8>,
        ffi.Size,
        ffi.Pointer<ffi.Uint8>,
        ffi.Size,
        ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
        ffi.Pointer<ffi.Size>,
      ),
      int Function(
        ffi.Pointer<ffi.Uint8>,
        int,
        ffi.Pointer<ffi.Uint8>,
        int,
        ffi.Pointer<ffi.Uint8>,
        int,
        ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
        ffi.Pointer<ffi.Size>,
      )>('scomm_openpgp_verify_detached');

  /// [verifyDetached] with the signer's primary fingerprint and the weak
  /// flag (N1).
  OpenPgpSignatureVerdict verifyDetachedVerdict({
    required List<int> data,
    required List<int> signature,
    required List<int> publicKey,
  }) {
    return using((arena) {
      final d = _copy(arena, data);
      final sig = _copy(arena, signature);
      final pk = _copy(arena, publicKey);
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _verifyVerdict(
        d.ptr,
        d.len,
        sig.ptr,
        sig.len,
        pk.ptr,
        pk.len,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw _failure(code);
      }
      return OpenPgpSignatureVerdict.fromJson(
        jsonDecode(utf8.decode(_take(outPtr.value, outLen.value)))
            as Map<String, dynamic>,
      );
    });
  }

  Uint8List _call1(
    List<int> input,
    int Function(
      ffi.Pointer<ffi.Uint8>,
      int,
      ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
      ffi.Pointer<ffi.Size>,
    ) fn,
  ) {
    return using((arena) {
      final buf = _copy(arena, input);
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = fn(buf.ptr, buf.len, outPtr, outLen);
      if (code != 0) {
        throw _failure(code);
      }
      return _take(outPtr.value, outLen.value);
    });
  }

  List<int> _callArmor(int kind, List<int> binary) {
    return using((arena) {
      final buf = _copy(arena, binary);
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _armor(kind, buf.ptr, buf.len, outPtr, outLen);
      if (code != 0) {
        throw _failure(code);
      }
      return _take(outPtr.value, outLen.value);
    });
  }

  /// The engine's last error on this thread.
  ScommOpenPgpException _failure(int code) {
    final key = _readText(_lastErrorKey);
    return ScommOpenPgpException(
      code,
      _readText(_lastError),
      keyFingerprint: key.isEmpty ? null : key,
    );
  }

  String _readText(_LastErrorD read) {
    return using((arena) {
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      read(outPtr, outLen);
      return utf8.decode(_take(outPtr.value, outLen.value));
    });
  }

  Uint8List sha256(List<int> data) {
    return using((arena) {
      final input = _copy(arena, data);
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final rc = _sha256(input.ptr, input.len, outPtr, outLen);
      if (rc != 0) {
        throw _failure(rc);
      }
      return _take(outPtr.value, outLen.value);
    });
  }

  late final _DetailsVerifyD? _detailsVerify =
      _lib.providesSymbol('scomm_openpgp_verify_detached_with_details_v1')
      ? _lib.lookupFunction<_DetailsVerifyN, _DetailsVerifyD>(
          'scomm_openpgp_verify_detached_with_details_v1',
        )
      : null;

  late final _DetailsInspectD? _detailsInspect =
      _lib.providesSymbol('scomm_openpgp_inspect_public_envelope_v1')
      ? _lib.lookupFunction<_DetailsInspectN, _DetailsInspectD>(
          'scomm_openpgp_inspect_public_envelope_v1',
        )
      : null;

  /// Optional versioned native metadata. A malformed diagnostic cannot
  /// change the independently decoded operation result.
  Map<String, Object?>? _takeSecurityEvidence(
    ffi.Pointer<ffi.Uint8> pointer,
    int length,
  ) {
    if (pointer == ffi.nullptr) return null;
    try {
      if (length <= 0 || length > 16 * 1024) return null;
      final parsed = jsonDecode(utf8.decode(pointer.asTypedList(length)));
      if (parsed is! Map<String, Object?> || parsed['version'] != 1)
        return null;
      return parsed;
    } on FormatException {
      return null;
    } finally {
      _bufferFree(pointer, length);
    }
  }

  /// Inspects a complete small artifact without using a key or decrypting.
  /// A null result means this engine has no compatible metadata support.
  Map<String, Object?>? inspectPublicEnvelope(
    List<int> envelope, {
    bool detachedSignature = false,
  }) {
    final inspect = _detailsInspect;
    if (inspect == null || envelope.isEmpty || envelope.length > 256 * 1024) {
      return null;
    }
    return using((arena) {
      final input = _copy(arena, envelope);
      final out = arena<ffi.Pointer<ffi.Uint8>>();
      final length = arena<ffi.Size>();
      final status = inspect(
        input.ptr,
        input.len,
        detachedSignature ? 2 : 1,
        1,
        out,
        length,
      );
      final details = _takeSecurityEvidence(out.value, length.value);
      return status == 0 ? details : null;
    });
  }

  ({OpenPgpSignatureVerdict verdict, Map<String, Object?>? evidence})
  verifyWithDetails({
    required List<int> data,
    required List<int> signature,
    required List<int> publicKey,
  }) {
    final verify = _detailsVerify;
    if (verify == null) {
      return (
        verdict: verifyDetachedVerdict(
          data: data,
          signature: signature,
          publicKey: publicKey,
        ),
        evidence: null,
      );
    }
    return using((arena) {
      final body = _copy(arena, data);
      final sig = _copy(arena, signature);
      final key = _copy(arena, publicKey);

      final verdict = arena<ffi.Pointer<ffi.Uint8>>();
      final verdictLength = arena<ffi.Size>();
      final evidence = arena<ffi.Pointer<ffi.Uint8>>();
      final evidenceLength = arena<ffi.Size>();
      final code = verify(
        body.ptr,
        body.len,
        sig.ptr,
        sig.len,
        key.ptr,
        key.len,

        verdict,
        verdictLength,
        evidence,
        evidenceLength,
      );
      final details = _takeSecurityEvidence(
        evidence.value,
        evidenceLength.value,
      );
      final bytes = _take(verdict.value, verdictLength.value);
      if (code != 0) throw _failure(code);
      return (
        verdict: OpenPgpSignatureVerdict.fromJson(
          jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>,
        ),
        evidence: details,
      );
    });
  }

  /// The engine's buffer as a Dart list, then freed. Copied once and never
  /// wrapped: a list backed by native memory is freed with the isolate that
  /// made it, so it cannot be returned from `Isolate.run`.
  Uint8List _take(ffi.Pointer<ffi.Uint8> ptr, int len) {
    if (ptr == ffi.nullptr || len == 0) return Uint8List(0);
    final bytes = Uint8List.fromList(ptr.asTypedList(len));
    _bufferFree(ptr, len);
    return bytes;
  }

  static ({ffi.Pointer<ffi.Uint8> ptr, int len}) _copy(
    ffi.Allocator arena,
    List<int> bytes,
  ) {
    if (bytes.isEmpty) {
      return (ptr: ffi.nullptr, len: 0);
    }
    final ptr = arena<ffi.Uint8>(bytes.length);
    ptr.asTypedList(bytes.length).setAll(0, bytes);
    return (ptr: ptr, len: bytes.length);
  }

  static Uint8List _encodeRecipients(List<List<int>> keys) {
    var total = 4;
    for (final k in keys) {
      total += 4 + k.length;
    }
    final out = ByteData(total);
    var o = 0;
    out.setUint32(o, keys.length, Endian.big);
    o += 4;
    for (final k in keys) {
      out.setUint32(o, k.length, Endian.big);
      o += 4;
      out.buffer.asUint8List().setRange(o, o + k.length, k);
      o += k.length;
    }
    return out.buffer.asUint8List();
  }

  /// The one place the native library is opened; ScommSmime and the
  /// primitives use this instance. SCOMM_OPENPGP_LIB is still honoured when
  /// SCOMM_CRYPTO_LIB is unset.
  static ffi.DynamicLibrary _open() {
    for (final name in const ['SCOMM_CRYPTO_LIB', 'SCOMM_OPENPGP_LIB']) {
      final override = Platform.environment[name];
      if (override != null && override.isNotEmpty) {
        return ffi.DynamicLibrary.open(override);
      }
    }
    if (Platform.isWindows) {
      return ffi.DynamicLibrary.open('scomm_crypto.dll');
    }
    if (Platform.isLinux) {
      return ffi.DynamicLibrary.open('libscomm_crypto.so');
    }
    if (Platform.isIOS) {
      return ffi.DynamicLibrary.open(
        'libscomm_crypto.framework/libscomm_crypto',
      );
    }
    if (Platform.isMacOS) {
      return ffi.DynamicLibrary.open('libscomm_crypto.dylib');
    }
    if (Platform.isAndroid) {
      return ffi.DynamicLibrary.open('libscomm_crypto.so');
    }
    throw UnsupportedError(
      'scomm_crypto has no bundled library for ${Platform.operatingSystem}',
    );
  }
}
