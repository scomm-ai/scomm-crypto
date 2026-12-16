import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'types.dart';

typedef _DetailsDecryptN = ffi.Int32 Function(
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
typedef _DetailsDecryptD = int Function(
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
typedef _DecryptSplitN = ffi.Int32 Function(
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
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _DecryptSplitD = int Function(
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
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _ExportSecretN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _ExportSecretD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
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
typedef _GenerateN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Int32,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _GenerateD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _GenerateValidityN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Int32,
  ffi.Uint32,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _GenerateValidityD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _GenerateCapsN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Int32,
  ffi.Uint32,
  ffi.Uint32,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _GenerateCapsD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  int,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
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
typedef _DecryptN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _DecryptD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _SignN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Int32,
  ffi.Int32,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _SignD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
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
typedef _TestPassN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
);
typedef _TestPassD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
);
typedef _SignPopN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _SignPopD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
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

typedef _PopSignRawN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _PopSignRawD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _PopEcdhSharedN = _PopSignRawN;
typedef _PopEcdhSharedD = _PopSignRawD;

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
        _inspect = _lib.lookupFunction<_InspectN, _InspectD>(
          'scomm_openpgp_inspect',
        ),
        _generate = _lib.lookupFunction<_GenerateN, _GenerateD>(
          'scomm_openpgp_generate',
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
        _decrypt = _lib.lookupFunction<_DecryptN, _DecryptD>(
          'scomm_openpgp_decrypt',
        ),
        _sign = _lib.lookupFunction<_SignN, _SignD>('scomm_openpgp_sign'),
        _verify = _lib.lookupFunction<_VerifyN, _VerifyD>(
          'scomm_openpgp_verify',
        ),
        _testPass = _lib.lookupFunction<_TestPassN, _TestPassD>(
          'scomm_openpgp_test_passphrase',
        ),
        _signPop = _lookupSignPop(_lib),
        _sha256 = _lib.lookupFunction<_Sha256N, _Sha256D>('scomm_prims_sha256');

  static ScommOpenPgp? _instance;

  static ScommOpenPgp get instance => _instance ??= ScommOpenPgp._(_open());

  /// The loaded `libscomm_crypto` handle. Other packages bind leaf symbols
  /// with `@Native` against this library; they do not open a second one.
  ffi.DynamicLibrary get library => _lib;

  final ffi.DynamicLibrary _lib;
  final int Function(
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  ) _sha256;
  final int Function() _abiVersion;
  final _LastErrorD _opensslVersion;
  final void Function(ffi.Pointer<ffi.Uint8>, int) _bufferFree;
  final int Function(
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  ) _lastError;
  final int Function(
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  ) _inspect;
  final int Function(
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Uint8>,
    int,
    int,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  ) _generate;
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
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  ) _decrypt;
  final int Function(
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Uint8>,
    int,
    int,
    int,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  ) _sign;
  final int Function(
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Uint8>,
    int,
    ffi.Pointer<ffi.Int32>,
  ) _verify;
  final int Function(ffi.Pointer<ffi.Uint8>, int, ffi.Pointer<ffi.Uint8>, int)
      _testPass;
  final _SignPopD? _signPop;

  /// Published desktop libraries predate this export. Mailbox hashing must
  /// still load when proof-of-possession signing is absent.
  static _SignPopD? _lookupSignPop(ffi.DynamicLibrary lib) {
    if (!lib.providesSymbol('scomm_openpgp_sign_pop')) return null;
    return lib.lookupFunction<_SignPopN, _SignPopD>('scomm_openpgp_sign_pop');
  }

  int get abiVersion => _abiVersion();

  /// NIST P-256/P-384/P-521 generation in both v4 and v6.
  bool get supportsNistCurves => abiVersion >= 7;

  /// Directory proofs for NIST keys: [popSignRaw] and [popEcdhShared].
  bool get supportsNistPop => abiVersion >= 8;

  /// [generateKey] with `sign` or `encrypt` false (ABI 10).
  bool get supportsCapabilityGeneration => abiVersion >= 10;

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

  /// ABI 6. Looked up on first use, so older native libraries still
  /// load; passing [generateKey]'s `validityYears` to one throws.
  late final _GenerateValidityD _generateWithValidity = _lib
      .lookupFunction<_GenerateValidityN, _GenerateValidityD>(
    'scomm_openpgp_generate_with_validity',
  );

  /// ABI 10. Looked up only when [generateKey] is asked for one
  /// capability, so older native libraries still load.
  late final _GenerateCapsD _generateWithCapabilities =
      _lib.lookupFunction<_GenerateCapsN, _GenerateCapsD>(
    'scomm_openpgp_generate_with_capabilities',
  );

  /// [validityYears] (1 to 10) sets how long the key or its certificates
  /// stay valid from now. Null keeps the native default.
  GeneratedOpenPgpKey generateKey({
    required String userid,
    String passphrase = '',
    int? validityYears,
    OpenPgpKeyProfile profile = OpenPgpKeyProfile.classicalCv25519,
    bool sign = true,
    bool encrypt = true,
  }) {
    if (!sign && !encrypt) {
      throw ArgumentError('Choose signing, encryption, or both.');
    }
    final capabilities = (sign ? 1 : 0) | (encrypt ? 2 : 0);
    if (capabilities != 3 && !supportsCapabilityGeneration) {
      throw UnsupportedError(
          'One-capability generation requires OpenPGP ABI 10');
    }
    if (profile == OpenPgpKeyProfile.rfc9980MlDsa87 &&
        !supportsCapabilityGeneration) {
      throw UnsupportedError('The High PQC profile requires OpenPGP ABI 10');
    }
    if (profile.wire >= 3 && !supportsNistCurves) {
      throw UnsupportedError('NIST curve generation requires OpenPGP ABI 7');
    }
    return using((arena) {
      final user = _copy(arena, utf8.encode(userid));
      final pass = _copy(arena, utf8.encode(passphrase));
      final pubPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final pubLen = arena<ffi.Size>();
      final secPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final secLen = arena<ffi.Size>();
      final jsonPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final jsonLen = arena<ffi.Size>();
      final code = capabilities != 3
          ? _generateWithCapabilities(
              user.ptr,
              user.len,
              pass.ptr,
              pass.len,
              profile.wire,
              validityYears ?? 0,
              capabilities,
              pubPtr,
              pubLen,
              secPtr,
              secLen,
              jsonPtr,
              jsonLen,
            )
          : validityYears == null
              ? _generate(
                  user.ptr,
                  user.len,
                  pass.ptr,
                  pass.len,
                  profile.wire,
                  pubPtr,
                  pubLen,
                  secPtr,
                  secLen,
                  jsonPtr,
                  jsonLen,
                )
              : _generateWithValidity(
                  user.ptr,
                  user.len,
                  pass.ptr,
                  pass.len,
                  profile.wire,
                  validityYears,
                  pubPtr,
                  pubLen,
                  secPtr,
                  secLen,
                  jsonPtr,
                  jsonLen,
                );
      if (code != 0) {
        throw ScommOpenPgpException(code, _readLastError());
      }
      final public = _take(pubPtr.value, pubLen.value);
      final secret = _take(secPtr.value, secLen.value);
      final infoJson = utf8.decode(_take(jsonPtr.value, jsonLen.value));
      return GeneratedOpenPgpKey(
        public: public,
        secret: secret,
        info: OpenPgpKeyInspect.fromJson(
          jsonDecode(infoJson) as Map<String, dynamic>,
        ),
      );
    });
  }

  Uint8List exportPublicKey(List<int> secretOrPublic) {
    return Uint8List.fromList(_call1(secretOrPublic, _exportPublic));
  }

  String armorPublicKey(List<int> binary) {
    return utf8.decode(_callArmor(0, binary));
  }

  String armorSecretKey(List<int> binary) {
    return utf8.decode(_callArmor(1, binary));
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
        throw ScommOpenPgpException(code, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
    });
  }

  Uint8List decrypt({
    required List<int> ciphertext,
    required List<int> privateKey,
    String passphrase = '',
  }) {
    return using((arena) {
      final ct = _copy(arena, ciphertext);
      final sk = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _decrypt(
        ct.ptr,
        ct.len,
        sk.ptr,
        sk.len,
        pass.ptr,
        pass.len,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw ScommOpenPgpException(code, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
    });
  }

  Uint8List signDetached({
    required List<int> data,
    required List<int> privateKey,
    String passphrase = '',
    bool armored = false,
  }) {
    return using((arena) {
      final d = _copy(arena, data);
      final sk = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _sign(
        d.ptr,
        d.len,
        sk.ptr,
        sk.len,
        pass.ptr,
        pass.len,
        armored ? 1 : 0,
        1,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw ScommOpenPgpException(code, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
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
        throw ScommOpenPgpException(code, _readLastError());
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
        throw ScommOpenPgpException(code, _readLastError());
      }
      return OpenPgpSignatureVerdict.fromJson(
        jsonDecode(utf8.decode(_take(outPtr.value, outLen.value)))
            as Map<String, dynamic>,
      );
    });
  }

  void testPassphrase({
    required List<int> privateKey,
    String passphrase = '',
  }) {
    using((arena) {
      final sk = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final code = _testPass(sk.ptr, sk.len, pass.ptr, pass.len);
      if (code != 0) {
        throw ScommOpenPgpException(code, _readLastError());
      }
    });
  }

  /// 32-byte Ed25519 seed or X25519 secret from an unlocked OpenPGP key.
  Uint8List exportCurveSecret({
    required List<int> privateKey,
    String passphrase = '',
    required bool signing,
  }) {
    final fn = _lib.lookupFunction<
        ffi.Int32 Function(
          ffi.Pointer<ffi.Uint8>,
          ffi.Size,
          ffi.Pointer<ffi.Uint8>,
          ffi.Size,
          ffi.Int32,
          ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
          ffi.Pointer<ffi.Size>,
        ),
        int Function(
          ffi.Pointer<ffi.Uint8>,
          int,
          ffi.Pointer<ffi.Uint8>,
          int,
          int,
          ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
          ffi.Pointer<ffi.Size>,
        )>('scomm_openpgp_export_curve_secret');
    return using((arena) {
      final sk = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final out = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = fn(
        sk.ptr,
        sk.len,
        pass.ptr,
        pass.len,
        signing ? 1 : 0,
        out,
        outLen,
      );
      if (code != 0) {
        throw ScommOpenPgpException(code, _readLastError());
      }
      return Uint8List.fromList(_take(out.value, outLen.value));
    });
  }

  /// Detached OpenPGP signature with a critical notation. Proof of possession.
  Uint8List signPop({
    required List<int> data,
    required List<int> privateKey,
    String passphrase = '',
    String notation = 'scomm-pop@scomm.ai',
  }) {
    final signPop = _signPop;
    if (signPop == null) {
      throw ScommOpenPgpException(
        0,
        'scomm_openpgp_sign_pop is not in the loaded library',
      );
    }
    return using((arena) {
      final d = _copy(arena, data);
      final sk = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final note = _copy(arena, utf8.encode(notation));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = signPop(
        d.ptr,
        d.len,
        sk.ptr,
        sk.len,
        pass.ptr,
        pass.len,
        note.ptr,
        note.len,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw ScommOpenPgpException(code, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
    });
  }

  /// Raw ECDSA proof (DER) with the NIST key named by [algorithm]
  /// (`openpgp-ecdsa-p256|p384|p521`), for the directory's signing check.
  /// Needs ABI 8 ([supportsNistPop]).
  Uint8List popSignRaw({
    required List<int> data,
    required List<int> privateKey,
    String passphrase = '',
    required String algorithm,
  }) {
    _requireNistPop('scomm_openpgp_pop_sign_raw');
    final fn = _lib.lookupFunction<_PopSignRawN, _PopSignRawD>(
      'scomm_openpgp_pop_sign_raw',
    );
    return using((arena) {
      final d = _copy(arena, data);
      final sk = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final alg = _copy(arena, utf8.encode(algorithm));
      final out = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = fn(d.ptr, d.len, sk.ptr, sk.len, pass.ptr, pass.len, alg.ptr,
          alg.len, out, outLen);
      if (code != 0) throw ScommOpenPgpException(code, _readLastError());
      return Uint8List.fromList(_take(out.value, outLen.value));
    });
  }

  /// Raw ECDH secret between the NIST subkey named by [algorithm]
  /// (`openpgp-ecdh-p256|p384|p521`) and [peerSpki] (DER), for the
  /// directory's decrypt challenge. Needs ABI 8 ([supportsNistPop]).
  Uint8List popEcdhShared({
    required List<int> privateKey,
    String passphrase = '',
    required String algorithm,
    required List<int> peerSpki,
  }) {
    _requireNistPop('scomm_openpgp_pop_ecdh_shared');
    final fn = _lib.lookupFunction<_PopEcdhSharedN, _PopEcdhSharedD>(
      'scomm_openpgp_pop_ecdh_shared',
    );
    return using((arena) {
      final sk = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final alg = _copy(arena, utf8.encode(algorithm));
      final peer = _copy(arena, peerSpki);
      final out = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = fn(sk.ptr, sk.len, pass.ptr, pass.len, alg.ptr, alg.len,
          peer.ptr, peer.len, out, outLen);
      if (code != 0) throw ScommOpenPgpException(code, _readLastError());
      return Uint8List.fromList(_take(out.value, outLen.value));
    });
  }

  /// Throws unless this library has the NIST proofs (ABI 8).
  void _requireNistPop(String symbol) {
    if (!supportsNistPop || !_lib.providesSymbol(symbol)) {
      throw ScommOpenPgpException(0, '$symbol is not in the loaded library');
    }
  }

  List<int> _call1(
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
        throw ScommOpenPgpException(code, _readLastError());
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
        throw ScommOpenPgpException(code, _readLastError());
      }
      return _take(outPtr.value, outLen.value);
    });
  }

  String _readLastError() {
    return using((arena) {
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      _lastError(outPtr, outLen);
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
        throw ScommOpenPgpException(rc, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
    });
  }

  late final _DetailsDecryptD? _detailsDecrypt =
      _lib.providesSymbol('scomm_openpgp_decrypt_with_details_v1')
      ? _lib.lookupFunction<_DetailsDecryptN, _DetailsDecryptD>(
          'scomm_openpgp_decrypt_with_details_v1',
        )
      : null;

  late final _DecryptSplitD? _decryptSplit =
      _lib.providesSymbol('scomm_openpgp_decrypt_split_v1')
      ? _lib.lookupFunction<_DecryptSplitN, _DecryptSplitD>(
          'scomm_openpgp_decrypt_split_v1',
        )
      : null;

  late final _ExportSecretD? _exportSecret =
      _lib.providesSymbol('scomm_openpgp_export_secret_v1')
      ? _lib.lookupFunction<_ExportSecretN, _ExportSecretD>(
          'scomm_openpgp_export_secret_v1',
        )
      : null;

  /// Decrypts [ciphertext] and returns its signature packets as one
  /// detached signature over the plaintext (empty when unsigned), for the
  /// detached verifier, and the same [evidence] as [decryptWithDetails].
  /// Throws [StateError] on an engine older than ABI 9.
  ({
    Uint8List plaintext,
    Uint8List signature,
    Map<String, Object?>? evidence,
  })
  decryptSplit({
    required List<int> ciphertext,
    required List<int> privateKey,
    String passphrase = '',
  }) {
    final open = _decryptSplit;
    if (open == null) {
      throw StateError('scomm_openpgp_decrypt_split_v1 needs OpenPGP ABI 9');
    }
    return using((arena) {
      final ct = _copy(arena, ciphertext);
      final key = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final plaintext = arena<ffi.Pointer<ffi.Uint8>>();
      final plaintextLength = arena<ffi.Size>();
      final signature = arena<ffi.Pointer<ffi.Uint8>>();
      final signatureLength = arena<ffi.Size>();
      final evidence = arena<ffi.Pointer<ffi.Uint8>>();
      final evidenceLength = arena<ffi.Size>();
      final code = open(
        ct.ptr,
        ct.len,
        key.ptr,
        key.len,
        pass.ptr,
        pass.len,
        plaintext,
        plaintextLength,
        signature,
        signatureLength,
        evidence,
        evidenceLength,
      );
      final details = _takeSecurityEvidence(
        evidence.value,
        evidenceLength.value,
      );
      final bytes = _take(plaintext.value, plaintextLength.value);
      final sig = _take(signature.value, signatureLength.value);
      if (code != 0) throw ScommOpenPgpException(code, _readLastError());
      return (
        plaintext: Uint8List.fromList(bytes),
        signature: Uint8List.fromList(sig),
        evidence: details,
      );
    });
  }

  /// [privateKey] as an ASCII-armored transferable secret key, every
  /// secret protected with [exportPassword] (non-empty). [passphrase]
  /// unlocks a protected stored key. Throws [StateError] on an engine
  /// older than ABI 9.
  Uint8List exportSecret({
    required List<int> privateKey,
    required String exportPassword,
    String passphrase = '',
  }) {
    final export = _exportSecret;
    if (export == null) {
      throw StateError('scomm_openpgp_export_secret_v1 needs OpenPGP ABI 9');
    }
    return using((arena) {
      final key = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final password = _copy(arena, utf8.encode(exportPassword));
      final out = arena<ffi.Pointer<ffi.Uint8>>();
      final outLength = arena<ffi.Size>();
      final code = export(
        key.ptr,
        key.len,
        pass.ptr,
        pass.len,
        password.ptr,
        password.len,
        out,
        outLength,
      );
      final bytes = _take(out.value, outLength.value);
      if (code != 0) throw ScommOpenPgpException(code, _readLastError());
      return Uint8List.fromList(bytes);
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
      if (code != 0) throw ScommOpenPgpException(code, _readLastError());
      return (
        verdict: OpenPgpSignatureVerdict.fromJson(
          jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>,
        ),
        evidence: details,
      );
    });
  }

  ({Uint8List result, Map<String, Object?>? evidence}) decryptWithDetails({
    required List<int> ciphertext,
    required List<int> privateKey,
    String passphrase = '',
  }) {
    final open = _detailsDecrypt;
    if (open == null) {
      return (
        result: decrypt(
          ciphertext: ciphertext,
          privateKey: privateKey,
          passphrase: passphrase,
        ),
        evidence: null,
      );
    }
    return using((arena) {
      final ct = _copy(arena, ciphertext);
      final key = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final plaintext = arena<ffi.Pointer<ffi.Uint8>>();
      final plaintextLength = arena<ffi.Size>();

      final evidence = arena<ffi.Pointer<ffi.Uint8>>();
      final evidenceLength = arena<ffi.Size>();
      final code = open(
        ct.ptr,
        ct.len,
        key.ptr,
        key.len,
        pass.ptr,
        pass.len,
        plaintext,
        plaintextLength,

        evidence,
        evidenceLength,
      );
      final details = _takeSecurityEvidence(
        evidence.value,
        evidenceLength.value,
      );
      final bytes = _take(plaintext.value, plaintextLength.value);

      if (code != 0) throw ScommOpenPgpException(code, _readLastError());

      return (result: Uint8List.fromList(bytes), evidence: details);
    });
  }

  List<int> _take(ffi.Pointer<ffi.Uint8> ptr, int len) {
    if (ptr == ffi.nullptr || len == 0) return const [];
    final bytes = ptr.asTypedList(len).toList(growable: false);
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
