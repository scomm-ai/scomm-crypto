import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';
import 'package:scomm_crypto/scomm_openpgp.dart';

import 'types.dart';

/// Lowest native ABI with the verdict, detached signing, certificate info,
/// trust roots, ML-DSA migration and decrypt-with-format symbols.
const int scommSmimeAbiTrust = 3;

/// Lowest native ABI with the post-quantum-only key profiles
/// ([SmimeKeyProfile.pqcEncryption], [SmimeKeyProfile.pqcSigning]) and
/// [ScommSmime.removeEntries].
const int scommSmimeAbiPqcOnly = 4;

/// [ScommSmime.generateKey] with `sign` or `encrypt` false.
const int scommSmimeAbiCapabilities = 24;

/// Lowest native ABI with [ScommSmime.importFiles].
const int scommSmimeAbiImport = 6;

/// Lowest native ABI with [ScommSmime.createCsr].
const int scommSmimeAbiCsr = 7;

/// ABI with the directory proofs for ECDSA, RSA PKCS#1 and NIST ECDH keys.
const int scommSmimeAbiPop = 9;

/// ABI 10: [ScommSmime.reissueSelfSigned] and the verdict's
/// `encryption_cert_pem`.
const int scommSmimeAbiD1 = 10;

/// ABI 11: [ScommSmime.setOrgAnchors] and [SmimeChain.trustedOrgAnchor].
const int scommSmimeAbiOrgAnchors = 11;

/// ABI 12: [ScommSmime.verifyWithDetails] `at`, [ScommSmime.addIntermediates],
/// the verdict's `certificateExpiredNow` and `caCertsPem`, [ScommSmime.createCsr]
/// `keyType` and the certificate's `policyOids`.
const int scommSmimeAbiPhaseC = 12;

/// ABI 13: revocation in the verdict and certificate check,
/// [ScommSmime.addRevocation], [ScommSmime.ocspRequest] and the
/// certificate's `ocspUrls`/`crlUrls`.
const int scommSmimeAbiRevocation = 13;

/// ABI 15: [ScommSmime.splitAttached] for opaque-signed mail; standard
/// recipients get AES-256-CBC EnvelopedData.
const int scommSmimeAbiOpaqueSigned = 15;

/// ABI 16: `smime-hybrid-mldsa65` signs with a classical and an ML-DSA-65
/// SignerInfo; the verdict's `pqSignerCertPem` (audit S3).
const int scommSmimeAbiHybridSignature = 16;

/// ABI 17: the verdict's `chainDetail`, `signingTime` and
/// `smimeCapabilities`; the decrypt result's `caCertsPem` and its evidence's
/// content cipher and recipients; the certificate's `caIssuerUrls`;
/// [ScommSmime.signatureDigestOid]; [ScommSmime.encrypt] `contentCipher` and
/// `rsaPkcs1V15`.
const int scommSmimeAbiCertificateDetails = 17;

/// ABI 18: keys in the Windows certificate store
/// ([ScommSmime.windowsStoreList], [ScommSmime.windowsStoreSign],
/// [ScommSmime.windowsStoreDecrypt]) and [ScommSmime.recipients].
const int scommSmimeAbiWindowsStore = 18;

/// ABI 19: keys in the macOS Keychain ([ScommSmime.keychainList],
/// [ScommSmime.keychainSign], [ScommSmime.keychainDecrypt]).
const int scommSmimeAbiMacKeychain = 19;

/// ABI 20: the Keychain calls also answer on iOS (token identities and
/// identities device management gave the app). On iOS the store argument
/// is empty; tests pass `group:<access group>`.
const int scommSmimeAbiAppleKeychain = 20;

/// ABI 21: keys on PKCS #11 tokens on Linux ([ScommSmime.pkcs11List],
/// [ScommSmime.pkcs11Sign], [ScommSmime.pkcs11Decrypt],
/// [ScommSmime.pkcs11Login], [ScommSmime.pkcs11Logout]).
const int scommSmimeAbiPkcs11 = 21;

/// ABI 22: external keys answered in passes (Android KeyChain;
/// [ScommSmime.extkeySign], [ScommSmime.extkeyDecrypt]).
const int scommSmimeAbiExternalKeys = 22;

/// ABI 23: device-key hardening (secMail10 openspec
/// `refactor-device-key-stores`): a PIN per PKCS #11 operation, binary
/// external-key answers with the plaintext in its own buffer, and recipient
/// certificates from the OS stores ([ScommSmime.osPublicCertificates]).
const int scommSmimeAbiDeviceKeys = 23;

/// [ScommSmimeException.code] (ABI 18): a silent call needs the user (PIN,
/// smart card, consent).
const int scommSmimeAuthorizationRequired = 14;

/// [ScommSmimeException.code] (ABI 18): the user cancelled the key prompt.
const int scommSmimeUserCancelled = 15;

/// [ScommSmimeException.code] (ABI 18): the certificate or its key is not
/// there now (removed, card out).
const int scommSmimeKeyUnavailable = 16;

/// [ScommSmimeException.code] (ABI 18): the key's policy refused.
const int scommSmimeAccessDenied = 17;

/// [ScommSmimeException.code]: no candidate key opened the message.
const int scommSmimeWrongPrivateKey = 10;

/// Signing algorithm name for the ABI 16 hybrid pair.
const String scommSmimeHybridMldsa65 = 'smime-hybrid-mldsa65';

/// RSA sizes [ScommSmime.createCsr] accepts.
const List<int> scommSmimeCsrKeyBits = [2048, 3072];

/// Key types [ScommSmime.createCsr] accepts as `keyType` (ABI 12).
const List<String> scommSmimeCsrKeyTypes = [
  'rsa-2048',
  'rsa-3072',
  'p256',
  'p384',
];

/// [ScommSmimeException.code] for an import file that needs a password.
const int scommSmimePasswordRequired = 12;

/// [ScommSmimeException.code] for a password that did not open the file.
const int scommSmimeWrongPassword = 13;

typedef _JsonOutN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _JsonOutD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _LogoutN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
);
typedef _LogoutD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
);
typedef _ExtSignN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Int64,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _ExtSignD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _ExtDecryptN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _ExtDecryptD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _ExtDescribeN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _ExtDescribeD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _LoginN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Int32,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _LoginD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _PinTwoOutN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Int32,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _PinTwoOutD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _ExtDecrypt2N = ffi.Int32 Function(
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
typedef _ExtDecrypt2D = int Function(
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
typedef _StoreChangedN = ffi.Int32 Function(ffi.Pointer<ffi.Uint8>, ffi.Size);
typedef _StoreChangedD = int Function(ffi.Pointer<ffi.Uint8>, int);
typedef _TwoOutN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _TwoOutD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);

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
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _DetailsVerifyAtN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Int64,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _DetailsVerifyAtD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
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
typedef _VerifyDetachedN = ffi.Int32 Function(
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
typedef _VerifyDetachedD = int Function(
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
typedef _SetRootsN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Size>,
);
typedef _SetRootsD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Size>,
);
typedef _AddRevocationN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Int32,
  ffi.Pointer<ffi.Size>,
);
typedef _AddRevocationD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  ffi.Pointer<ffi.Size>,
);
typedef _CheckCertN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Int32,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _CheckCertD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _TwoInN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _TwoInD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _DecryptExN = ffi.Int32 Function(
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
typedef _DecryptExD = int Function(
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
typedef _SplitN = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _SplitD = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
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
typedef _ReadyN = ffi.Int32 Function();
typedef _ReadyD = int Function();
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
typedef _EncryptV2N = ffi.Int32 Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Int32,
  ffi.Pointer<ffi.Uint8>,
  ffi.Size,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _EncryptV2D = int Function(
  ffi.Pointer<ffi.Uint8>,
  int,
  ffi.Pointer<ffi.Uint8>,
  int,
  int,
  ffi.Pointer<ffi.Uint8>,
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
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);
typedef _SignAlgN = ffi.Int32 Function(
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
typedef _SignAlgD = int Function(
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
typedef _PopHybridN = ffi.Int32 Function(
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
typedef _PopHybridD = int Function(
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

typedef _PopSignRawN = ffi.Int32 Function(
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
  ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
  ffi.Pointer<ffi.Size>,
);

/// Bytes-in / bytes-out S/MIME. The CMS engine does not appear in this API.
class ScommSmime {
  ScommSmime._(this._lib)
      : _abiVersion = _lib.lookupFunction<_AbiVersionN, _AbiVersionD>(
          'scomm_smime_abi_version',
        ),
        _bufferFree = _lib.lookupFunction<_BufferFreeN, _BufferFreeD>(
          'scomm_smime_buffer_free',
        ),
        _lastError = _lib.lookupFunction<_LastErrorN, _LastErrorD>(
          'scomm_smime_last_error',
        ),
        _inspect = _lib.lookupFunction<_InspectN, _InspectD>(
          'scomm_smime_inspect',
        ),
        _generate = _lib.lookupFunction<_GenerateN, _GenerateD>(
          'scomm_smime_generate',
        ),
        _pqcReady = _lib.lookupFunction<_ReadyN, _ReadyD>(
          'scomm_smime_pqc_ready',
        ),
        _exportPublic = _lib.lookupFunction<_InspectN, _InspectD>(
          'scomm_smime_export_public',
        ),
        _encrypt = _lib.lookupFunction<_EncryptN, _EncryptD>(
          'scomm_smime_encrypt',
        ),
        _decrypt = _lib.lookupFunction<_DecryptN, _DecryptD>(
          'scomm_smime_decrypt',
        ),
        _sign = _lib.lookupFunction<_SignAlgN, _SignAlgD>('scomm_smime_sign'),
        _verify = _lib.lookupFunction<_VerifyN, _VerifyD>('scomm_smime_verify'),
        _inspectMessage = _lib.lookupFunction<_InspectN, _InspectD>(
          'scomm_smime_inspect_message',
        ),
        _testPass = _lib.lookupFunction<_TestPassN, _TestPassD>(
          'scomm_smime_test_passphrase',
        ),
        _popSign = _lib.lookupFunction<_SignN, _SignD>(
          'scomm_smime_pop_sign_mldsa',
        ),
        _popHybrid = _lib.lookupFunction<_PopHybridN, _PopHybridD>(
          'scomm_smime_pop_hybrid_shared',
        ),
        _popSignClassical = _lib.lookupFunction<_SignN, _SignD>(
          'scomm_smime_pop_sign_classical',
        ),
        _popRsaDecrypt = _lib.lookupFunction<_SignN, _SignD>(
          'scomm_smime_pop_rsa_decrypt_v2',
        );

  static ScommSmime? _instance;

  static ScommSmime get instance => _instance ??= ScommSmime._(_open());

  final ffi.DynamicLibrary _lib;
  final int Function() _abiVersion;
  final void Function(ffi.Pointer<ffi.Uint8>, int) _bufferFree;
  final _LastErrorD _lastError;
  final _InspectD _inspect;
  final _GenerateD _generate;
  final int Function() _pqcReady;
  final _InspectD _exportPublic;
  final _EncryptD _encrypt;
  final _DecryptD _decrypt;
  final _SignAlgD _sign;
  final _VerifyD _verify;
  final _InspectD _inspectMessage;
  final _TestPassD _testPass;
  final _SignD _popSign;
  final _PopHybridD _popHybrid;
  final _SignD _popSignClassical;
  final _SignD _popRsaDecrypt;

  int get abiVersion => _abiVersion();

  bool get supportsNistCurves => abiVersion >= 8;

  /// Signs with [scommSmimeHybridMldsa65] and reports the post-quantum
  /// signer in the verdict (ABI 16, audit S3).
  bool get supportsHybridSignature =>
      abiVersion >= scommSmimeAbiHybridSignature;

  // ABI 3 symbols are looked up on first use, so the older calls keep
  // working against an ABI 2 library until the native rev is bumped.
  late final _VerifyDetachedD _verifyDetached =
      _lib.lookupFunction<_VerifyDetachedN, _VerifyDetachedD>(
    'scomm_smime_verify_detached',
  );
  late final _SignAlgD _signDetached =
      _lib.lookupFunction<_SignAlgN, _SignAlgD>('scomm_smime_sign_detached');
  late final _InspectD _certInfo = _lib.lookupFunction<_InspectN, _InspectD>(
    'scomm_smime_cert_info',
  );
  late final _SetRootsD _setTrustRoots = _lib
      .lookupFunction<_SetRootsN, _SetRootsD>('scomm_smime_set_trust_roots');
  late final _CheckCertD _checkCertificate =
      _lib.lookupFunction<_CheckCertN, _CheckCertD>(
    'scomm_smime_check_certificate',
  );
  late final _TwoInD _addMldsaCertificates = _lib
      .lookupFunction<_TwoInN, _TwoInD>('scomm_smime_add_mldsa_certificates');
  late final _TwoInD _removeEntries = _lib.lookupFunction<_TwoInN, _TwoInD>(
    'scomm_smime_remove_entries',
  );
  late final int Function() _maxPlaintextLen =
      _lib.lookupFunction<ffi.Size Function(), int Function()>(
    'scomm_smime_max_plaintext_len',
  );

  /// Largest plaintext [encrypt] accepts. Check it before sending: anything
  /// larger is refused, and anything within it can be read back.
  int get maxPlaintextBytes {
    _requireAbi(scommSmimeAbiTrust);
    return _maxPlaintextLen();
  }

  late final _DecryptExD _decryptEx =
      _lib.lookupFunction<_DecryptExN, _DecryptExD>('scomm_smime_decrypt_ex');

  void _requireAbi(int version) {
    final have = abiVersion;
    if (have < version) {
      throw StateError(
        'scomm_smime native ABI $have is older than the $version this call needs',
      );
    }
  }

  /// Signature verdict (validity, chain, e-mail match, weak flag). Pass the
  /// bundle already held for the sender as [publicKey] (needed for legacy
  /// S0 signatures) and the From address as [sender].
  SmimeSignatureVerdict verifyDetached({
    required List<int> data,
    required List<int> signature,
    List<int>? publicKey,
    String? sender,
  }) {
    _requireAbi(scommSmimeAbiTrust);
    return using((arena) {
      final d = _copy(arena, data);
      final sig = _copy(arena, signature);
      final pk = _copy(arena, publicKey ?? const []);
      final from = _copy(arena, utf8.encode(sender ?? ''));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _verifyDetached(
        d.ptr,
        d.len,
        sig.ptr,
        sig.len,
        pk.ptr,
        pk.len,
        from.ptr,
        from.len,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return SmimeSignatureVerdict.fromJson(
        jsonDecode(utf8.decode(_take(outPtr.value, outLen.value)))
            as Map<String, dynamic>,
      );
    });
  }

  /// Detached signature; [algorithm] may also be `smime-rsa-pkcs1-sha256`.
  Uint8List signDetached({
    required List<int> data,
    required List<int> privateKey,
    required String algorithm,
    String passphrase = '',
  }) {
    _requireAbi(scommSmimeAbiTrust);
    return using((arena) {
      final d = _copy(arena, data);
      final sk = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final alg = _copy(arena, utf8.encode(algorithm));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _signDetached(
        d.ptr,
        d.len,
        sk.ptr,
        sk.len,
        pass.ptr,
        pass.len,
        alg.ptr,
        alg.len,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
    });
  }

  /// Certificate details (PEM or DER).
  SmimeCertificateInfo certInfo(List<int> certificate) {
    _requireAbi(scommSmimeAbiTrust);
    return SmimeCertificateInfo.fromJson(
      jsonDecode(utf8.decode(_call1(certificate, _certInfo)))
          as Map<String, dynamic>,
    );
  }

  /// Loads the bundled e-mail roots (PEM) once at startup; returns how many
  /// were read. Empty input clears them.
  int setTrustRoots(List<int> pem) {
    _requireAbi(scommSmimeAbiTrust);
    return using((arena) {
      final p = _copy(arena, pem);
      final count = arena<ffi.Size>();
      final code = _setTrustRoots(p.ptr, p.len, count);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return count.value;
    });
  }

  late final _SetRootsD _setOrgAnchors = _lib
      .lookupFunction<_SetRootsN, _SetRootsD>('scomm_smime_set_org_anchors_v1');

  /// Loads the organization anchors the user added: each a CA certificate
  /// (PEM) with the mail domains it may vouch for. Replaces the list whole;
  /// throws, keeping the old list, when one is not a CA certificate or has
  /// no domain. Returns how many were loaded.
  int setOrgAnchors(
    List<({String id, String certPem, List<String> scopes})> anchors,
  ) {
    _requireAbi(scommSmimeAbiOrgAnchors);
    final json = jsonEncode([
      for (final a in anchors)
        {'id': a.id, 'cert_pem': a.certPem, 'scopes': a.scopes},
    ]);
    return using((arena) {
      final p = _copy(arena, utf8.encode(json));
      final count = arena<ffi.Size>();
      final code = _setOrgAnchors(p.ptr, p.len, count);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return count.value;
    });
  }

  late final _SetRootsD _addIntermediates =
      _lib.lookupFunction<_SetRootsN, _SetRootsD>(
    'scomm_smime_add_intermediates_v1',
  );

  /// Adds CA certificates (PEM) seen in signed mail to the engine's helper
  /// cache, so a later signature that leaves its intermediates out still
  /// builds a chain (ABI 12). They are never trusted by themselves; anything
  /// that is not a CA certificate is skipped. Returns the cache's size.
  int addIntermediates(List<int> pem) {
    _requireAbi(scommSmimeAbiPhaseC);
    return using((arena) {
      final p = _copy(arena, pem);
      final count = arena<ffi.Size>();
      final code = _addIntermediates(p.ptr, p.len, count);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return count.value;
    });
  }

  late final _AddRevocationD _addRevocation =
      _lib.lookupFunction<_AddRevocationN, _AddRevocationD>(
    'scomm_smime_add_revocation_v1',
  );

  /// Adds CRLs (PEM or DER) or one OCSP response (DER) to the engine's
  /// revocation store, as imported by the user or, with [fetched], fetched
  /// online with the user's opt-in (ABI 13). The engine checks signatures
  /// and freshness when it uses them. Returns the store's size; throws on
  /// data that is neither.
  int addRevocation(List<int> data, {bool fetched = false}) {
    _requireAbi(scommSmimeAbiRevocation);
    return using((arena) {
      final p = _copy(arena, data);
      final count = arena<ffi.Size>();
      final code = _addRevocation(p.ptr, p.len, fetched ? 1 : 0, count);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return count.value;
    });
  }

  late final _TwoInD _ocspRequest = _lib.lookupFunction<_TwoInN, _TwoInD>(
    'scomm_smime_ocsp_request_v1',
  );

  /// A DER OCSP request for [certificatePem] issued by [issuerPem] (ABI 13).
  Uint8List ocspRequest({
    required List<int> certificatePem,
    required List<int> issuerPem,
  }) {
    _requireAbi(scommSmimeAbiRevocation);
    return using((arena) {
      final c = _copy(arena, certificatePem);
      final i = _copy(arena, issuerPem);
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _ocspRequest(c.ptr, c.len, i.ptr, i.len, outPtr, outLen);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
    });
  }

  /// Checks a certificate (with its chain, PEM) against the bundled roots.
  SmimeCertCheck checkCertificate({
    required List<int> certificatePem,
    required SmimeCertPurpose purpose,
    String? email,
  }) {
    _requireAbi(scommSmimeAbiTrust);
    return using((arena) {
      final c = _copy(arena, certificatePem);
      final e = _copy(arena, utf8.encode(email ?? ''));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _checkCertificate(
        c.ptr,
        c.len,
        e.ptr,
        e.len,
        purpose.wire,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return SmimeCertCheck.fromJson(
        jsonDecode(utf8.decode(_take(outPtr.value, outLen.value)))
            as Map<String, dynamic>,
      );
    });
  }

  /// ML-DSA certificate migration: the updated secret bundle, or null when
  /// nothing needed a certificate. Write it back only when non-null.
  Uint8List? addMldsaCertificates({
    required List<int> secretKey,
    required String email,
  }) {
    _requireAbi(scommSmimeAbiTrust);
    return using((arena) {
      final sk = _copy(arena, secretKey);
      final e = _copy(arena, utf8.encode(email));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _addMldsaCertificates(
        sk.ptr,
        sk.len,
        e.ptr,
        e.len,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      final out = _take(outPtr.value, outLen.value);
      return out.isEmpty ? null : Uint8List.fromList(out);
    });
  }

  late final _TwoInD _reissueSelfSigned = _lib.lookupFunction<_TwoInN, _TwoInD>(
    'scomm_smime_reissue_self_signed_v1',
  );

  /// D1 certificates for the user's own self-signed keys: the updated secret
  /// bundle, or null when every certificate is current. The key material and
  /// the old certificates (in `alias_certs`) are kept, so old mail still
  /// opens. Write it back only when non-null.
  Uint8List? reissueSelfSigned({
    required List<int> secretKey,
    required String userId,
  }) {
    _requireAbi(scommSmimeAbiD1);
    return using((arena) {
      final sk = _copy(arena, secretKey);
      final u = _copy(arena, utf8.encode(userId));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _reissueSelfSigned(
        sk.ptr,
        sk.len,
        u.ptr,
        u.len,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      final out = _take(outPtr.value, outLen.value);
      return out.isEmpty ? null : Uint8List.fromList(out);
    });
  }

  /// [secretKey] without the entries whose `spki_b64` is in [spkis]. Other
  /// entries are returned unchanged. Throws rather than leave no entry.
  Uint8List removeEntries({
    required List<int> secretKey,
    required List<String> spkis,
  }) {
    _requireAbi(scommSmimeAbiPqcOnly);
    return using((arena) {
      final sk = _copy(arena, secretKey);
      final ids = _copy(arena, utf8.encode(jsonEncode(spkis)));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _removeEntries(
        sk.ptr,
        sk.len,
        ids.ptr,
        ids.len,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
    });
  }

  late final _InspectD _createCsr = _lib.lookupFunction<_InspectN, _InspectD>(
    'scomm_smime_create_csr',
  );

  /// A PKCS#10 request for a CA-issued S/MIME certificate, with a new RSA
  /// key of [keyBits] (see [scommSmimeCsrKeyBits]) generated natively (ABI
  /// 7), or, from ABI 12, a key of [keyType] (see [scommSmimeCsrKeyTypes]),
  /// which takes precedence; EC requests ask for key agreement instead of
  /// key encipherment. [name] puts a person's name in the subject (individual validated);
  /// without it the subject names [email] only (mailbox validated). The
  /// request carries [email] as its subject alternative name, the key usages
  /// for [sign] and [encrypt], and e-mail protection; its signature is
  /// checked before it is returned. The result holds the unencrypted private
  /// key: store it at once, never log it.
  SmimeCsr createCsr({
    required String email,
    String? name,
    required int keyBits,
    String? keyType,
    required bool sign,
    required bool encrypt,
  }) {
    _requireAbi(keyType == null ? scommSmimeAbiCsr : scommSmimeAbiPhaseC);
    return using((arena) {
      final req = _copy(
        arena,
        utf8.encode(
          jsonEncode({
            'email': email,
            if (name != null) 'name': name,
            'key_bits': keyBits,
            if (keyType != null) 'key_type': keyType,
            'sign': sign,
            'encrypt': encrypt,
          }),
        ),
      );
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _createCsr(req.ptr, req.len, outPtr, outLen);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return SmimeCsr.fromJson(
        jsonDecode(utf8.decode(_take(outPtr.value, outLen.value)))
            as Map<String, dynamic>,
      );
    });
  }

  late final _TwoInD _import = _lib.lookupFunction<_TwoInN, _TwoInD>(
    'scomm_smime_import',
  );

  /// Reads S/MIME import files with OpenSSL (ABI 6): PKCS#12, PKCS#7 (PEM
  /// or DER, also with the whole PEM block on one line), PEM and DER
  /// certificates, PKCS#8 / PKCS#1 / SEC1 keys, encrypted PKCS#8 and
  /// `Proc-Type: 4,ENCRYPTED` keys. Each element of [files] is one file.
  ///
  /// Throws [ScommSmimeException] with [scommSmimePasswordRequired] or
  /// [scommSmimeWrongPassword] for password problems. The result holds
  /// unencrypted private keys: store them at once, never log them.
  SmimeImportResult importFiles({
    required List<List<int>> files,
    String password = '',
  }) {
    _requireAbi(scommSmimeAbiImport);
    return using((arena) {
      final f = _copy(arena, _encodeRecipients(files));
      final pass = _copy(arena, utf8.encode(password));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _import(f.ptr, f.len, pass.ptr, pass.len, outPtr, outLen);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return SmimeImportResult.fromJson(
        jsonDecode(utf8.decode(_take(outPtr.value, outLen.value)))
            as Map<String, dynamic>,
      );
    });
  }

  /// Decrypts and reports the format (`f1`, `f0-std`, `f0-scomm`).
  SmimeDecryptResult decryptWithFormat({
    required List<int> ciphertext,
    required List<int> privateKey,
    String passphrase = '',
  }) {
    _requireAbi(scommSmimeAbiTrust);
    return using((arena) {
      final ct = _copy(arena, ciphertext);
      final sk = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final jsonPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final jsonLen = arena<ffi.Size>();
      final code = _decryptEx(
        ct.ptr,
        ct.len,
        sk.ptr,
        sk.len,
        pass.ptr,
        pass.len,
        outPtr,
        outLen,
        jsonPtr,
        jsonLen,
      );
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      final plaintext = Uint8List.fromList(_take(outPtr.value, outLen.value));
      final meta = jsonDecode(
        utf8.decode(_take(jsonPtr.value, jsonLen.value)),
      ) as Map<String, dynamic>;
      return SmimeDecryptResult(
        plaintext: plaintext,
        format: meta['format'] as String? ?? '',
        algorithm: meta['algorithm'] as String? ?? '',
      );
    });
  }

  bool get pqcReady => _pqcReady() != 0;

  SmimeKeyInspect inspectKey(List<int> key) {
    return SmimeKeyInspect.fromJson(
      jsonDecode(utf8.decode(_call1(key, _inspect))) as Map<String, dynamic>,
    );
  }

  SmimeMessageInspect inspectMessage(List<int> message) {
    return SmimeMessageInspect.fromJson(
      jsonDecode(utf8.decode(_call1(message, _inspectMessage)))
          as Map<String, dynamic>,
    );
  }

  /// ABI 5. Looked up on first use, so older native libraries still
  /// load; passing [generateKey]'s `validityYears` to one throws.
  late final _GenerateValidityD _generateWithValidity =
      _lib.lookupFunction<_GenerateValidityN, _GenerateValidityD>(
    'scomm_smime_generate_with_validity',
  );

  /// ABI 24. Looked up only when [generateKey] is asked for one
  /// capability, so older native libraries still load.
  late final _GenerateCapsD _generateWithCapabilities =
      _lib.lookupFunction<_GenerateCapsN, _GenerateCapsD>(
    'scomm_smime_generate_with_capabilities',
  );

  /// [validityYears] (1 to 10) sets how long the key or its certificates
  /// stay valid from now. Null keeps the native default.
  GeneratedSmimeKey generateKey({
    required String userid,
    String passphrase = '',
    int? validityYears,
    SmimeKeyProfile profile = SmimeKeyProfile.classical,
    bool sign = true,
    bool encrypt = true,
  }) {
    if (!sign && !encrypt) {
      throw ArgumentError('Choose signing, encryption, or both.');
    }
    final capabilities = (sign ? 1 : 0) | (encrypt ? 2 : 0);
    if (capabilities != 3) _requireAbi(scommSmimeAbiCapabilities);
    if (profile.wire >= 4) _requireAbi(8);
    if (profile.wire >= 7) _requireAbi(scommSmimeAbiCapabilities);
    if (profile == SmimeKeyProfile.pqcEncryption ||
        profile == SmimeKeyProfile.pqcSigning) {
      _requireAbi(scommSmimeAbiPqcOnly);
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
        throw ScommSmimeException(code, _readLastError());
      }
      final public = _take(pubPtr.value, pubLen.value);
      final secret = _take(secPtr.value, secLen.value);
      final infoJson = utf8.decode(_take(jsonPtr.value, jsonLen.value));
      return GeneratedSmimeKey(
        public: public,
        secret: secret,
        info: SmimeKeyInspect.fromJson(
          jsonDecode(infoJson) as Map<String, dynamic>,
        ),
      );
    });
  }

  Uint8List exportPublicKey(List<int> secretOrPublic) {
    return Uint8List.fromList(_call1(secretOrPublic, _exportPublic));
  }

  late final _EncryptV2D? _encryptV2 = _lib
          .providesSymbol('scomm_smime_encrypt_v2')
      ? _lib.lookupFunction<_EncryptV2N, _EncryptV2D>('scomm_smime_encrypt_v2')
      : null;

  /// [gcm] writes AES-256-GCM AuthEnvelopedData; pass it only when every
  /// recipient advertises GCM. [rsaPkcs1V15] lists the indexes of RSA
  /// recipients that get PKCS#1 v1.5 key transport because they do not list
  /// RSAES-OAEP. Both need ABI 17; with neither, any engine encrypts as
  /// before (AES-256-CBC for certificate recipients, RSAES-OAEP).
  Uint8List encrypt({
    required List<int> plaintext,
    required List<List<int>> recipientPublicKeys,
    bool armored = true,
    bool gcm = false,
    List<int> rsaPkcs1V15 = const [],
  }) {
    final withOptions = gcm || rsaPkcs1V15.isNotEmpty;
    final encryptV2 = _encryptV2;
    if (withOptions && encryptV2 == null) {
      throw StateError(
        'S/MIME engine ABI $abiVersion has no encrypt options '
        '(needs $scommSmimeAbiCertificateDetails).',
      );
    }
    return using((arena) {
      final pt = _copy(arena, plaintext);
      final recips = _copy(arena, _encodeRecipients(recipientPublicKeys));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final int code;
      if (withOptions) {
        final options = _copy(
          arena,
          utf8.encode(
            jsonEncode({
              'content_cipher': gcm ? 'gcm' : 'auto',
              'rsa_pkcs1_v15': rsaPkcs1V15,
            }),
          ),
        );
        code = encryptV2!(
          pt.ptr,
          pt.len,
          recips.ptr,
          recips.len,
          armored ? 1 : 0,
          options.ptr,
          options.len,
          outPtr,
          outLen,
        );
      } else {
        code = _encrypt(
          pt.ptr,
          pt.len,
          recips.ptr,
          recips.len,
          armored ? 1 : 0,
          outPtr,
          outLen,
        );
      }
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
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
        throw ScommSmimeException(code, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
    });
  }

  /// [algorithm] is the catalog name of the bundle's signing key to use, such
  /// as `smime-ed25519` or `pqc-mldsa65`.
  Uint8List sign({
    required List<int> data,
    required List<int> privateKey,
    required String algorithm,
    String passphrase = '',
  }) {
    return using((arena) {
      final d = _copy(arena, data);
      final sk = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final alg = _copy(arena, utf8.encode(algorithm));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _sign(
        d.ptr,
        d.len,
        sk.ptr,
        sk.len,
        pass.ptr,
        pass.len,
        alg.ptr,
        alg.len,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
    });
  }

  bool verify({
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
        throw ScommSmimeException(code, _readLastError());
      }
      return valid.value != 0;
    });
  }

  void testPassphrase({required List<int> privateKey, String passphrase = ''}) {
    using((arena) {
      final sk = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final code = _testPass(sk.ptr, sk.len, pass.ptr, pass.len);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
    });
  }

  Uint8List popSignMldsa({
    required List<int> data,
    required List<int> privateKey,
    String passphrase = '',
  }) {
    return using((arena) {
      final d = _copy(arena, data);
      final sk = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _popSign(
        d.ptr,
        d.len,
        sk.ptr,
        sk.len,
        pass.ptr,
        pass.len,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
    });
  }

  Uint8List popHybridShared({
    required List<int> privateKey,
    required List<int> kemCiphertext,
    required List<int> ephemeralX25519,
    String passphrase = '',
  }) {
    return using((arena) {
      final sk = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final kem = _copy(arena, kemCiphertext);
      final eph = _copy(arena, ephemeralX25519);
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _popHybrid(
        sk.ptr,
        sk.len,
        pass.ptr,
        pass.len,
        kem.ptr,
        kem.len,
        eph.ptr,
        eph.len,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
    });
  }

  /// Raw RSA-PSS-SHA256 signature over [data] — no CMS SignedData wrapping,
  /// unlike [sign]. For a pubkey-server `smime-rsa-pss-sha256` artifact's
  /// proof-of-possession self_signature.
  Uint8List popSignClassical({
    required List<int> data,
    required List<int> privateKey,
    String passphrase = '',
  }) {
    return using((arena) {
      final d = _copy(arena, data);
      final sk = _copy(arena, privateKey);
      final pass = _copy(arena, utf8.encode(passphrase));
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = _popSignClassical(
        d.ptr,
        d.len,
        sk.ptr,
        sk.len,
        pass.ptr,
        pass.len,
        outPtr,
        outLen,
      );
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
    });
  }

  late final _PopSignRawD _popSignRaw = _lib
      .lookupFunction<_PopSignRawN, _PopSignRawD>('scomm_smime_pop_sign_raw');
  late final _PopSignRawD _popEcdhShared =
      _lib.lookupFunction<_PopSignRawN, _PopSignRawD>(
    'scomm_smime_pop_ecdh_shared',
  );

  /// Raw signature over [data] with the signing entry of [privateKey] named
  /// [algorithm] (a catalog name such as `smime-ecdsa-p256-sha256`), for a
  /// directory artifact's proof of possession. ECDSA signatures are DER.
  /// ABI 9.
  Uint8List popSignRaw({
    required List<int> data,
    required List<int> privateKey,
    required String algorithm,
  }) {
    _requireAbi(scommSmimeAbiPop);
    return _threeIn(_popSignRaw, data, privateKey, utf8.encode(algorithm));
  }

  /// Raw ECDH shared secret between the encryption entry of [privateKey]
  /// named [algorithm] (`smime-x25519` or `smime-ecdh-p256`/`-p384`/`-p521`)
  /// and [peerSpki] (DER), for a directory decrypt challenge. ABI 9.
  Uint8List popEcdhShared({
    required List<int> privateKey,
    required String algorithm,
    required List<int> peerSpki,
  }) {
    _requireAbi(scommSmimeAbiPop);
    return _threeIn(
      _popEcdhShared,
      privateKey,
      utf8.encode(algorithm),
      peerSpki,
    );
  }

  Uint8List _threeIn(_PopSignRawD fn, List<int> a, List<int> b, List<int> c) {
    return using((arena) {
      final x = _copy(arena, a);
      final y = _copy(arena, b);
      final z = _copy(arena, c);
      final outPtr = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = fn(x.ptr, x.len, y.ptr, y.len, z.ptr, z.len, outPtr, outLen);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
    });
  }

  /// Raw RSA-OAEP-SHA256 decrypt of [ciphertext] — no CMS EnvelopedData
  /// parsing, unlike [decrypt]. For solving a pubkey-server
  /// `smime-rsa-oaep-sha256` decrypt proof-of-possession challenge (a small
  /// wrapped nonce, not a full CMS message).
  /// Answers a key directory RSA decrypt challenge. Decrypts only under the
  /// proof OAEP label, so it cannot open a mail content key (ABI 14).
  Uint8List popRsaDecryptV2({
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
      final code = _popRsaDecrypt(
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
        throw ScommSmimeException(code, _readLastError());
      }
      return Uint8List.fromList(_take(outPtr.value, outLen.value));
    });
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
        throw ScommSmimeException(code, _readLastError());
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

  late final _DetailsDecryptD? _detailsDecrypt =
      _lib.providesSymbol('scomm_smime_decrypt_with_details_v1')
          ? _lib.lookupFunction<_DetailsDecryptN, _DetailsDecryptD>(
              'scomm_smime_decrypt_with_details_v1',
            )
          : null;

  late final _DetailsVerifyD? _detailsVerify =
      _lib.providesSymbol('scomm_smime_verify_detached_with_details_v1')
          ? _lib.lookupFunction<_DetailsVerifyN, _DetailsVerifyD>(
              'scomm_smime_verify_detached_with_details_v1',
            )
          : null;

  late final _DetailsVerifyAtD? _detailsVerifyAt =
      _lib.providesSymbol('scomm_smime_verify_detached_with_details_v2')
          ? _lib.lookupFunction<_DetailsVerifyAtN, _DetailsVerifyAtD>(
              'scomm_smime_verify_detached_with_details_v2',
            )
          : null;

  late final _DetailsInspectD? _detailsInspect =
      _lib.providesSymbol('scomm_smime_inspect_public_envelope_v1')
          ? _lib.lookupFunction<_DetailsInspectN, _DetailsInspectD>(
              'scomm_smime_inspect_public_envelope_v1',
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
  Map<String, Object?>? inspectPublicEnvelope(List<int> envelope) {
    final inspect = _detailsInspect;
    if (inspect == null || envelope.isEmpty || envelope.length > 16 * 1024) {
      return null;
    }
    return using((arena) {
      final input = _copy(arena, envelope);
      final out = arena<ffi.Pointer<ffi.Uint8>>();
      final length = arena<ffi.Size>();
      final status = inspect(input.ptr, input.len, 1, 1, out, length);
      final details = _takeSecurityEvidence(out.value, length.value);
      return status == 0 ? details : null;
    });
  }

  late final _InspectD? _signatureDigest =
      _lib.providesSymbol('scomm_smime_signature_digest_v1')
          ? _lib.lookupFunction<_InspectN, _InspectD>(
              'scomm_smime_signature_digest_v1',
            )
          : null;

  /// The digest OID (dotted) of the classical signer in a SignedData, DER
  /// or PEM, for the `micalg` of a rewrapped opaque signature (ABI 17).
  /// Null on an older engine or when no digest can be read.
  String? signatureDigestOid(List<int> signature) {
    final digest = _signatureDigest;
    if (digest == null) return null;
    try {
      return utf8.decode(_call1(signature, digest));
    } on ScommSmimeException {
      return null;
    }
  }

  late final _SplitD? _splitAttached = _lib
          .providesSymbol('scomm_smime_split_attached_v1')
      ? _lib.lookupFunction<_SplitN, _SplitD>('scomm_smime_split_attached_v1')
      : null;

  /// Opaque-signed S/MIME (`smime-type=signed-data`, ABI 15): the content of
  /// an attached SignedData and the same SignedData detached, to pass to
  /// [verifyWithDetails]. Throws [ScommSmimeException] for anything that is
  /// not SignedData with content, and [StateError] on an older engine.
  ({Uint8List content, Uint8List signature}) splitAttached(List<int> signed) {
    final split = _splitAttached;
    if (split == null) {
      throw StateError(
        'S/MIME engine ABI $abiVersion has no opaque-signed support '
        '(needs $scommSmimeAbiOpaqueSigned).',
      );
    }
    return using((arena) {
      final input = _copy(arena, signed);
      final content = arena<ffi.Pointer<ffi.Uint8>>();
      final contentLength = arena<ffi.Size>();
      final signature = arena<ffi.Pointer<ffi.Uint8>>();
      final signatureLength = arena<ffi.Size>();
      final code = split(
        input.ptr,
        input.len,
        content,
        contentLength,
        signature,
        signatureLength,
      );
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return (
        content: Uint8List.fromList(_take(content.value, contentLength.value)),
        signature: Uint8List.fromList(
          _take(signature.value, signatureLength.value),
        ),
      );
    });
  }

  /// Verdict and evidence. From ABI 12 the chain is judged at [at] (the
  /// time the mail was received) when given, and the verdict says whether
  /// the signer's certificate has expired since; older engines judge it now.
  ({SmimeSignatureVerdict verdict, Map<String, Object?>? evidence})
      verifyWithDetails({
    required List<int> data,
    required List<int> signature,
    List<int>? publicKey,
    String? sender,
    DateTime? at,
  }) {
    final verifyAt = _detailsVerifyAt;
    final verify = _detailsVerify;
    if (verifyAt == null && verify == null) {
      return (
        verdict: verifyDetached(
          data: data,
          signature: signature,
          publicKey: publicKey,
          sender: sender,
        ),
        evidence: null,
      );
    }
    return using((arena) {
      final body = _copy(arena, data);
      final sig = _copy(arena, signature);
      final key = _copy(arena, publicKey ?? const []);
      final address = _copy(arena, utf8.encode(sender ?? ""));
      final verdict = arena<ffi.Pointer<ffi.Uint8>>();
      final verdictLength = arena<ffi.Size>();
      final evidence = arena<ffi.Pointer<ffi.Uint8>>();
      final evidenceLength = arena<ffi.Size>();
      final code = verifyAt != null
          ? verifyAt(
              body.ptr,
              body.len,
              sig.ptr,
              sig.len,
              key.ptr,
              key.len,
              address.ptr,
              address.len,
              at == null ? 0 : at.millisecondsSinceEpoch ~/ 1000,
              verdict,
              verdictLength,
              evidence,
              evidenceLength,
            )
          : verify!(
              body.ptr,
              body.len,
              sig.ptr,
              sig.len,
              key.ptr,
              key.len,
              address.ptr,
              address.len,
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
      if (code != 0) throw ScommSmimeException(code, _readLastError());
      return (
        verdict: SmimeSignatureVerdict.fromJson(
          jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>,
        ),
        evidence: details,
      );
    });
  }

  ({SmimeDecryptResult result, Map<String, Object?>? evidence})
      decryptWithDetails({
    required List<int> ciphertext,
    required List<int> privateKey,
    String passphrase = '',
  }) {
    final open = _detailsDecrypt;
    if (open == null) {
      return (
        result: decryptWithFormat(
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
      final format = arena<ffi.Pointer<ffi.Uint8>>();
      final formatLength = arena<ffi.Size>();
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
        format,
        formatLength,
        evidence,
        evidenceLength,
      );
      final details = _takeSecurityEvidence(
        evidence.value,
        evidenceLength.value,
      );
      final bytes = _take(plaintext.value, plaintextLength.value);
      final formatBytes = _take(format.value, formatLength.value);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError(), evidence: details);
      }
      final meta = jsonDecode(utf8.decode(formatBytes)) as Map<String, dynamic>;
      return (
        result: SmimeDecryptResult(
          plaintext: Uint8List.fromList(bytes),
          format: meta['format'] as String? ?? '',
          algorithm: meta['algorithm'] as String? ?? '',
          caCertsPem: [
            for (final s in meta['ca_certs_pem'] as List? ?? const [])
              if (s is String) s,
          ],
        ),
        evidence: details,
      );
    });
  }

  late final _JsonOutD? _winStoreList =
      _lib.providesSymbol('scomm_smime_winstore_list_v1')
          ? _lib.lookupFunction<_JsonOutN, _JsonOutD>(
              'scomm_smime_winstore_list_v1',
            )
          : null;
  late final _StoreChangedD? _winStoreChanged =
      _lib.providesSymbol('scomm_smime_winstore_changed_v1')
          ? _lib.lookupFunction<_StoreChangedN, _StoreChangedD>(
              'scomm_smime_winstore_changed_v1',
            )
          : null;
  late final _JsonOutD? _recipients = _lib
          .providesSymbol('scomm_smime_recipients_v1')
      ? _lib.lookupFunction<_JsonOutN, _JsonOutD>('scomm_smime_recipients_v1')
      : null;
  late final _TwoOutD? _winStoreSign = _lib
          .providesSymbol('scomm_smime_winstore_sign_v1')
      ? _lib.lookupFunction<_TwoOutN, _TwoOutD>('scomm_smime_winstore_sign_v1')
      : null;
  late final _TwoOutD? _winStoreDecrypt =
      _lib.providesSymbol('scomm_smime_winstore_decrypt_v1')
          ? _lib.lookupFunction<_TwoOutN, _TwoOutD>(
              'scomm_smime_winstore_decrypt_v1',
            )
          : null;

  late final _JsonOutD? _keychainList =
      _lib.providesSymbol('scomm_smime_keychain_list_v1')
          ? _lib.lookupFunction<_JsonOutN, _JsonOutD>(
              'scomm_smime_keychain_list_v1',
            )
          : null;
  late final _StoreChangedD? _keychainChanged =
      _lib.providesSymbol('scomm_smime_keychain_changed_v1')
          ? _lib.lookupFunction<_StoreChangedN, _StoreChangedD>(
              'scomm_smime_keychain_changed_v1',
            )
          : null;
  late final _TwoOutD? _keychainSign = _lib
          .providesSymbol('scomm_smime_keychain_sign_v1')
      ? _lib.lookupFunction<_TwoOutN, _TwoOutD>('scomm_smime_keychain_sign_v1')
      : null;
  late final _TwoOutD? _keychainDecrypt =
      _lib.providesSymbol('scomm_smime_keychain_decrypt_v1')
          ? _lib.lookupFunction<_TwoOutN, _TwoOutD>(
              'scomm_smime_keychain_decrypt_v1',
            )
          : null;

  /// Whether this engine has the ABI 18 Windows certificate store calls.
  bool get supportsWindowsStore => _winStoreList != null;

  /// Whether this engine has the ABI 19 macOS Keychain calls.
  bool get supportsMacKeychain => _keychainList != null;

  late final _JsonOutD? _pkcs11List =
      _lib.providesSymbol('scomm_smime_pkcs11_list_v1')
          ? _lib.lookupFunction<_JsonOutN, _JsonOutD>(
              'scomm_smime_pkcs11_list_v1',
            )
          : null;
  late final _StoreChangedD? _pkcs11Changed =
      _lib.providesSymbol('scomm_smime_pkcs11_changed_v1')
          ? _lib.lookupFunction<_StoreChangedN, _StoreChangedD>(
              'scomm_smime_pkcs11_changed_v1',
            )
          : null;
  late final _TwoOutD? _pkcs11Sign = _lib
          .providesSymbol('scomm_smime_pkcs11_sign_v1')
      ? _lib.lookupFunction<_TwoOutN, _TwoOutD>('scomm_smime_pkcs11_sign_v1')
      : null;
  late final _TwoOutD? _pkcs11Decrypt =
      _lib.providesSymbol('scomm_smime_pkcs11_decrypt_v1')
          ? _lib.lookupFunction<_TwoOutN, _TwoOutD>(
              'scomm_smime_pkcs11_decrypt_v1',
            )
          : null;
  late final _ExtSignD? _extkeySign =
      _lib.providesSymbol('scomm_smime_extkey_sign_v1')
          ? _lib.lookupFunction<_ExtSignN, _ExtSignD>(
              'scomm_smime_extkey_sign_v1',
            )
          : null;
  late final _ExtDescribeD? _extkeyDescribe =
      _lib.providesSymbol('scomm_smime_extkey_describe_v1')
          ? _lib.lookupFunction<_ExtDescribeN, _ExtDescribeD>(
              'scomm_smime_extkey_describe_v1',
            )
          : null;
  late final _ExtDecryptD? _extkeyDecrypt =
      _lib.providesSymbol('scomm_smime_extkey_decrypt_v1')
          ? _lib.lookupFunction<_ExtDecryptN, _ExtDecryptD>(
              'scomm_smime_extkey_decrypt_v1',
            )
          : null;
  late final _LoginD? _pkcs11Login =
      _lib.providesSymbol('scomm_smime_pkcs11_login_v1')
          ? _lib.lookupFunction<_LoginN, _LoginD>(
              'scomm_smime_pkcs11_login_v1',
            )
          : null;
  late final _LogoutD? _pkcs11Logout =
      _lib.providesSymbol('scomm_smime_pkcs11_logout_v1')
          ? _lib.lookupFunction<_LogoutN, _LogoutD>(
              'scomm_smime_pkcs11_logout_v1',
            )
          : null;

  /// Whether this engine has the ABI 21 PKCS #11 calls (they answer on
  /// Linux only).
  bool get supportsPkcs11 => _pkcs11List != null;

  late final _PinTwoOutD? _pkcs11SignV2 =
      _lib.providesSymbol('scomm_smime_pkcs11_sign_v2')
          ? _lib.lookupFunction<_PinTwoOutN, _PinTwoOutD>(
              'scomm_smime_pkcs11_sign_v2',
            )
          : null;
  late final _PinTwoOutD? _pkcs11DecryptV2 =
      _lib.providesSymbol('scomm_smime_pkcs11_decrypt_v2')
          ? _lib.lookupFunction<_PinTwoOutN, _PinTwoOutD>(
              'scomm_smime_pkcs11_decrypt_v2',
            )
          : null;
  late final _ExtSignD? _extkeySignV2 =
      _lib.providesSymbol('scomm_smime_extkey_sign_v2')
          ? _lib.lookupFunction<_ExtSignN, _ExtSignD>(
              'scomm_smime_extkey_sign_v2',
            )
          : null;
  late final _ExtDecrypt2D? _extkeyDecryptV2 =
      _lib.providesSymbol('scomm_smime_extkey_decrypt_v2')
          ? _lib.lookupFunction<_ExtDecrypt2N, _ExtDecrypt2D>(
              'scomm_smime_extkey_decrypt_v2',
            )
          : null;
  late final _JsonOutD? _osPublic =
      _lib.providesSymbol('scomm_smime_os_public_certificates_v1')
          ? _lib.lookupFunction<_JsonOutN, _JsonOutD>(
              'scomm_smime_os_public_certificates_v1',
            )
          : null;

  /// Whether this library has the ABI 23 device-key calls.
  bool get supportsDeviceKeysV2 => _pkcs11SignV2 != null;

  /// Recipient certificates for [email] from the OS stores (ABI 23; Windows:
  /// CurrentUser `AddressBook` and `My`), in the shape of [windowsStoreList]
  /// without the key fields. Only certificates naming [email] that can
  /// receive encrypted mail are given, expired ones included. None is
  /// trusted for being there: check each with [checkCertificate].
  List<Map<String, Object?>> osPublicCertificates(String email) {
    final list = _jsonCall(
      _needs(_osPublic, scommSmimeAbiDeviceKeys),
      utf8.encode(email),
    );
    return [for (final e in list! as List) (e as Map).cast<String, Object?>()];
  }

  /// As [pkcs11Sign] with the PIN for this one signature, for a key that
  /// asks for it on every use (ABI 23): [pin] bytes, or [pinPad] for the
  /// reader's PIN pad. The native copy is wiped; the caller wipes [pin].
  ({Uint8List signature, String micalg}) pkcs11SignWithPin({
    required List<int> data,
    required String certSha256,
    Uint8List? pin,
    bool pinPad = false,
    String? encryptionCertSha256,
    String? chainPem,
    bool interactive = true,
    String store = '',
  }) {
    final f = _needs(_pkcs11SignV2, scommSmimeAbiDeviceKeys);
    final request = jsonEncode({
      'store': store,
      'cert': certSha256,
      if (encryptionCertSha256 != null) 'encryption_cert': encryptionCertSha256,
      if (chainPem != null) 'chain_pem': chainPem,
      'interactive': interactive,
    });
    final (sig, mic) = _withPin(
      pin,
      pinPad,
      (p, pl, mode, o1, l1, o2, l2, arena) {
        final d = _copy(arena, data);
        final r = _copy(arena, utf8.encode(request));
        return f(d.ptr, d.len, r.ptr, r.len, p, pl, mode, o1, l1, o2, l2);
      },
    );
    return (signature: Uint8List.fromList(sig), micalg: utf8.decode(mic));
  }

  /// As [pkcs11Decrypt] with the PIN for one key (ABI 23): [candidates]
  /// then names exactly one certificate.
  ({Uint8List plaintext, String format, int candidate}) pkcs11DecryptWithPin({
    required List<int> message,
    required List<String> candidates,
    Uint8List? pin,
    bool pinPad = false,
    bool interactive = true,
    String store = '',
  }) {
    final f = _needs(_pkcs11DecryptV2, scommSmimeAbiDeviceKeys);
    final request = jsonEncode({
      'store': store,
      'candidates': candidates,
      'interactive': interactive,
    });
    final (plain, det) = _withPin(
      pin,
      pinPad,
      (p, pl, mode, o1, l1, o2, l2, arena) {
        final m = _copy(arena, message);
        final r = _copy(arena, utf8.encode(request));
        return f(m.ptr, m.len, r.ptr, r.len, p, pl, mode, o1, l1, o2, l2);
      },
    );
    final details = jsonDecode(utf8.decode(det)) as Map<String, Object?>;
    return (
      plaintext: Uint8List.fromList(plain),
      format: details['format']! as String,
      candidate: details['candidate']! as int,
    );
  }

  /// Runs [call] with [pin] in native memory (or the PIN-pad mode) and wipes
  /// that memory afterwards. Returns the two output buffers.
  (List<int>, List<int>) _withPin(
    Uint8List? pin,
    bool pinPad,
    int Function(
      ffi.Pointer<ffi.Uint8> pin,
      int pinLen,
      int mode,
      ffi.Pointer<ffi.Pointer<ffi.Uint8>> out1,
      ffi.Pointer<ffi.Size> len1,
      ffi.Pointer<ffi.Pointer<ffi.Uint8>> out2,
      ffi.Pointer<ffi.Size> len2,
      ffi.Allocator arena,
    ) call,
  ) =>
      using((arena) {
        final pinLen = pin?.length ?? 0;
        final p = pinLen == 0 ? ffi.nullptr : malloc<ffi.Uint8>(pinLen);
        final o1 = arena<ffi.Pointer<ffi.Uint8>>();
        final l1 = arena<ffi.Size>();
        final o2 = arena<ffi.Pointer<ffi.Uint8>>();
        final l2 = arena<ffi.Size>();
        try {
          if (pinLen != 0) p.asTypedList(pinLen).setAll(0, pin!);
          final mode = pinPad ? 2 : (pin != null ? 1 : 0);
          final code = call(p.cast(), pinLen, mode, o1, l1, o2, l2, arena);
          if (code != 0) {
            throw ScommSmimeException(code, _readLastError());
          }
          return (_take(o1.value, l1.value), _take(o2.value, l2.value));
        } finally {
          if (pinLen != 0) {
            p.asTypedList(pinLen).fillRange(0, pinLen, 0);
            malloc.free(p);
          }
        }
      });

  /// One pass of an external-key signature with binary [answers] (ABI 23;
  /// see [encodeExternalAnswers]). As [extkeySign] otherwise.
  Map<String, Object?> extkeySignBinary({
    required List<int> certDer,
    required List<int> data,
    required int signingTime,
    required Uint8List answers,
  }) {
    final f = _needs(_extkeySignV2, scommSmimeAbiDeviceKeys);
    return using((arena) {
      final c = _copy(arena, certDer);
      final d = _copy(arena, data);
      final a = _copy(arena, answers);
      final out = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      try {
        final code = f(
            c.ptr, c.len, d.ptr, d.len, signingTime, a.ptr, a.len, out, outLen);
        if (code != 0) {
          throw ScommSmimeException(code, _readLastError());
        }
      } finally {
        if (a.len != 0) a.ptr.asTypedList(a.len).fillRange(0, a.len, 0);
      }
      return (jsonDecode(utf8.decode(_take(out.value, outLen.value))) as Map)
          .cast<String, Object?>();
    });
  }

  /// One pass of opening [message] with the external key of [certDer] and
  /// binary [answers] (ABI 23). The plaintext comes in its own buffer, never
  /// in JSON; it is null until done. [json] is `{done: true, format,
  /// algorithm}` or `{done: false, requests: [{op, input}]}`.
  ({Map<String, Object?> json, Uint8List? plaintext}) extkeyDecryptBinary({
    required List<int> certDer,
    required List<int> message,
    required Uint8List answers,
  }) {
    final f = _needs(_extkeyDecryptV2, scommSmimeAbiDeviceKeys);
    return using((arena) {
      final c = _copy(arena, certDer);
      final m = _copy(arena, message);
      final a = _copy(arena, answers);
      final pt = arena<ffi.Pointer<ffi.Uint8>>();
      final ptLen = arena<ffi.Size>();
      final out = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      try {
        final code =
            f(c.ptr, c.len, m.ptr, m.len, a.ptr, a.len, pt, ptLen, out, outLen);
        if (code != 0) {
          throw ScommSmimeException(code, _readLastError());
        }
      } finally {
        // Answers carry content keys and shared secrets.
        if (a.len != 0) a.ptr.asTypedList(a.len).fillRange(0, a.len, 0);
      }
      final json =
          (jsonDecode(utf8.decode(_take(out.value, outLen.value))) as Map)
              .cast<String, Object?>();
      return (
        json: json,
        plaintext: json['done'] == true
            ? Uint8List.fromList(_take(pt.value, ptLen.value))
            : null,
      );
    });
  }

  /// Certificates on PKCS #11 tokens (ABI 21, Linux only), in the shape of
  /// [windowsStoreList] plus `key` (`present`, or `after_login` while the
  /// token hides private objects); `interaction` is `silent`, `needs_pin`
  /// or `pin_pad`. [store] is for tests: `module:<path>` or `nssdb:<dir>`.
  /// Never logs in and never uses a key.
  List<Map<String, Object?>> pkcs11List({String store = ''}) =>
      _storeList(_needs(_pkcs11List, scommSmimeAbiPkcs11), store);

  /// Whether tokens, certificates or login states may have changed since
  /// the last call (true on the first call).
  bool pkcs11Changed({String store = ''}) =>
      _storeChanged(_pkcs11Changed, store);

  /// As [windowsStoreSign] with a token key. A token that needs a login
  /// this process has not done fails with [scommSmimeAuthorizationRequired]
  /// even when [interactive]: call [pkcs11Login] and try again.
  ({Uint8List signature, String micalg}) pkcs11Sign({
    required List<int> data,
    required String certSha256,
    String? encryptionCertSha256,
    String? chainPem,
    bool interactive = false,
    String store = '',
  }) =>
      _storeSign(
        _needs(_pkcs11Sign, scommSmimeAbiPkcs11),
        data: data,
        certSha256: certSha256,
        encryptionCertSha256: encryptionCertSha256,
        chainPem: chainPem,
        interactive: interactive,
        store: store,
      );

  /// As [windowsStoreDecrypt] with token keys; see [pkcs11Sign] for login.
  ({Uint8List plaintext, String format, int candidate}) pkcs11Decrypt({
    required List<int> message,
    required List<String> candidates,
    bool interactive = false,
    String store = '',
  }) =>
      _storeDecrypt(
        _needs(_pkcs11Decrypt, scommSmimeAbiPkcs11),
        message: message,
        candidates: candidates,
        interactive: interactive,
        store: store,
      );

  /// Logs in to the token holding [certSha256] with [pin] (null: the
  /// reader's PIN pad). The native copy of the PIN is zeroed before this
  /// returns; the caller zeroes [pin]. Returns `logged_in`, and when false
  /// `reason` (`pin_incorrect`, `pin_locked`), `count_low`, `final_try`.
  Map<String, Object?> pkcs11Login({
    required String certSha256,
    Uint8List? pin,
    String store = '',
  }) {
    final f = _needs(_pkcs11Login, scommSmimeAbiPkcs11);
    return using((arena) {
      final s = _copy(arena, utf8.encode(store));
      final c = _copy(arena, utf8.encode(certSha256));
      final out = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final pinLen = pin?.length ?? 0;
      final p = pinLen == 0 ? ffi.nullptr : malloc<ffi.Uint8>(pinLen);
      try {
        if (pinLen != 0) p.asTypedList(pinLen).setAll(0, pin!);
        final code = f(
          s.ptr,
          s.len,
          c.ptr,
          c.len,
          p.cast(),
          pinLen,
          pin == null ? 1 : 0,
          out,
          outLen,
        );
        if (code != 0) {
          throw ScommSmimeException(code, _readLastError());
        }
      } finally {
        if (pinLen != 0) {
          p.asTypedList(pinLen).fillRange(0, pinLen, 0);
          malloc.free(p);
        }
      }
      return (jsonDecode(utf8.decode(_take(out.value, outLen.value))) as Map)
          .cast<String, Object?>();
    });
  }

  /// Whether this library answers external keys (ABI 22).
  bool get supportsExternalKeys => _extkeySign != null;

  /// One pass of signing [data] (detached S/MIME) with the external key of
  /// [certDer] at [signingTime] (Unix seconds, the same in every pass).
  /// [answers] are `{op, input, output}` maps (base64), empty first.
  /// Returns `{done: true, signature, micalg}` or `{done: false, requests:
  /// [{op, input}]}`.
  Map<String, Object?> extkeySign({
    required List<int> certDer,
    required List<int> data,
    required int signingTime,
    List<Map<String, String>> answers = const [],
  }) {
    final f = _needs(_extkeySign, scommSmimeAbiExternalKeys);
    return using((arena) {
      final c = _copy(arena, certDer);
      final d = _copy(arena, data);
      final a = _copy(
        arena,
        answers.isEmpty ? const <int>[] : utf8.encode(jsonEncode(answers)),
      );
      final out = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = f(
        c.ptr,
        c.len,
        d.ptr,
        d.len,
        signingTime,
        a.ptr,
        a.len,
        out,
        outLen,
      );
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return (jsonDecode(utf8.decode(_take(out.value, outLen.value))) as Map)
          .cast<String, Object?>();
    });
  }

  /// The store-listing descriptor for an external key's [certDer] held in
  /// [storage], or null when it is not a usable e-mail identity.
  Map<String, Object?>? extkeyDescribe({
    required List<int> certDer,
    required String storage,
  }) {
    final f = _needs(_extkeyDescribe, scommSmimeAbiExternalKeys);
    return using((arena) {
      final c = _copy(arena, certDer);
      final s = _copy(arena, utf8.encode(storage));
      final out = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = f(c.ptr, c.len, s.ptr, s.len, out, outLen);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      final v = jsonDecode(utf8.decode(_take(out.value, outLen.value)));
      return v is Map ? v.cast<String, Object?>() : null;
    });
  }

  /// One pass of opening [message] with the external key of [certDer].
  /// As [extkeySign]; done is `{done: true, plaintext, format, algorithm}`.
  Map<String, Object?> extkeyDecrypt({
    required List<int> certDer,
    required List<int> message,
    List<Map<String, String>> answers = const [],
  }) {
    final f = _needs(_extkeyDecrypt, scommSmimeAbiExternalKeys);
    return using((arena) {
      final c = _copy(arena, certDer);
      final m = _copy(arena, message);
      final a = _copy(
        arena,
        answers.isEmpty ? const <int>[] : utf8.encode(jsonEncode(answers)),
      );
      final out = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final code = f(c.ptr, c.len, m.ptr, m.len, a.ptr, a.len, out, outLen);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return (jsonDecode(utf8.decode(_take(out.value, outLen.value))) as Map)
          .cast<String, Object?>();
    });
  }

  /// Logs out of the token holding [certSha256] ("Lock card").
  void pkcs11Logout({required String certSha256, String store = ''}) {
    final f = _needs(_pkcs11Logout, scommSmimeAbiPkcs11);
    using((arena) {
      final s = _copy(arena, utf8.encode(store));
      final c = _copy(arena, utf8.encode(certSha256));
      final code = f(s.ptr, s.len, c.ptr, c.len);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
    });
  }

  T _needs<T>(T? f, [int abi = scommSmimeAbiWindowsStore]) {
    if (f == null) {
      throw StateError(
        'S/MIME engine ABI $abiVersion has no operating-system key store '
        'support (needs $abi).',
      );
    }
    return f;
  }

  Object? _jsonCall(_JsonOutD f, List<int> input) => using((arena) {
        final i = _copy(arena, input);
        final out = arena<ffi.Pointer<ffi.Uint8>>();
        final outLen = arena<ffi.Size>();
        final code = f(i.ptr, i.len, out, outLen);
        if (code != 0) {
          throw ScommSmimeException(code, _readLastError());
        }
        return jsonDecode(utf8.decode(_take(out.value, outLen.value)));
      });

  /// E-mail certificates with a private key in `CurrentUser\<store>`
  /// (ABI 18, Windows only). Reads certificate properties only: never opens
  /// a key and never prompts. Each entry: `cert_der` (base64), `sha256`,
  /// `spki_sha256`, `emails`, `subject`, `issuer`, `issuer_der`, `serial`,
  /// `ski`, `algorithm`, `not_before`, `not_after` (Unix seconds),
  /// `sign_algorithms`, `decrypt_algorithms`, `storage`, `cng`, `hardware`,
  /// `interaction`.
  List<Map<String, Object?>> windowsStoreList({String store = 'My'}) =>
      _storeList(_needs(_winStoreList), store);

  /// Whether `CurrentUser\<store>` may have changed since the last call
  /// (true on the first call). Never blocks.
  bool windowsStoreChanged({String store = 'My'}) =>
      _storeChanged(_winStoreChanged, store);

  /// E-mail identities in the user's macOS keychains (ABI 19, macOS only),
  /// in the shape of [windowsStoreList]. System keychains and tokens are
  /// left out. [keychainPath] is for tests: one keychain file instead of the
  /// user's search list. Reads certificates only: never uses a key.
  List<Map<String, Object?>> keychainList({String keychainPath = ''}) =>
      _storeList(_needs(_keychainList, scommSmimeAbiMacKeychain), keychainPath);

  /// Whether the listed Keychain identities may have changed since the last
  /// call (true on the first call).
  bool keychainChanged({String keychainPath = ''}) =>
      _storeChanged(_keychainChanged, keychainPath);

  List<Map<String, Object?>> _storeList(_JsonOutD f, String store) {
    final list = _jsonCall(f, utf8.encode(store));
    return [for (final e in list! as List) (e as Map).cast<String, Object?>()];
  }

  bool _storeChanged(_StoreChangedD? f, String store) {
    if (f == null) return false;
    return using((arena) {
      final s = _copy(arena, utf8.encode(store));
      return f(s.ptr, s.len) == 1;
    });
  }

  /// The recipient identifiers of an enveloped message (ABI 18): `index`,
  /// `encrypted_key_index` (key agreement), `issuer_der`, `serial`, `ski`
  /// (lowercase hex) and `supported`.
  List<Map<String, Object?>> recipients(List<int> message) {
    final list = _jsonCall(_needs(_recipients), message);
    return [for (final e in list! as List) (e as Map).cast<String, Object?>()];
  }

  /// Detached SignedData over [data] with the key of the Windows
  /// certificate [certSha256] (ABI 18). [interactive] false never shows a
  /// prompt and fails with [scommSmimeAuthorizationRequired] instead.
  ({Uint8List signature, String micalg}) windowsStoreSign({
    required List<int> data,
    required String certSha256,
    String? encryptionCertSha256,
    String? chainPem,
    bool interactive = false,
    String store = 'My',
  }) =>
      _storeSign(
        _needs(_winStoreSign),
        data: data,
        certSha256: certSha256,
        encryptionCertSha256: encryptionCertSha256,
        chainPem: chainPem,
        interactive: interactive,
        store: store,
      );

  /// As [windowsStoreSign] with a macOS Keychain identity (ABI 19). With
  /// [interactive] false the key is never used and the call fails with
  /// [scommSmimeAuthorizationRequired].
  ({Uint8List signature, String micalg}) keychainSign({
    required List<int> data,
    required String certSha256,
    String? encryptionCertSha256,
    String? chainPem,
    bool interactive = false,
    String keychainPath = '',
  }) =>
      _storeSign(
        _needs(_keychainSign, scommSmimeAbiMacKeychain),
        data: data,
        certSha256: certSha256,
        encryptionCertSha256: encryptionCertSha256,
        chainPem: chainPem,
        interactive: interactive,
        store: keychainPath,
      );

  ({Uint8List signature, String micalg}) _storeSign(
    _TwoOutD f, {
    required List<int> data,
    required String certSha256,
    required String? encryptionCertSha256,
    required String? chainPem,
    required bool interactive,
    required String store,
  }) {
    final request = jsonEncode({
      'store': store,
      'cert': certSha256,
      if (encryptionCertSha256 != null) 'encryption_cert': encryptionCertSha256,
      if (chainPem != null) 'chain_pem': chainPem,
      'interactive': interactive,
    });
    return using((arena) {
      final d = _copy(arena, data);
      final r = _copy(arena, utf8.encode(request));
      final out = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final mic = arena<ffi.Pointer<ffi.Uint8>>();
      final micLen = arena<ffi.Size>();
      final code = f(d.ptr, d.len, r.ptr, r.len, out, outLen, mic, micLen);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      return (
        signature: Uint8List.fromList(_take(out.value, outLen.value)),
        micalg: utf8.decode(_take(mic.value, micLen.value)),
      );
    });
  }

  /// Opens [message] with the first Windows certificate of [candidates]
  /// (SHA-256 hex, in order) whose key works (ABI 18). Throws
  /// [ScommSmimeException] with [scommSmimeWrongPrivateKey] when none does.
  ({Uint8List plaintext, String format, int candidate}) windowsStoreDecrypt({
    required List<int> message,
    required List<String> candidates,
    bool interactive = false,
    String store = 'My',
  }) =>
      _storeDecrypt(
        _needs(_winStoreDecrypt),
        message: message,
        candidates: candidates,
        interactive: interactive,
        store: store,
      );

  /// As [windowsStoreDecrypt] with macOS Keychain identities (ABI 19).
  /// With [interactive] false no key is used and the call fails with
  /// [scommSmimeAuthorizationRequired].
  ({Uint8List plaintext, String format, int candidate}) keychainDecrypt({
    required List<int> message,
    required List<String> candidates,
    bool interactive = false,
    String keychainPath = '',
  }) =>
      _storeDecrypt(
        _needs(_keychainDecrypt, scommSmimeAbiMacKeychain),
        message: message,
        candidates: candidates,
        interactive: interactive,
        store: keychainPath,
      );

  ({Uint8List plaintext, String format, int candidate}) _storeDecrypt(
    _TwoOutD f, {
    required List<int> message,
    required List<String> candidates,
    required bool interactive,
    required String store,
  }) {
    final request = jsonEncode({
      'store': store,
      'candidates': candidates,
      'interactive': interactive,
    });
    return using((arena) {
      final m = _copy(arena, message);
      final r = _copy(arena, utf8.encode(request));
      final out = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final det = arena<ffi.Pointer<ffi.Uint8>>();
      final detLen = arena<ffi.Size>();
      final code = f(m.ptr, m.len, r.ptr, r.len, out, outLen, det, detLen);
      if (code != 0) {
        throw ScommSmimeException(code, _readLastError());
      }
      final plaintext = Uint8List.fromList(_take(out.value, outLen.value));
      final details = jsonDecode(
        utf8.decode(_take(det.value, detLen.value)),
      ) as Map<String, Object?>;
      return (
        plaintext: plaintext,
        format: details['format']! as String,
        candidate: details['candidate']! as int,
      );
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

  static ffi.DynamicLibrary _open() => ScommOpenPgp.instance.library;
}
