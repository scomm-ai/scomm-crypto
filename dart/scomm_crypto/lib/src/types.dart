/// One packet of [ScommOpenPgp.inspectPackets]. A field the packet does not
/// have, or that could not be read, is null; a malformed packet has only its
/// [tag].
class OpenPgpPacket {
  const OpenPgpPacket({
    required this.tag,
    this.version,
    this.algorithm,
    this.hash,
    this.cipher,
    this.id,
  });

  /// RFC 9580 packet type.
  final int tag;
  final int? version;

  /// Public-key algorithm id.
  final int? algorithm;
  final int? hash;

  /// Cipher of a password-encrypted session key.
  final int? cipher;

  /// Key id or fingerprint of the recipient (null when hidden) or signer,
  /// lower-case hex.
  final String? id;

  bool get isRecipient => tag == 1;
  bool get isSignature => tag == 2;

  /// A public or secret key or subkey.
  bool get isKey => tag == 5 || tag == 6 || tag == 7 || tag == 14;

  factory OpenPgpPacket.fromJson(Map<String, dynamic> json) => OpenPgpPacket(
        tag: json['tag'] as int,
        version: json['version'] as int?,
        algorithm: json['algorithm'] as int?,
        hash: json['hash'] as int?,
        cipher: json['cipher'] as int?,
        id: json['id'] as String?,
      );
}

/// One signature of a message (DOC-05 TSP-02.08): each is judged alone.
class OpenPgpSignatureDetail {
  const OpenPgpSignatureDetail({
    required this.validity,
    this.keyId,
    this.fingerprint,
    this.publicKeyAlgorithm,
    this.hashAlgorithm,
    this.createdAt,
  });

  /// As [OpenPgpSignatureVerdict.validity].
  final String validity;

  /// The issuer named in the signature, known or not.
  final String? keyId;
  final String? fingerprint;

  /// RFC 9580 algorithm IDs.
  final int? publicKeyAlgorithm;
  final int? hashAlgorithm;
  final DateTime? createdAt;

  bool get isValid => validity == 'valid';

  factory OpenPgpSignatureDetail.fromJson(Map<String, dynamic> json) =>
      OpenPgpSignatureDetail(
        validity: json['validity'] as String? ?? 'malformed',
        keyId: json['key_id'] as String?,
        fingerprint: json['fingerprint'] as String?,
        publicKeyAlgorithm: (json['public_key'] as num?)?.toInt(),
        hashAlgorithm: (json['hash'] as num?)?.toInt(),
        createdAt: switch (json['created_at']) {
          final num t => DateTime.fromMillisecondsSinceEpoch(
              t.toInt() * 1000,
              isUtc: true,
            ),
          _ => null,
        },
      );
}

/// Detached PGP/MIME signature result (`scomm_openpgp_verify_detached`).
/// Validity only: trust comes from the app's pins.
class OpenPgpSignatureVerdict {
  const OpenPgpSignatureVerdict({
    required this.validity,
    required this.weakAlgorithm,
    this.signerFingerprint,
    this.signerPrimaryFingerprint,
    this.signerKeyId,
    this.signatures = const [],
  });

  /// `valid`, `invalid`, `unknown-signer`, `malformed`, `unsupported` (the
  /// engine does not know the algorithm) or `refused` (it knows it and does
  /// not accept it).
  final String validity;

  /// The (sub)key that signed.
  final String? signerFingerprint;

  /// The certificate's primary key; pins are keyed by this.
  final String? signerPrimaryFingerprint;
  final String? signerKeyId;

  /// Weak by today's rules (SHA-1, MD5, DSA); such a signature is refused.
  final bool weakAlgorithm;

  /// Every signature of the message, judged with this key.
  final List<OpenPgpSignatureDetail> signatures;

  bool get isValid => validity == 'valid';

  factory OpenPgpSignatureVerdict.fromJson(Map<String, dynamic> json) {
    return OpenPgpSignatureVerdict(
      validity: json['validity'] as String? ?? 'malformed',
      signerFingerprint: json['signer_fingerprint'] as String?,
      signerPrimaryFingerprint: json['signer_primary_fingerprint'] as String?,
      signerKeyId: json['signer_key_id'] as String?,
      weakAlgorithm: json['weak_algorithm'] as bool? ?? false,
      signatures: [
        for (final raw in json['signatures'] as List? ?? const [])
          if (raw is Map)
            OpenPgpSignatureDetail.fromJson(Map<String, dynamic>.from(raw)),
      ],
    );
  }
}

/// [ScommOpenPgpException.code]: the message was changed or damaged. No key
/// of it opens anything, and nothing of it is released.
const int scommOpenPgpIntegrityFailed = 14;

/// [ScommOpenPgpException.code]: the key or message needs an algorithm that
/// is not supported, or was removed (IDEA, CAST5, Blowfish, Twofish,
/// RIPEMD-160).
const int scommOpenPgpUnsupportedAlgorithm = 5;

class ScommOpenPgpException implements Exception {
  ScommOpenPgpException(this.code, this.message, {this.keyFingerprint});

  final int code;
  final String message;

  /// Upper-case hex primary fingerprint of the recipient certificate that has
  /// no usable encryption key; null for any other error (ABI 12).
  final String? keyFingerprint;

  @override
  String toString() => 'ScommOpenPgpException($code): $message';
}

class OpenPgpIdentityInfo {
  const OpenPgpIdentityInfo({this.name, this.email});

  final String? name;
  final String? email;
}

class OpenPgpSubkeyInspect {
  const OpenPgpSubkeyInspect({
    required this.fingerprint,
    required this.keyId,
    required this.algorithm,
    required this.capabilities,
    this.algorithmId = 0,
  });

  final String fingerprint;
  final String keyId;
  final String algorithm;
  final int algorithmId;
  final List<String> capabilities;
}

class OpenPgpKeyInspect {
  const OpenPgpKeyInspect({
    required this.fingerprint,
    required this.keyId,
    required this.algorithm,
    required this.revoked,
    required this.hasSecret,
    required this.secretEncrypted,
    required this.capabilities,
    required this.identities,
    required this.subkeys,
    this.algorithmId = 0,
    this.createdAt,
    this.expiresAt,
  });

  final String fingerprint;
  final String keyId;
  final String algorithm;
  final int algorithmId;
  final int? createdAt;
  final int? expiresAt;
  final bool revoked;
  final bool hasSecret;
  final bool secretEncrypted;
  final List<String> capabilities;
  final List<OpenPgpIdentityInfo> identities;
  final List<OpenPgpSubkeyInspect> subkeys;

  static bool _isRfc9980(int id) => id >= 30 && id <= 36;

  bool get isPqc =>
      _isRfc9980(algorithmId) ||
      subkeys.any((s) => _isRfc9980(s.algorithmId)) ||
      algorithm.toLowerCase().contains('mldsa') ||
      algorithm.toLowerCase().contains('mlkem') ||
      subkeys.any(
        (s) =>
            s.algorithm.toLowerCase().contains('mldsa') ||
            s.algorithm.toLowerCase().contains('mlkem'),
      );

  bool get isPqcSigning =>
      (algorithmId >= 30 && algorithmId <= 34) ||
      algorithm.toLowerCase().startsWith('openpgp-mldsa') ||
      algorithm.toLowerCase().startsWith('openpgp-slhdsa');

  factory OpenPgpKeyInspect.fromJson(Map<String, dynamic> json) {
    return OpenPgpKeyInspect(
      fingerprint: json['fingerprint'] as String? ?? '',
      keyId: json['key_id'] as String? ?? '',
      algorithm: json['algorithm'] as String? ?? '',
      algorithmId: (json['algorithm_id'] as num?)?.toInt() ?? 0,
      createdAt: (json['created_at'] as num?)?.toInt(),
      expiresAt: (json['expires_at'] as num?)?.toInt(),
      revoked: json['revoked'] as bool? ?? false,
      hasSecret: json['has_secret'] as bool? ?? false,
      secretEncrypted: json['secret_encrypted'] as bool? ?? false,
      capabilities: _stringList(json['capabilities']),
      identities: [
        for (final raw in json['identities'] as List? ?? const [])
          if (raw is Map)
            OpenPgpIdentityInfo(
              name: raw['name'] as String?,
              email: raw['email'] as String?,
            ),
      ],
      subkeys: [
        for (final raw in json['subkeys'] as List? ?? const [])
          if (raw is Map)
            OpenPgpSubkeyInspect(
              fingerprint: raw['fingerprint'] as String? ?? '',
              keyId: raw['key_id'] as String? ?? '',
              algorithm: raw['algorithm'] as String? ?? '',
              algorithmId: (raw['algorithm_id'] as num?)?.toInt() ?? 0,
              capabilities: _stringList(raw['capabilities']),
            ),
      ],
    );
  }
}

/// Generate profile. Matches C ABI `profile` on `scomm_openpgp_generate`.
enum OpenPgpKeyProfile {
  classicalCv25519(0),
  rfc9980MlDsa65(1),

  /// RFC 9580 Ed25519/X25519. Personal Security default when the native
  /// library accepts profile id 2.
  rfc9580Classical(2),

  /// ABI 7: NIST curves; the first three use v4, the last three v6.
  classicalP256(3),
  classicalP384(4),
  classicalP521(5),
  rfc9580P256(6),
  rfc9580P384(7),
  rfc9580P521(8),

  /// ABI 10, "High": ML-DSA-87+Ed448 and ML-KEM-1024+X448 (v6).
  rfc9980MlDsa87(9);

  const OpenPgpKeyProfile(this.wire);
  final int wire;
}

List<String> _stringList(Object? raw) {
  if (raw is! List) return const [];
  return [for (final e in raw) e.toString()];
}
