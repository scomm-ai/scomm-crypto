class ScommSmimeException implements Exception {
  ScommSmimeException(this.code, this.message, {this.evidence});

  final int code;
  final String message;

  /// Optional sanitized evidence from the failed native operation.
  final Map<String, Object?>? evidence;

  @override
  String toString() => 'ScommSmimeException($code): $message';
}

class SmimeCertInspect {
  const SmimeCertInspect({
    required this.fingerprint,
    required this.serial,
    required this.algorithm,
    required this.usage,
    required this.hasSecret,
    required this.pqc,
    this.email,
    this.subject = '',
    this.legacyKeyIds = const [],
    this.spkiB64 = '',
    this.keyFingerprint = '',
    this.certificateMatches = false,
  });

  final String fingerprint;
  final String serial;
  final String algorithm;
  final String usage;
  final bool hasSecret;
  final bool pqc;
  final String? email;
  final String subject;

  /// Earlier IDs of this key (an ML-DSA key before it gained a
  /// certificate); references to them still mean this key.
  final List<String> legacyKeyIds;

  /// The public key as SubjectPublicKeyInfo DER, base64; empty when the entry
  /// has none (ABI 28).
  final String spkiB64;

  /// Uppercase hex; the same with or without a certificate and across
  /// certificates, so a saved contact knows the key by it (ABI 28).
  final String keyFingerprint;

  /// False when the entry's certificate is for another key or cannot be read:
  /// mail would go to a key that [keyFingerprint] does not name (ABI 28).
  final bool certificateMatches;

  bool get isSigning => usage == 'signing';
  bool get isEncryption => usage == 'encryption';

  factory SmimeCertInspect.fromJson(Map<String, dynamic> json) {
    return SmimeCertInspect(
      fingerprint: json['fingerprint'] as String? ?? '',
      serial: json['serial'] as String? ?? '',
      algorithm: json['algorithm'] as String? ?? '',
      usage: json['usage'] as String? ?? 'encryption',
      hasSecret: json['has_secret'] as bool? ?? false,
      pqc: json['pqc'] as bool? ?? false,
      email: json['email'] as String?,
      subject: json['subject'] as String? ?? '',
      legacyKeyIds: [
        for (final id in json['legacy_key_ids'] as List? ?? const [])
          if (id is String) id,
      ],
      spkiB64: json['spki_b64'] as String? ?? '',
      keyFingerprint: json['key_fingerprint'] as String? ?? '',
      certificateMatches: json['certificate_matches'] as bool? ?? false,
    );
  }
}

class SmimeKeyInspect {
  const SmimeKeyInspect({
    required this.algorithm,
    required this.isPqc,
    required this.isPqcSigning,
    required this.identities,
  });

  final String algorithm;
  final bool isPqc;
  final bool isPqcSigning;
  final List<SmimeCertInspect> identities;

  factory SmimeKeyInspect.fromJson(Map<String, dynamic> json) {
    return SmimeKeyInspect(
      algorithm: json['algorithm'] as String? ?? '',
      isPqc: json['is_pqc'] as bool? ?? false,
      isPqcSigning: json['is_pqc_signing'] as bool? ?? false,
      identities: [
        for (final raw in json['identities'] as List? ?? const [])
          if (raw is Map)
            SmimeCertInspect.fromJson(Map<String, dynamic>.from(raw)),
      ],
    );
  }
}

/// Matches C ABI `profile` on `scomm_smime_generate`.
enum SmimeKeyProfile {
  classical(0),
  pqcCms(1),

  /// ABI 4: only the `smime-mlkem768-x25519` encryption entry.
  pqcEncryption(2),

  /// ABI 4: only the `pqc-mldsa65` signing entry, with its certificate.
  pqcSigning(3),

  /// ABI 8: NIST curve profiles with ECDSA signing and ECDH encryption.
  classicalP256(4),
  classicalP384(5),
  classicalP521(6),

  /// ABI 24, "High": only the `smime-mlkem1024-x448` encryption entry.
  pqcEncryptionHigh(7),

  /// ABI 24, "High": only the `pqc-mldsa87` signing entry, with its
  /// certificate.
  pqcSigningHigh(8);

  const SmimeKeyProfile(this.wire);
  final int wire;
}

class SmimeMessageInspect {
  const SmimeMessageInspect({
    required this.encrypted,
    required this.signed,
    required this.pqc,
    required this.classicalRecipient,
    required this.algorithm,
  });

  final bool encrypted;
  final bool signed;
  final bool pqc;

  /// The content key is also wrapped to a classical recipient.
  final bool classicalRecipient;
  final String algorithm;

  factory SmimeMessageInspect.fromJson(Map<String, dynamic> json) {
    return SmimeMessageInspect(
      encrypted: json['encrypted'] as bool? ?? false,
      signed: json['signed'] as bool? ?? false,
      pqc: json['pqc'] as bool? ?? false,
      classicalRecipient: json['classical_recipient'] as bool? ?? false,
      algorithm: json['algorithm'] as String? ?? '',
    );
  }
}

/// Signature math, apart from trust (ABI 3, `scomm_smime_verify_detached`).
enum SmimeValidity {
  valid,
  invalid,
  unknownSigner,
  malformed,

  /// The engine does not know the algorithm, so it checked nothing.
  unsupported,

  /// The engine knows the algorithm and does not accept it (MD5).
  refused,
}

/// Path B result for the signer certificate.
enum SmimeChain {
  trustedRoot,

  /// Chains to an organization anchor the app loaded with
  /// [ScommSmime.setOrgAnchors]; its id is the verdict's `orgAnchorId`.
  trustedOrgAnchor,
  untrustedRoot,
  noChain,
  expired,
  notYetValid,
  wrongPurpose,

  /// The operating system knows the CA and refuses it.
  refusedBySystem,
}

SmimeValidity _validity(Object? v) => switch (v) {
  'valid' => SmimeValidity.valid,
  'invalid' => SmimeValidity.invalid,
  'unknown-signer' => SmimeValidity.unknownSigner,
  'unsupported' => SmimeValidity.unsupported,
  'refused' => SmimeValidity.refused,
  _ => SmimeValidity.malformed,
};

SmimeChain _chain(Object? v) => switch (v) {
  'trusted-root' => SmimeChain.trustedRoot,
  'trusted-org-anchor' => SmimeChain.trustedOrgAnchor,
  'untrusted-root' => SmimeChain.untrustedRoot,
  'expired' => SmimeChain.expired,
  'not-yet-valid' => SmimeChain.notYetValid,
  'wrong-purpose' => SmimeChain.wrongPurpose,
  'refused-by-system' => SmimeChain.refusedBySystem,
  _ => SmimeChain.noChain,
};

/// Who vouches for a trusted chain.
enum SmimeTrustSource {
  /// The operating system's own list.
  system,

  /// A CA added to the operating system's list on this device.
  systemAdded,

  /// Scomm's built-in list, for a CA the system does not know.
  builtIn,

  /// An organization anchor ([ScommSmime.setOrgAnchors]).
  organization,
}

SmimeTrustSource? _trustSource(Object? v) => switch (v) {
  'system' => SmimeTrustSource.system,
  'system-added' => SmimeTrustSource.systemAdded,
  'built-in' => SmimeTrustSource.builtIn,
  'organization' => SmimeTrustSource.organization,
  _ => null,
};

DateTime? _unixTime(Object? v) => v is num
    ? DateTime.fromMillisecondsSinceEpoch(v.toInt() * 1000, isUtc: true)
    : null;

List<String> _strings(Object? v) => [
  for (final s in v as List? ?? const [])
    if (s is String) s,
];

enum SmimeRevocationStatus { notChecked, good, revoked }

/// Where the deciding CRL or OCSP response came from.
enum SmimeRevocationSource {
  /// Carried in the signed message (RFC 5940).
  message,

  /// Added by the user ([ScommSmime.addRevocation]).
  imported,

  /// Fetched online with the user's opt-in.
  fetched,

  /// Known to the operating system.
  system,
}

/// A certificate's revocation status from CRLs and OCSP responses, checked
/// offline by the engine (ABI 13) and only for a trusted chain.
class SmimeRevocation {
  const SmimeRevocation({
    required this.status,
    this.reason,
    this.revokedAt,
    this.source,
    this.kind,
    this.updatedAt,
  });

  static const notChecked = SmimeRevocation(
    status: SmimeRevocationStatus.notChecked,
  );

  final SmimeRevocationStatus status;

  /// RFC 5280 reason name (`keyCompromise`, …) when revoked and given.
  final String? reason;
  final DateTime? revokedAt;
  final SmimeRevocationSource? source;

  /// `crl` or `ocsp`.
  final String? kind;

  /// The deciding CRL's or response's thisUpdate.
  final DateTime? updatedAt;

  bool get isRevoked => status == SmimeRevocationStatus.revoked;

  /// From the `revocation` and `revocation_details` members of a verdict
  /// or certificate check; engines before ABI 13 give not checked.
  factory SmimeRevocation.fromJson(Object? status, Object? details) {
    final d = details is Map ? details : const {};
    final s = switch (status) {
      'good' => SmimeRevocationStatus.good,
      'revoked' => SmimeRevocationStatus.revoked,
      _ => SmimeRevocationStatus.notChecked,
    };
    if (s == SmimeRevocationStatus.notChecked) return notChecked;
    return SmimeRevocation(
      status: s,
      reason: d['reason'] as String?,
      revokedAt: _unixTime(d['revoked_at']),
      source: switch (d['source']) {
        'message' => SmimeRevocationSource.message,
        'imported' => SmimeRevocationSource.imported,
        'fetched' => SmimeRevocationSource.fetched,
        'system' => SmimeRevocationSource.system,
        _ => null,
      },
      kind: d['kind'] as String?,
      updatedAt: _unixTime(d['updated_at']),
    );
  }
}

/// One signer of a message (DOC-05 TSP-02.08): each is judged alone.
class SmimeSignerDetail {
  const SmimeSignerDetail({
    required this.validity,
    this.hybrid = false,
    this.name,
    this.emails = const [],
    this.fingerprint,
    this.certPem,
    this.chain,
    this.emailMatch,
    this.weakAlgorithm = false,
    this.digestOid,
    this.signatureOid,
    this.signingTime,
  });

  final SmimeValidity validity;

  /// A classical and a post-quantum signature of the same identity, which
  /// count as one signer.
  final bool hybrid;
  final String? name;

  /// The addresses in the signer's certificate, lower case.
  final List<String> emails;

  /// As [SmimeSignatureVerdict.signerFingerprint].
  final String? fingerprint;
  final String? certPem;

  /// Null when the message carries no certificate for this signer.
  final SmimeChain? chain;
  final bool? emailMatch;
  final bool weakAlgorithm;
  final String? digestOid;
  final String? signatureOid;
  final DateTime? signingTime;

  bool get isValid => validity == SmimeValidity.valid;

  factory SmimeSignerDetail.fromJson(Map<String, dynamic> json) =>
      SmimeSignerDetail(
        validity: _validity(json['validity']),
        hybrid: json['hybrid'] as bool? ?? false,
        name: json['name'] as String?,
        emails: _strings(json['emails']),
        fingerprint: json['fingerprint'] as String?,
        certPem: json['cert_pem'] as String?,
        chain: json['chain'] == null ? null : _chain(json['chain']),
        emailMatch: json['email_match'] as bool?,
        weakAlgorithm: json['weak_algorithm'] as bool? ?? false,
        digestOid: json['digest_oid'] as String?,
        signatureOid: json['signature_oid'] as String?,
        signingTime: _unixTime(json['signing_time']),
      );
}

/// The verdict on a message. The signer that names the sender speaks for
/// it; [signers] lists each one. `verified` is the app's decision from this plus
/// its own pins; validity alone never means trusted.
class SmimeSignatureVerdict {
  const SmimeSignatureVerdict({
    required this.validity,
    required this.chain,
    required this.weakAlgorithm,
    this.format,
    this.signerFingerprint,
    this.signerCertPem,
    this.encryptionCertPem,
    this.orgAnchorId,
    this.chainTopCaPem,
    this.emailMatch,
    this.certificateExpiredNow = false,
    this.caCertsPem = const [],
    this.revocation = SmimeRevocation.notChecked,
    this.issuerCertPem,
    this.pqSignerCertPem,
    this.chainDetail,
    this.signingTime,
    this.smimeCapabilities = const [],
    this.trustSource,
    this.signers = const [],
  });

  final SmimeValidity validity;

  /// `s1` (SignedData) or `s0` (legacy Scomm); null when not a signature.
  final String? format;

  /// Lowercase hex SHA-256 of the signer's SubjectPublicKeyInfo; the same
  /// for S0 and S1, and the value pins are keyed by.
  final String? signerFingerprint;
  final String? signerCertPem;

  /// The certificate the signer asks replies to be encrypted to
  /// (`id-aa-encrypKeyPref`, else the msOE attribute), when the signature
  /// carries it. Null otherwise.
  final String? encryptionCertPem;
  final SmimeChain chain;

  /// Who vouches for a trusted [chain].
  final SmimeTrustSource? trustSource;

  /// Every signer of the message, in its order.
  final List<SmimeSignerDetail> signers;

  /// The organization anchor behind [SmimeChain.trustedOrgAnchor].
  final String? orgAnchorId;

  /// For an untrusted chain: the topmost CA certificate the message
  /// carries above the signer (PEM), which the user may trust as an
  /// organization anchor.
  final String? chainTopCaPem;

  /// Null when no sender was given or there is no certificate.
  final bool? emailMatch;
  final bool weakAlgorithm;

  /// The signer's certificate has expired by now, though the chain was
  /// judged at an earlier time (ABI 12).
  final bool certificateExpiredNow;

  /// The CA certificates (PEM) the message carries, for
  /// [ScommSmime.addIntermediates] (ABI 12). Never trusted by themselves.
  final List<String> caCertsPem;

  /// The signer certificate's revocation status (ABI 13).
  final SmimeRevocation revocation;

  /// The certificate that issued the signer's (PEM) when the chain is
  /// trusted: what an OCSP request names (ABI 13).
  final String? issuerCertPem;

  /// The ML-DSA-65 signer's certificate (PEM) when the message carries the
  /// hybrid pair, both signatures verified (ABI 16, audit S3).
  final String? pqSignerCertPem;

  /// Why an [SmimeChain.untrustedRoot] chain is untrusted (ABI 17):
  /// `chain_incomplete` (an issuer is missing), `self_signed` or
  /// `unknown_ca` (a root not in the trust store). Null otherwise.
  final String? chainDetail;

  /// The signingTime the signer claims (ABI 17). Information only: the
  /// chain is judged at arrival time.
  final DateTime? signingTime;

  /// The signer's SMIMECapabilities, dotted OIDs in its order of
  /// preference (ABI 17). Empty when the signature lists none.
  final List<String> smimeCapabilities;

  /// A classical and a post-quantum signature, both verified.
  bool get isHybrid => pqSignerCertPem != null;

  bool get isValid => validity == SmimeValidity.valid;
  bool get isLegacy => format == 's0';

  factory SmimeSignatureVerdict.fromJson(Map<String, dynamic> json) {
    return SmimeSignatureVerdict(
      validity: _validity(json['validity']),
      format: json['format'] as String?,
      signerFingerprint: json['signer_fingerprint'] as String?,
      signerCertPem: json['signer_cert_pem'] as String?,
      encryptionCertPem: json['encryption_cert_pem'] as String?,
      orgAnchorId: json['org_anchor_id'] as String?,
      chainTopCaPem: json['chain_top_ca_pem'] as String?,
      chain: _chain(json['chain']),
      emailMatch: json['email_match'] as bool?,
      weakAlgorithm: json['weak_algorithm'] as bool? ?? false,
      certificateExpiredNow: json['certificate_expired_now'] as bool? ?? false,
      revocation: SmimeRevocation.fromJson(
        json['revocation'],
        json['revocation_details'],
      ),
      issuerCertPem: json['issuer_cert_pem'] as String?,
      pqSignerCertPem: json['pq_signer_cert_pem'] as String?,
      chainDetail: json['chain_detail'] as String?,
      signingTime: _unixTime(json['signing_time']),
      smimeCapabilities: _strings(json['smime_capabilities']),
      caCertsPem: _strings(json['ca_certs_pem']),
      trustSource: _trustSource(json['trust_source']),
      signers: [
        for (final raw in json['signers'] as List? ?? const [])
          if (raw is Map)
            SmimeSignerDetail.fromJson(Map<String, dynamic>.from(raw)),
      ],
    );
  }
}

/// `scomm_smime_check_certificate` purposes.
enum SmimeCertPurpose {
  signing(0),
  encryption(1);

  const SmimeCertPurpose(this.wire);
  final int wire;
}

class SmimeCertCheck {
  const SmimeCertCheck({
    required this.chain,
    this.emailMatch,
    this.orgAnchorId,
    this.revocation = SmimeRevocation.notChecked,
    this.issuerCertPem,
    this.trustSource,
  });

  final SmimeChain chain;
  final bool? emailMatch;

  /// The organization anchor behind [SmimeChain.trustedOrgAnchor].
  final String? orgAnchorId;

  /// As in [SmimeSignatureVerdict.revocation], from the data the app added.
  final SmimeRevocation revocation;

  /// As in [SmimeSignatureVerdict.issuerCertPem].
  final String? issuerCertPem;

  /// Who vouches for a trusted [chain].
  final SmimeTrustSource? trustSource;

  factory SmimeCertCheck.fromJson(Map<String, dynamic> json) {
    return SmimeCertCheck(
      chain: _chain(json['chain']),
      orgAnchorId: json['org_anchor_id'] as String?,
      emailMatch: json['email_match'] as bool?,
      revocation: SmimeRevocation.fromJson(
        json['revocation'],
        json['revocation_details'],
      ),
      issuerCertPem: json['issuer_cert_pem'] as String?,
      trustSource: _trustSource(json['trust_source']),
    );
  }
}

/// Certificate details read natively (ABI 3, `scomm_smime_cert_info`).
/// Fields and strings match the app's former Dart `X509CertInfo`.
class SmimeCertificateInfo {
  const SmimeCertificateInfo({
    required this.version,
    required this.serialHex,
    required this.subjectDn,
    required this.issuerDn,
    required this.notBefore,
    required this.notAfter,
    required this.publicKeyAlgorithm,
    required this.keyBits,
    required this.sha1Hex,
    required this.sha256Hex,
    required this.spkiSha256Hex,
    required this.isSelfSigned,
    required this.keyUsages,
    required this.extendedKeyUsages,
    this.subjectKeyIdentifier,
    this.emailAddress,
    this.emailAddresses = const [],
    this.commonName,
    this.policyOids = const [],
    this.ocspUrls = const [],
    this.crlUrls = const [],
    this.caIssuerUrls = const [],
    this.canEncrypt = false,
    this.canSign = false,
    this.spkiB64 = '',
  });

  final int version;
  final String serialHex;
  final String subjectDn;
  final String issuerDn;
  final DateTime notBefore;
  final DateTime notAfter;
  final String publicKeyAlgorithm;
  final int keyBits;
  final String sha1Hex;
  final String sha256Hex;

  /// The pin fingerprint, as in [SmimeSignatureVerdict.signerFingerprint].
  final String spkiSha256Hex;
  final bool isSelfSigned;
  final List<String> keyUsages;
  final List<String> extendedKeyUsages;
  final String? subjectKeyIdentifier;
  final String? emailAddress;

  /// Every address the certificate names, lower case.
  final List<String> emailAddresses;
  final String? commonName;

  /// certificatePolicies OIDs, dotted (ABI 12). The CA/Browser Forum S/MIME
  /// Baseline Requirements put the validation type here.
  final List<String> policyOids;

  /// OCSP responder URLs from the certificate (ABI 13).
  final List<String> ocspUrls;

  /// CRL distribution point URLs (ABI 13).
  final List<String> crlUrls;

  /// Authority Information Access caIssuers URLs: where the issuing CA
  /// certificate can be fetched (ABI 17).
  final List<String> caIssuerUrls;

  /// Whether mail can be encrypted to this certificate: the engine writes to
  /// its key type and its usages allow it (ABI 26).
  final bool canEncrypt;

  /// Whether its key may sign mail, by key type and key usage (ABI 27).
  final bool canSign;

  /// The SubjectPublicKeyInfo DER exactly as in the certificate, base64
  /// (ABI 28).
  final String spkiB64;

  factory SmimeCertificateInfo.fromJson(Map<String, dynamic> json) {
    DateTime time(Object? v) => DateTime.fromMillisecondsSinceEpoch(
      ((v as num?) ?? 0).toInt() * 1000,
      isUtc: true,
    );
    return SmimeCertificateInfo(
      version: (json['version'] as num?)?.toInt() ?? 0,
      serialHex: json['serial_hex'] as String? ?? '',
      subjectDn: json['subject_dn'] as String? ?? '',
      issuerDn: json['issuer_dn'] as String? ?? '',
      notBefore: time(json['not_before']),
      notAfter: time(json['not_after']),
      publicKeyAlgorithm: json['public_key_algorithm'] as String? ?? '',
      keyBits: (json['key_bits'] as num?)?.toInt() ?? 0,
      sha1Hex: json['sha1_hex'] as String? ?? '',
      sha256Hex: json['sha256_hex'] as String? ?? '',
      spkiSha256Hex: json['spki_sha256_hex'] as String? ?? '',
      isSelfSigned: json['is_self_signed'] as bool? ?? false,
      keyUsages: _strings(json['key_usages']),
      extendedKeyUsages: _strings(json['extended_key_usages']),
      subjectKeyIdentifier: json['subject_key_identifier'] as String?,
      emailAddress: json['email_address'] as String?,
      emailAddresses: _strings(json['email_addresses']),
      commonName: json['common_name'] as String?,
      policyOids: _strings(json['policy_oids']),
      ocspUrls: _strings(json['ocsp_urls']),
      crlUrls: _strings(json['crl_urls']),
      caIssuerUrls: _strings(json['ca_issuer_urls']),
      canEncrypt: json['can_encrypt'] as bool? ?? false,
      canSign: json['can_sign'] as bool? ?? false,
      spkiB64: json['spki_b64'] as String? ?? '',
    );
  }
}

/// One certificate from [ScommSmime.importFiles].
class SmimeImportedCertificate {
  const SmimeImportedCertificate({
    required this.certPem,
    required this.spkiB64,
    required this.isCa,
    required this.keyAlgorithm,
    this.hasPrivateKey = false,
  });

  final String certPem;
  final String spkiB64;

  /// basicConstraints cA (or keyCertSign). Never trusted because of this.
  final bool isCa;

  /// `rsa`, `ec`, `ed25519`, `ed448`, `dsa` or `other`.
  final String keyAlgorithm;

  /// The files hold its private key, which stays in the engine.
  final bool hasPrivateKey;

  factory SmimeImportedCertificate.fromJson(Map<String, dynamic> json) {
    return SmimeImportedCertificate(
      certPem: json['cert_pem'] as String? ?? '',
      spkiB64: json['spki_b64'] as String? ?? '',
      isCa: json['is_ca'] as bool? ?? false,
      keyAlgorithm: json['key_algorithm'] as String? ?? 'other',
      hasPrivateKey: json['has_private_key'] as bool? ?? false,
    );
  }
}

/// [ScommSmime.importFiles] result: personal certificates first.
class SmimeImportResult {
  const SmimeImportResult({
    required this.certificates,
    required this.unmatchedKeys,
  });

  final List<SmimeImportedCertificate> certificates;

  /// Private keys that belong to none of the certificates.
  final int unmatchedKeys;

  factory SmimeImportResult.fromJson(Map<String, dynamic> json) {
    return SmimeImportResult(
      certificates: [
        for (final raw in json['certificates'] as List? ?? const [])
          if (raw is Map)
            SmimeImportedCertificate.fromJson(Map<String, dynamic>.from(raw)),
      ],
      unmatchedKeys: (json['unmatched_keys'] as num?)?.toInt() ?? 0,
    );
  }
}
