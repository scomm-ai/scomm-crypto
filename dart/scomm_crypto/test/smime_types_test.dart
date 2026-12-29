// ABI 3 result types (task 3.6), parsed from the JSON the native side
// writes (`crates/scomm-smime-ffi/src/lib.rs`).

import 'package:test/test.dart';
import 'package:scomm_crypto/scomm_smime.dart';

void main() {
  test('verdict keeps validity apart from trust', () {
    final v = SmimeSignatureVerdict.fromJson({
      'validity': 'valid',
      'format': 's1',
      'signer_fingerprint': 'ab' * 32,
      'signer_cert_pem': '-----BEGIN CERTIFICATE-----\n...',
      'chain': 'untrusted-root',
      'email_match': true,
      'weak_algorithm': false,
      'revocation': 'not-checked',
    });
    expect(v.isValid, isTrue);
    expect(v.chain, SmimeChain.untrustedRoot);
    expect(v.emailMatch, isTrue);
    expect(v.isLegacy, isFalse);
    expect(v.signerFingerprint, 'ab' * 32);
    expect(v.revocation.status, SmimeRevocationStatus.notChecked);
  });

  test('every signer and who vouches for the chain are read', () {
    final v = SmimeSignatureVerdict.fromJson({
      'validity': 'valid',
      'chain': 'trusted-root',
      'trust_source': 'system-added',
      'signers': [
        {
          'validity': 'valid',
          'name': 'Bob',
          'emails': ['bob@example.com'],
          'chain': 'trusted-root',
          'signing_time': 1700000000,
        },
        {'validity': 'refused', 'emails': <String>[], 'chain': null},
      ],
    });
    expect(v.trustSource, SmimeTrustSource.systemAdded);
    expect(v.signers.first.emails, ['bob@example.com']);
    expect(v.signers.first.signingTime, DateTime.utc(2023, 11, 14, 22, 13, 20));
    expect(v.signers.last.validity, SmimeValidity.refused);
    expect(v.signers.last.chain, isNull);
    expect(
      SmimeCertCheck.fromJson({'chain': 'x', 'trust_source': null}).trustSource,
      isNull,
    );
  });

  test('revocation details are read (ABI 13)', () {
    final v = SmimeSignatureVerdict.fromJson({
      'validity': 'valid',
      'chain': 'trusted-root',
      'revocation': 'revoked',
      'revocation_details': {
        'reason': 'keyCompromise',
        'revoked_at': 1700000000,
        'source': 'message',
        'kind': 'ocsp',
        'updated_at': 1700000100,
      },
      'issuer_cert_pem': 'ISSUER',
    });
    expect(v.revocation.isRevoked, isTrue);
    expect(v.revocation.reason, 'keyCompromise');
    expect(v.revocation.revokedAt, DateTime.utc(2023, 11, 14, 22, 13, 20));
    expect(v.revocation.source, SmimeRevocationSource.message);
    expect(v.revocation.kind, 'ocsp');
    expect(v.issuerCertPem, 'ISSUER');
    final c = SmimeCertCheck.fromJson({
      'chain': 'trusted-root',
      'revocation': 'good',
      'revocation_details': {'source': 'fetched', 'kind': 'crl'},
    });
    expect(c.revocation.status, SmimeRevocationStatus.good);
    expect(c.revocation.source, SmimeRevocationSource.fetched);
  });

  test('every native validity and chain name maps', () {
    const validity = {
      'valid': SmimeValidity.valid,
      'invalid': SmimeValidity.invalid,
      'unknown-signer': SmimeValidity.unknownSigner,
      'malformed': SmimeValidity.malformed,
      'unsupported': SmimeValidity.unsupported,
      'refused': SmimeValidity.refused,
    };
    const chain = {
      'trusted-root': SmimeChain.trustedRoot,
      'untrusted-root': SmimeChain.untrustedRoot,
      'no-chain': SmimeChain.noChain,
      'expired': SmimeChain.expired,
      'not-yet-valid': SmimeChain.notYetValid,
      'wrong-purpose': SmimeChain.wrongPurpose,
      'refused-by-system': SmimeChain.refusedBySystem,
    };
    for (final e in validity.entries) {
      expect(
        SmimeSignatureVerdict.fromJson({'validity': e.key}).validity,
        e.value,
      );
    }
    for (final e in chain.entries) {
      expect(SmimeCertCheck.fromJson({'chain': e.key}).chain, e.value);
    }
  });

  test('a malformed or unknown verdict is never valid', () {
    final v = SmimeSignatureVerdict.fromJson({
      'validity': 'malformed',
      'format': null,
      'chain': 'no-chain',
      'email_match': null,
      'weak_algorithm': false,
    });
    expect(v.isValid, isFalse);
    expect(v.format, isNull);
    expect(v.emailMatch, isNull);
    expect(
      SmimeSignatureVerdict.fromJson({'validity': 'something new'}).isValid,
      isFalse,
    );
  });

  test('legacy S0 verdict', () {
    final v = SmimeSignatureVerdict.fromJson({
      'validity': 'valid',
      'format': 's0',
      'signer_fingerprint': 'cd' * 32,
      'chain': 'no-chain',
      'weak_algorithm': false,
    });
    expect(v.isLegacy, isTrue);
    expect(v.signerCertPem, isNull);
  });

  test('certificate info keeps the former X509CertInfo fields', () {
    final i = SmimeCertificateInfo.fromJson({
      'version': 3,
      'serial_hex': 'A1B2C',
      'subject_dn': 'C=DE, O=Example GmbH, CN=Carol Example',
      'issuer_dn': 'CN=Test Root',
      'not_before': 1704067200,
      'not_after': 2019686400,
      'public_key_algorithm': 'rsaEncryption',
      'key_bits': 2048,
      'sha1_hex': 'AA' * 20,
      'sha256_hex': 'BB' * 32,
      'spki_sha256_hex': 'cc' * 32,
      'is_self_signed': false,
      'key_usages': ['Digital Signature', 'Key Encipherment'],
      'extended_key_usages': ['E-mail Protection'],
      'subject_key_identifier': null,
      'email_address': 'carol@example.com',
      'common_name': 'Carol Example',
    });
    expect(i.notBefore, DateTime.utc(2024));
    expect(i.notAfter, DateTime.utc(2034));
    expect(i.keyUsages, ['Digital Signature', 'Key Encipherment']);
    expect(i.subjectKeyIdentifier, isNull);
    expect(i.emailAddress, 'carol@example.com');
    expect(i.spkiSha256Hex, 'cc' * 32);
    // An engine before ABI 26 (27 for signing) does not say.
    expect(i.canEncrypt, isFalse);
    expect(SmimeCertificateInfo.fromJson({'can_encrypt': true}).canEncrypt, isTrue);
    expect(i.canSign, isFalse);
    expect(SmimeCertificateInfo.fromJson({'can_sign': true}).canSign, isTrue);
  });

  test('key info carries legacy key IDs', () {
    final c = SmimeCertInspect.fromJson({
      'fingerprint': 'NEW',
      'usage': 'signing',
      'legacy_key_ids': ['OLD'],
    });
    expect(c.legacyKeyIds, ['OLD']);
    expect(
      SmimeCertInspect.fromJson({'fingerprint': 'X'}).legacyKeyIds,
      isEmpty,
    );
  });

  test('ABI 17 signer details are read and default when absent', () {
    final v = SmimeSignatureVerdict.fromJson({
      'validity': 'valid',
      'chain': 'untrusted-root',
      'chain_detail': 'chain_incomplete',
      'signing_time': 1796905820,
      'smime_capabilities': ['2.16.840.1.101.3.4.1.42', 7],
    });
    expect(v.chainDetail, 'chain_incomplete');
    expect(v.signingTime, DateTime.utc(2026, 12, 10, 12, 30, 20));
    expect(v.smimeCapabilities, ['2.16.840.1.101.3.4.1.42']);
    final old = SmimeSignatureVerdict.fromJson({
      'validity': 'valid',
      'chain': 'trusted-root',
    });
    expect(old.chainDetail, isNull);
    expect(old.signingTime, isNull);
    expect(old.smimeCapabilities, isEmpty);
    final cert = SmimeCertificateInfo.fromJson({
      'ca_issuer_urls': ['http://ca.example/issuer.crt'],
    });
    expect(cert.caIssuerUrls, ['http://ca.example/issuer.crt']);
  });

  test('certificate purposes match the C ABI', () {
    expect(SmimeCertPurpose.signing.wire, 0);
    expect(SmimeCertPurpose.encryption.wire, 1);
  });

  test('key profiles match the C ABI', () {
    expect(SmimeKeyProfile.classical.wire, 0);
    expect(SmimeKeyProfile.pqcCms.wire, 1);
    expect(SmimeKeyProfile.pqcEncryption.wire, 2);
    expect(SmimeKeyProfile.pqcSigning.wire, 3);
  });

  test('import result (ABI 6) keeps personal and CA certificates apart', () {
    final r = SmimeImportResult.fromJson({
      'certificates': [
        {
          'cert_pem': 'leaf',
          'spki_b64': 'AA==',
          'is_ca': false,
          'key_algorithm': 'rsa',
          'has_private_key': true,
        },
        {
          'cert_pem': 'root',
          'spki_b64': 'CC==',
          'is_ca': true,
          'key_algorithm': 'rsa',
        },
      ],
      'unmatched_keys': 1,
    });
    expect(r.unmatchedKeys, 1);
    expect(r.certificates.first.hasPrivateKey, isTrue);
    expect(r.certificates.last.isCa, isTrue);
    expect(r.certificates.last.hasPrivateKey, isFalse);
  });
}
