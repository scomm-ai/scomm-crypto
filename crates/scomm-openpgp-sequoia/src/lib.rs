//! Sequoia backend. Sequoia types stay inside this crate.

use std::io::{self, Write};

use sequoia_openpgp::armor::{self, Kind as SequoiaArmorKind};
use sequoia_openpgp::cert::prelude::*;
use sequoia_openpgp::crypto::{mpi, Password};
use sequoia_openpgp::parse::Parse;
use sequoia_openpgp::policy::StandardPolicy;
use sequoia_openpgp::serialize::stream::{Armorer, Encryptor, LiteralWriter, Message, Signer};
use sequoia_openpgp::serialize::{Serialize, SerializeInto};
use sequoia_openpgp::cert::CipherSuite;
use sequoia_openpgp::packet::signature::SignatureBuilder;
use sequoia_openpgp::packet::{key, Key};
use sequoia_openpgp::types::{
    AEADAlgorithm, Curve, Features, KeyFlags, PublicKeyAlgorithm, RevocationStatus, SignatureType,
    SymmetricAlgorithm,
};
use sequoia_openpgp::Cert;
use sequoia_openpgp::KeyHandle;
use sequoia_openpgp::Profile;
use scomm_openpgp_core::*;

use checked::CheckedSigner;

mod checked;
mod decrypt;
mod export;
mod extend;
pub use export::export_secret;
mod inspect;
pub use decrypt::{
    decrypt, verify_detached_with_details, DecryptOutcome, DetachedVerification, SignatureDetail,
};
pub use inspect::{inspect_public_envelope, PublicEnvelope, PublicPacket};
mod packets;
pub use packets::{inspect_packets, refuse_removed_algorithms, PacketHead};
mod policy;
mod pop;
mod secret;
mod v3_mlkem1024;

pub use policy::{decrypt_policy, generate_policy};
pub use secret::{
    decryption_key_ids, join_certificates, message_recipients, secret_fingerprints, JoinedCertificate,
    MessageRecipients, SecretCert,
};

const ALG_ML_DSA_65_ED25519: u8 = 30;
const ALG_ML_DSA_87_ED448: u8 = 31;
const ALG_SLH_DSA_128S: u8 = 32;
const ALG_SLH_DSA_128F: u8 = 33;
const ALG_SLH_DSA_256S: u8 = 34;
const ALG_ML_KEM_768_X25519: u8 = 35;
const ALG_ML_KEM_1024_X448: u8 = 36;
const ALG_LIBREPGP_KYBER_768: u8 = 105;
const ALG_LIBREPGP_KYBER_1024: u8 = 106;

pub struct SequoiaOpenPgp;

impl SequoiaOpenPgp {
    pub fn new() -> Self {
        Self
    }
}

impl Default for SequoiaOpenPgp {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenPgpProvider for SequoiaOpenPgp {
    fn rfc9980_ready(&self) -> bool {
        CipherSuite::MLDSA65_Ed25519.is_supported().is_ok()
            && PublicKeyAlgorithm::MLKEM768_X25519.is_supported()
    }

    fn inspect_key(&self, key: &[u8]) -> Result<OpenPgpKeyInfo> {
        let cert = parse_cert(key)?;
        reject_librepgp(&cert)?;
        inspect::key_info(&cert, &decrypt_policy())
    }

    fn generate_key(&self, options: &GenerateKeyOptions) -> Result<GeneratedKey> {
        if options.userid.trim().is_empty() {
            return Err(OpenPgpError::InvalidArgument(
                "userid is required (e.g. Name <user@example.com>)".into(),
            ));
        }
        if !options.sign && !options.encrypt {
            return Err(OpenPgpError::InvalidArgument(
                "choose signing, encryption, or both".into(),
            ));
        }
        // CertBuilder::general_purpose's layout, with only the subkeys asked
        // for: a certification-only primary, then a signing and/or an
        // encryption subkey. An encryption-only certificate keeps the
        // primary for its binding signatures but cannot sign mail.
        let mut builder = CertBuilder::new()
            .set_primary_key_flags(KeyFlags::empty().set_certification())
            .set_validity_period(std::time::Duration::new(3 * 52 * 7 * 24 * 60 * 60, 0))
            .add_userid(options.userid.as_str());
        if options.sign {
            builder = builder.add_signing_subkey();
        }
        if options.encrypt {
            builder = builder.add_subkey(
                KeyFlags::empty()
                    .set_transport_encryption()
                    .set_storage_encryption(),
                None,
                None,
            );
        }
        if let Some(years) = options.validity_years {
            if !(MIN_VALIDITY_YEARS..=MAX_VALIDITY_YEARS).contains(&years) {
                return Err(OpenPgpError::InvalidArgument("validity_years".into()));
            }
            // Average Gregorian year, as the S/MIME certificates use.
            let secs = u64::from(years) * 31_556_952;
            builder = builder.set_validity_period(std::time::Duration::from_secs(secs));
        }
        builder = match options.profile {
            // v4 is the Thunderbird / GnuPG interop key: advertise SEIPDv1 only,
            // so senders (Scomm included) never pick SEIPDv2, which those
            // clients cannot decrypt.
            KeyProfile::ClassicalCv25519 => builder
                .set_cipher_suite(CipherSuite::Cv25519)
                .set_features(Features::empty().set_seipdv1())
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?,
            KeyProfile::Rfc9580Cv25519 => builder
                .set_profile(Profile::RFC9580)
                .map_err(|e| OpenPgpError::UnsupportedAlgorithm(e.to_string()))?
                .set_cipher_suite(CipherSuite::Cv25519),
            KeyProfile::ClassicalP256 => builder
                .set_cipher_suite(CipherSuite::P256)
                .set_features(Features::empty().set_seipdv1())
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?,
            KeyProfile::ClassicalP384 => builder
                .set_cipher_suite(CipherSuite::P384)
                .set_features(Features::empty().set_seipdv1())
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?,
            KeyProfile::ClassicalP521 => builder
                .set_cipher_suite(CipherSuite::P521)
                .set_features(Features::empty().set_seipdv1())
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?,
            KeyProfile::Rfc9580P256 => builder
                .set_profile(Profile::RFC9580)
                .map_err(|e| OpenPgpError::UnsupportedAlgorithm(e.to_string()))?
                .set_cipher_suite(CipherSuite::P256),
            KeyProfile::Rfc9580P384 => builder
                .set_profile(Profile::RFC9580)
                .map_err(|e| OpenPgpError::UnsupportedAlgorithm(e.to_string()))?
                .set_cipher_suite(CipherSuite::P384),
            KeyProfile::Rfc9580P521 => builder
                .set_profile(Profile::RFC9580)
                .map_err(|e| OpenPgpError::UnsupportedAlgorithm(e.to_string()))?
                .set_cipher_suite(CipherSuite::P521),
            KeyProfile::Rfc9980MlDsa65 => builder
                .set_profile(Profile::RFC9580)
                .map_err(|e| OpenPgpError::UnsupportedAlgorithm(e.to_string()))?
                .set_cipher_suite(CipherSuite::MLDSA65_Ed25519),
            KeyProfile::Rfc9980MlDsa87 => builder
                .set_profile(Profile::RFC9580)
                .map_err(|e| OpenPgpError::UnsupportedAlgorithm(e.to_string()))?
                .set_cipher_suite(CipherSuite::MLDSA87_Ed448),
        };
        if let Some(ref pw) = options.passphrase {
            if !pw.is_empty() {
                builder = builder.set_password(Some(Password::from(pw.as_str())));
            }
        }
        let (mut cert, _revocation) = builder
            .generate()
            .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
        if options.profile.is_pqc() {
            cert = advertise_pq_preferences(cert, options.passphrase.as_deref())?;
        }
        reject_librepgp(&cert)?;

        let secret = cert
            .as_tsk()
            .to_vec()
            .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
        let public = cert
            .clone()
            .strip_secret_key_material()
            .to_vec()
            .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
        let info = inspect::key_info(&cert, &generate_policy())?;
        Ok(GeneratedKey {
            public,
            secret,
            info,
        })
    }

    fn export_public_key(&self, secret_or_public: &[u8]) -> Result<Vec<u8>> {
        let cert = parse_cert(secret_or_public)?;
        reject_librepgp(&cert)?;
        cert.strip_secret_key_material()
            .to_vec()
            .map_err(|e| OpenPgpError::Internal(e.to_string()))
    }

    fn sign(
        &self,
        data: &[u8],
        private_key: &[u8],
        passphrase: Option<&str>,
        options: &SignOptions,
    ) -> Result<SignatureResult> {
        let cert = parse_cert(private_key)?;
        reject_librepgp(&cert)?;
        sign_with_cert(data, &cert, passphrase, options)
    }

    fn verify(
        &self,
        data: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<VerificationResult> {
        decrypt::verify_detached(data, signature, public_key)
    }

    fn encrypt(
        &self,
        plaintext: &[u8],
        recipient_public_keys: &[&[u8]],
        options: &EncryptOptions,
    ) -> Result<Vec<u8>> {
        encrypt_message(plaintext, recipient_public_keys, None, options)
    }

    fn decrypt(
        &self,
        ciphertext: &[u8],
        private_key: &[u8],
        passphrase: Option<&str>,
    ) -> Result<DecryptResult> {
        let out = decrypt::decrypt(ciphertext, private_key, passphrase, &[])?;
        Ok(DecryptResult {
            plaintext: out.plaintext,
            recipient_key_id: out.recipient_key_id,
        })
    }

    fn encrypt_and_sign(
        &self,
        plaintext: &[u8],
        recipient_public_keys: &[&[u8]],
        signing_private_key: &[u8],
        passphrase: Option<&str>,
        options: &EncryptOptions,
    ) -> Result<Vec<u8>> {
        let cert = parse_cert(signing_private_key)?;
        reject_librepgp(&cert)?;
        let p = generate_policy();
        let (keypair, _, _) = signing_keypair(&cert, passphrase, &p)?;
        encrypt_message(plaintext, recipient_public_keys, Some(keypair), options)
    }

    fn decrypt_and_verify(
        &self,
        ciphertext: &[u8],
        private_key: &[u8],
        passphrase: Option<&str>,
        signer_public_keys: &[&[u8]],
    ) -> Result<DecryptVerifyResult> {
        let d = decrypt::decrypt(ciphertext, private_key, passphrase, signer_public_keys)?;
        Ok(DecryptVerifyResult {
            plaintext: d.plaintext,
            recipient_key_id: d.recipient_key_id,
            signatures: d.signatures,
        })
    }

    fn inspect_message(&self, message: &[u8]) -> Result<MessageInfo> {
        inspect::message(message)
    }

    fn armor(&self, kind: ArmorKind, binary: &[u8]) -> Result<Vec<u8>> {
        let kind = match kind {
            ArmorKind::PublicKey => SequoiaArmorKind::PublicKey,
            ArmorKind::SecretKey => SequoiaArmorKind::SecretKey,
            ArmorKind::Signature => SequoiaArmorKind::Signature,
            ArmorKind::Message => SequoiaArmorKind::Message,
        };
        let mut out = Vec::new();
        {
            let mut w = armor::Writer::new(&mut out, kind)
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
            w.write_all(binary)
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
            w.finalize()
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
        }
        Ok(out)
    }

    fn dearmor(&self, armored: &[u8]) -> Result<Vec<u8>> {
        let mut r = armor::Reader::from_reader(armored, armor::ReaderMode::Tolerant(None));
        let mut out = Vec::new();
        io::copy(&mut r, &mut out).map_err(|_| OpenPgpError::MalformedMessage)?;
        if out.is_empty() {
            return Err(OpenPgpError::MalformedMessage);
        }
        Ok(out)
    }

    fn test_passphrase(&self, private_key: &[u8], passphrase: Option<&str>) -> Result<()> {
        let cert = parse_cert(private_key)?;
        reject_librepgp(&cert)?;
        if !cert.is_tsk() {
            return Err(OpenPgpError::InvalidKey("no secret key material".into()));
        }
        let password = passphrase.filter(|s| !s.is_empty()).map(Password::from);
        let mut unlocked_any = false;
        for ka in cert.keys().secret() {
            let key = ka.key().clone();
            let unlocked = if key.has_unencrypted_secret() {
                key
            } else {
                let Some(ref pw) = password else {
                    return Err(OpenPgpError::InvalidArgument(
                        "passphrase required".into(),
                    ));
                };
                key.decrypt_secret(pw)
                    .map_err(|_| OpenPgpError::DecryptionFailed)?
            };
            unlocked
                .into_keypair()
                .map_err(|_| OpenPgpError::DecryptionFailed)?;
            unlocked_any = true;
        }
        if !unlocked_any {
            return Err(OpenPgpError::InvalidKey("no secret keys".into()));
        }
        Ok(())
    }

    fn sign_pop(
        &self,
        data: &[u8],
        private_key: &[u8],
        passphrase: Option<&str>,
        notation: &str,
    ) -> Result<Vec<u8>> {
        let cert = parse_cert(private_key)?;
        reject_librepgp(&cert)?;
        sign_pop_with_cert(data, &cert, passphrase, notation)
    }

    fn export_curve_secret(
        &self,
        private_key: &[u8],
        passphrase: Option<&str>,
        signing: bool,
    ) -> Result<Vec<u8>> {
        pop::export_curve_secret(private_key, passphrase, signing)
    }

    fn pop_sign_raw(
        &self,
        data: &[u8],
        private_key: &[u8],
        passphrase: Option<&str>,
        algorithm: &str,
    ) -> Result<Vec<u8>> {
        pop::pop_sign_raw(data, private_key, passphrase, algorithm)
    }

    fn pop_ecdh_shared(
        &self,
        private_key: &[u8],
        passphrase: Option<&str>,
        algorithm: &str,
        peer_spki: &[u8],
    ) -> Result<Vec<u8>> {
        pop::pop_ecdh_shared(private_key, passphrase, algorithm, peer_spki)
    }

}

pub(crate) fn sign_with_cert(
    data: &[u8],
    cert: &Cert,
    passphrase: Option<&str>,
    options: &SignOptions,
) -> Result<SignatureResult> {
    let p = generate_policy();
    let (keypair, fp, kid) = signing_keypair(cert, passphrase, &p)?;

    let mut sink = Vec::new();
    {
        let message = Message::new(&mut sink);
        let message = maybe_armor(message, options.armored, SequoiaArmorKind::Signature)?;
        let builder =
            Signer::new(message, CheckedSigner(keypair))
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
        if options.detached {
            let mut signer = builder
                .detached()
                .build()
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
            signer
                .write_all(data)
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
            signer
                .finalize()
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
        } else {
            let signer = builder
                .build()
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
            let mut literal = LiteralWriter::new(signer)
                .build()
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
            literal
                .write_all(data)
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
            literal
                .finalize()
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
        }
    }
    Ok(SignatureResult {
        bytes: sink,
        fingerprint: fp,
        key_id: kid,
    })
}

pub(crate) fn sign_pop_with_cert(
    data: &[u8],
    cert: &Cert,
    passphrase: Option<&str>,
    notation: &str,
) -> Result<Vec<u8>> {
    let p = generate_policy();
    let (keypair, _, _) = signing_keypair(cert, passphrase, &p)?;
    let template = SignatureBuilder::new(SignatureType::Binary)
        .set_hash_algo(sequoia_openpgp::types::HashAlgorithm::SHA256)
        .add_notation(notation, "1", None, true)
        .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
    let mut sink = Vec::new();
    {
        let message = Message::new(&mut sink);
        let mut signer = Signer::with_template(message, CheckedSigner(keypair), template)
            .map_err(|e| OpenPgpError::Internal(e.to_string()))?
            .detached()
            .build()
            .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
        signer
            .write_all(data)
            .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
        signer
            .finalize()
            .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
    }
    Ok(sink)
}

fn maybe_armor<'a>(
    message: Message<'a>,
    armored: bool,
    kind: SequoiaArmorKind,
) -> Result<Message<'a>> {
    if !armored {
        return Ok(message);
    }
    Armorer::new(message)
        .kind(kind)
        .build()
        .map_err(|e| OpenPgpError::Internal(e.to_string()))
}

fn encrypt_message(
    plaintext: &[u8],
    recipient_public_keys: &[&[u8]],
    signing: Option<sequoia_openpgp::crypto::KeyPair>,
    options: &EncryptOptions,
) -> Result<Vec<u8>> {
    if recipient_public_keys.is_empty() {
        return Err(OpenPgpError::InvalidArgument(
            "at least one recipient public key is required".into(),
        ));
    }
    let p = generate_policy();
    let certs: Vec<Cert> = recipient_public_keys
        .iter()
        .map(|b| {
            let c = parse_cert(b)?;
            reject_librepgp(&c)?;
            Ok(c)
        })
        .collect::<Result<Vec<_>>>()?;

    let mut recipients = Vec::new();
    for (index, cert) in certs.iter().enumerate() {
        let keys: Vec<_> = cert
            .keys()
            .with_policy(&p, None)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
            .collect();
        // Every certificate must contribute a key. Skipping one would send a
        // message that recipient can never open while reporting success.
        if keys.is_empty() || cert_revoked(cert, &p) {
            return Err(OpenPgpError::RecipientWithoutEncryptionKey {
                index,
                fingerprint: cert.fingerprint().to_hex(),
            });
        }
        let pq: Vec<_> = keys
            .iter()
            .filter(|ka| {
                let id = u8::from(ka.key().pk_algo());
                id == ALG_ML_KEM_768_X25519 || id == ALG_ML_KEM_1024_X448
            })
            .cloned()
            .collect();
        if pq.is_empty() {
            recipients.extend(keys);
        } else {
            recipients.extend(pq);
        }
    }
    // Sequoia writes SEIPDv1 unless every recipient advertises SEIPDv2, and it
    // refuses ML-KEM-1024+X448 there. RFC 9980 4.3.1 allows it, so such a
    // message wraps its keys here, all to one session key (audit FUN-01).
    let seipdv1 = !recipients
        .iter()
        .all(|ka| ka.valid_cert().features().is_some_and(|f| f.supports_seipdv2()));
    let own_pkesks = seipdv1
        && recipients
            .iter()
            .any(|ka| u8::from(ka.key().pk_algo()) == ALG_ML_KEM_1024_X448);
    let mut sink = Vec::new();
    {
        let message = Message::new(&mut sink);
        let mut message = maybe_armor(message, options.armored, SequoiaArmorKind::Message)?;
        let message = if own_pkesks {
            let algo = SymmetricAlgorithm::AES256;
            let session_key = sequoia_openpgp::crypto::SessionKey::new(
                algo.key_size().map_err(|e| OpenPgpError::Internal(e.to_string()))?,
            )
            .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
            for ka in &recipients {
                let pkesk = v3_mlkem1024::pkesk(algo, &session_key, ka.key())
                    .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
                sequoia_openpgp::Packet::from(pkesk)
                    .serialize(&mut message)
                    .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
            }
            Encryptor::with_session_key(message, algo, session_key)
                .and_then(|e| e.build())
        } else {
            Encryptor::for_recipients(message, recipients)
                .symmetric_algo(SymmetricAlgorithm::AES256)
                .build()
        }
        .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
        let message = if let Some(keypair) = signing {
            Signer::new(message, CheckedSigner(keypair))
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?
                .build()
                .map_err(|e| OpenPgpError::Internal(e.to_string()))?
        } else {
            message
        };
        let mut literal = LiteralWriter::new(message)
            .build()
            .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
        literal
            .write_all(plaintext)
            .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
        literal
            .finalize()
            .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
    }
    Ok(sink)
}

fn advertise_pq_preferences(cert: Cert, passphrase: Option<&str>) -> Result<Cert> {
    let password = passphrase.filter(|s| !s.is_empty()).map(Password::from);
    let userid = cert
        .userids()
        .next()
        .ok_or_else(|| OpenPgpError::Internal("RFC 9980 certificate has no user id".into()))?;
    let primary_fp = cert.fingerprint();
    let key = cert
        .keys()
        .secret()
        .find(|ka| ka.key().fingerprint() == primary_fp)
        .ok_or_else(|| OpenPgpError::NoSuitableSigningKey)?
        .key()
        .clone();
    let unlocked = if key.has_unencrypted_secret() {
        key
    } else if let Some(ref pw) = password {
        key.decrypt_secret(pw)
            .map_err(|_| OpenPgpError::InvalidKey("unlock primary for preferences".into()))?
    } else {
        key
    };
    let mut pair = unlocked
        .into_keypair()
        .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
    let builder = SignatureBuilder::new(SignatureType::PositiveCertification)
        .set_hash_algo(sequoia_openpgp::types::HashAlgorithm::SHA512)
        .set_preferred_symmetric_algorithms(vec![SymmetricAlgorithm::AES256])
        .map_err(|e| OpenPgpError::Internal(e.to_string()))?
        .set_preferred_aead_ciphersuites(vec![(SymmetricAlgorithm::AES256, AEADAlgorithm::OCB)])
        .map_err(|e| OpenPgpError::Internal(e.to_string()))?
        .set_primary_userid(true)
        .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
    let signature = userid
        .userid()
        .bind(&mut pair, &cert, builder)
        .map_err(|e| OpenPgpError::Internal(e.to_string()))?;
    cert.insert_packets(signature)
        .map(|(cert, _)| cert)
        .map_err(|e| OpenPgpError::Internal(e.to_string()))
}

/// Whether the whole certificate is revoked. The key filter `revoked(false)`
/// looks only at each key's own revocation.
fn cert_revoked(cert: &Cert, p: &StandardPolicy<'_>) -> bool {
    matches!(cert.revocation_status(p, None), RevocationStatus::Revoked(_))
}

fn signing_keypair(
    cert: &Cert,
    passphrase: Option<&str>,
    p: &StandardPolicy<'_>,
) -> Result<(
    sequoia_openpgp::crypto::KeyPair,
    OpenPgpFingerprint,
    OpenPgpKeyId,
)> {
    if cert_revoked(cert, p) {
        return Err(OpenPgpError::NoSuitableSigningKey);
    }
    let password = passphrase
        .filter(|s| !s.is_empty())
        .map(Password::from);
    for ka in cert
        .keys()
        .secret()
        .with_policy(p, None)
        .supported()
        .alive()
        .revoked(false)
        .for_signing()
    {
        let key = ka.key().clone();
        // An unprotected secret is used as is (audit 2026-12-08 O4).
        let unlocked = if key.has_unencrypted_secret() {
            key
        } else if let Some(ref pw) = password {
            match key.decrypt_secret(pw) {
                Ok(k) => k,
                Err(_) => continue,
            }
        } else {
            key
        };
        if let Ok(pair) = unlocked.into_keypair() {
            return Ok((
                pair,
                fingerprint_of(ka.key().fingerprint()),
                key_id_of(&ka.key().keyid()),
            ));
        }
    }
    Err(OpenPgpError::NoSuitableSigningKey)
}

pub(crate) fn parse_cert(bytes: &[u8]) -> Result<Cert> {
    if let Ok(cert) = Cert::from_bytes(bytes) {
        return Ok(cert);
    }
    let mut r = armor::Reader::from_reader(bytes, armor::ReaderMode::Tolerant(None));
    let mut bin = Vec::new();
    io::copy(&mut r, &mut bin).map_err(|_| OpenPgpError::InvalidKey("not an OpenPGP cert".into()))?;
    Cert::from_bytes(&bin).map_err(|e| OpenPgpError::InvalidKey(e.to_string()))
}

pub(crate) fn reject_librepgp(cert: &Cert) -> Result<()> {
    for key in cert.keys() {
        let id = u8::from(key.key().pk_algo());
        if id == ALG_LIBREPGP_KYBER_768 || id == ALG_LIBREPGP_KYBER_1024 {
            return Err(OpenPgpError::LibrePgpKyber);
        }
        let _ = PublicKeyAlgorithm::from(id);
    }
    Ok(())
}

/// Directory catalog name. The algorithm ID alone does not name a key: ECDSA,
/// ECDH and RSA also need the curve or size, and RFC 9580 gives Ed25519 and
/// X25519 their own IDs beside the legacy EdDSA and ECDH ones. Names the catalog
/// does not list, such as `openpgp-ecdh-p256`, still describe the key exactly so
/// nothing publishes it under a different algorithm.
pub(crate) fn catalog_name<P, R>(key: &Key<P, R>) -> String
where
    P: key::KeyParts,
    R: key::KeyRole,
{
    let curve = match key.mpis() {
        mpi::PublicKey::ECDSA { curve, .. }
        | mpi::PublicKey::EdDSA { curve, .. }
        | mpi::PublicKey::ECDH { curve, .. } => curve_name(curve),
        _ => "unknown".into(),
    };
    let curve = curve.as_str();
    let bits = key.mpis().bits().unwrap_or(0);
    match u8::from(key.pk_algo()) {
        27 => "openpgp-ed25519".into(),
        28 => "openpgp-ed448".into(),
        25 => "openpgp-cv25519".into(),
        26 => "openpgp-cv448".into(),
        22 if curve == "ed25519" => "openpgp-ed25519".into(),
        22 => format!("openpgp-eddsa-{curve}"),
        18 if curve == "cv25519" => "openpgp-cv25519".into(),
        18 => format!("openpgp-ecdh-{curve}"),
        19 => format!("openpgp-ecdsa-{curve}"),
        ALG_ML_DSA_65_ED25519 => "openpgp-mldsa65-ed25519".into(),
        ALG_ML_DSA_87_ED448 => "openpgp-mldsa87-ed448".into(),
        ALG_SLH_DSA_128S => "openpgp-slhdsa-shake128s".into(),
        ALG_SLH_DSA_128F => "openpgp-slhdsa-shake128f".into(),
        ALG_SLH_DSA_256S => "openpgp-slhdsa-shake256s".into(),
        ALG_ML_KEM_768_X25519 => "openpgp-mlkem768-x25519".into(),
        ALG_ML_KEM_1024_X448 => "openpgp-mlkem1024-x448".into(),
        1..=3 => format!("openpgp-rsa{bits}"),
        16 | 20 => "openpgp-elgamal".into(),
        17 => format!("openpgp-dsa{bits}"),
        other => format!("openpgp-pk-{other}"),
    }
}

fn curve_name(curve: &Curve) -> String {
    match curve {
        Curve::NistP256 => "p256".into(),
        Curve::NistP384 => "p384".into(),
        Curve::NistP521 => "p521".into(),
        Curve::BrainpoolP256 => "brainpool-p256".into(),
        Curve::BrainpoolP384 => "brainpool-p384".into(),
        Curve::BrainpoolP512 => "brainpool-p512".into(),
        Curve::Ed25519 => "ed25519".into(),
        Curve::Cv25519 => "cv25519".into(),
        _ => "unknown".into(),
    }
}

pub(crate) fn fingerprint_of(fp: sequoia_openpgp::Fingerprint) -> OpenPgpFingerprint {
    OpenPgpFingerprint(fp.as_bytes().to_vec())
}

pub(crate) fn key_id_of(id: &sequoia_openpgp::KeyID) -> OpenPgpKeyId {
    OpenPgpKeyId(id.as_bytes().to_vec())
}

pub(crate) fn key_id_from_handle(h: &KeyHandle) -> OpenPgpKeyId {
    match h {
        KeyHandle::KeyID(id) => key_id_of(id),
        KeyHandle::Fingerprint(fp) => {
            let b = fp.as_bytes();
            let n = b.len().min(8);
            OpenPgpKeyId(b[b.len().saturating_sub(n)..].to_vec())
        }
    }
}
