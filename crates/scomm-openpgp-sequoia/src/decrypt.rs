use std::cell::Cell;
use std::io::{self, Read};
use std::rc::Rc;

use scomm_openpgp_core::*;
use sequoia_openpgp::crypto::Password;
use sequoia_openpgp::parse::stream::{
    DecryptionHelper, DecryptorBuilder, DetachedVerifierBuilder, MessageLayer, MessageStructure,
    VerificationHelper,
};
use sequoia_openpgp::parse::Parse;
use sequoia_openpgp::types::SymmetricAlgorithm;
use sequoia_openpgp::Cert;

use crate::{
    decrypt_policy, fingerprint_of, generate_policy, key_id_from_handle, key_id_of, parse_cert,
    reject_librepgp,
};

/// Compression lets a small message expand without bound, so decrypted output
/// above this is refused instead of exhausting memory.
const MAX_PLAINTEXT_BYTES: u64 = 256 * 1024 * 1024;

/// Sequoia holds back this much plaintext, twice over, until it is verified.
/// Its default is 25 MiB. A small value is safe here: nothing is returned
/// before the whole message was read and its integrity checked.
const HELD_BACK_BYTES: usize = 1024 * 1024;

/// The same error whether a bad message is found before or during reading.
/// Once a key opened the session key, whatever fails is the message itself.
fn open_error(message: &str, opened: bool) -> OpenPgpError {
    if opened {
        OpenPgpError::IntegrityFailed
    } else if message.contains("decrypt") {
        OpenPgpError::DecryptionFailed
    } else {
        OpenPgpError::MalformedMessage
    }
}

/// `expected` sizes the buffer: a message without compression is never longer
/// decrypted than encrypted, so it is not reallocated.
fn read_limited(
    reader: impl io::Read,
    limit: u64,
    expected: usize,
    opened: &Cell<bool>,
) -> Result<Vec<u8>> {
    let mut plaintext = Vec::with_capacity(expected.min(limit as usize));
    reader
        .take(limit + 1)
        .read_to_end(&mut plaintext)
        .map_err(|e| open_error(&e.to_string(), opened.get()))?;
    if plaintext.len() as u64 > limit {
        return Err(OpenPgpError::MalformedMessage);
    }
    Ok(plaintext)
}

pub struct DecryptOutcome {
    pub plaintext: Vec<u8>,
    pub recipient_key_id: Option<OpenPgpKeyId>,
    pub signatures: Vec<SignatureInfo>,
    /// The message's signature packets, serialized back to back: they sign
    /// the literal data, so they verify as one detached signature over
    /// `plaintext` (audit 2026-12-08 O2). Empty when unsigned.
    pub signature_packets: Vec<u8>,
    pub cipher: Option<u8>,
    /// The AEAD mode of a version 2 container. `None` is a version 1
    /// container, whose modification detection code was checked.
    pub aead: Option<u8>,
    pub recipient_algorithm: Option<u8>,
}

struct Helper {
    /// Set once a session key was opened.
    opened: Rc<Cell<bool>>,
    secret: Cert,
    password: Option<Password>,
    signers: Vec<Cert>,
    recipient_key_id: Option<OpenPgpKeyId>,
    signatures: Vec<SignatureInfo>,
    signature_packets: Vec<u8>,
    cipher: Option<u8>,
    aead: Option<u8>,
    recipient_algorithm: Option<u8>,
}

impl Helper {
    fn new(secret: Cert, passphrase: Option<&str>, signers: Vec<Cert>) -> Self {
        Self {
            opened: Rc::default(),
            secret,
            password: passphrase.filter(|s| !s.is_empty()).map(Password::from),
            signers,
            recipient_key_id: None,
            signatures: Vec::new(),
            signature_packets: Vec::new(),
            cipher: None,
            aead: None,
            recipient_algorithm: None,
        }
    }
}

/// N1: a signature that verified under the permissive decrypt policy is
/// weak unless it also holds under the current policy: its hash for
/// collision resistance, and the signer key and its binding at the time it
/// signed.
fn is_weak(good: &sequoia_openpgp::parse::stream::GoodChecksum<'_>) -> bool {
    use sequoia_openpgp::policy::{HashAlgoSecurity, Policy};
    let strict = generate_policy();
    if strict
        .signature(good.sig, HashAlgoSecurity::CollisionResistance)
        .is_err()
    {
        return true;
    }
    let when = good.sig.signature_creation_time();
    let fp = good.ka.key().fingerprint();
    let Ok(valid) = good.ka.cert().with_policy(&strict, when) else {
        return true;
    };
    !valid
        .keys()
        .key_handle(fp)
        .for_signing()
        .any(|ka| strict.key(&ka).is_ok())
}

/// The signature a verification result is about.
fn signature_of<'a>(
    r: &'a std::result::Result<
        sequoia_openpgp::parse::stream::GoodChecksum<'_>,
        sequoia_openpgp::parse::stream::VerificationError<'_>,
    >,
) -> Option<&'a sequoia_openpgp::packet::Signature> {
    use sequoia_openpgp::parse::stream::VerificationError as E;
    Some(match r {
        Ok(good) => good.sig,
        Err(E::MalformedSignature { sig, .. })
        | Err(E::MissingKey { sig, .. })
        | Err(E::UnboundKey { sig, .. })
        | Err(E::BadKey { sig, .. })
        | Err(E::BadSignature { sig, .. }) => sig,
        Err(_) => return None,
    })
}

/// Whether the policy refused the signer's key or how it is bound.
fn key_refused(error: &anyhow::Error) -> bool {
    use sequoia_openpgp::Error as E;
    let refused = |e: &(dyn std::error::Error + 'static)| {
        matches!(e.downcast_ref::<E>(), Some(E::PolicyViolation(..)))
    };
    error.chain().any(refused)
}

/// What Sequoia's error says about the algorithms, when it is about them.
fn algorithm_verdict(error: &anyhow::Error) -> Option<SignatureValidity> {
    use sequoia_openpgp::Error as E;
    error.chain().find_map(|cause| match cause.downcast_ref::<E>()? {
        E::UnsupportedHashAlgorithm(_)
        | E::UnsupportedPublicKeyAlgorithm(_)
        | E::UnsupportedEllipticCurve(_)
        | E::UnsupportedSignatureType(_) => Some(SignatureValidity::UnsupportedAlgorithm),
        _ => None,
    })
}

/// The verdict the signature's own algorithms allow, before any key.
fn packet_verdict(sig: &sequoia_openpgp::packet::Signature) -> Option<SignatureValidity> {
    use sequoia_openpgp::policy::HashAlgoSecurity::CollisionResistance;
    let cutoff = generate_policy().hash_cutoff(sig.hash_algo(), CollisionResistance);
    let too_weak = cutoff.is_some_and(|t| t <= std::time::SystemTime::now());
    #[allow(deprecated)]
    if sig.pk_algo() == sequoia_openpgp::types::PublicKeyAlgorithm::DSA || too_weak {
        return Some(SignatureValidity::RefusedAlgorithm);
    }
    (!sig.pk_algo().is_supported() || !sig.hash_algo().is_supported())
        .then_some(SignatureValidity::UnsupportedAlgorithm)
}

/// Audit 2026-12-08 O5: a signature whose key was not given is an unknown
/// signer, not a forgery. Only a signature that fails with its key is
/// invalid, and one the engine cannot or will not compute is neither.
fn validity_of(e: &sequoia_openpgp::parse::stream::VerificationError<'_>) -> SignatureValidity {
    use sequoia_openpgp::parse::stream::VerificationError as E;
    match e {
        E::MissingKey { sig } => packet_verdict(sig).unwrap_or(SignatureValidity::UnknownSigner),
        E::MalformedSignature { .. } => SignatureValidity::MalformedSignature,
        E::UnboundKey { error, .. } | E::BadKey { error, .. } if key_refused(error) => {
            SignatureValidity::RefusedAlgorithm
        }
        E::UnboundKey { sig, error, .. }
        | E::BadKey { sig, error, .. }
        | E::BadSignature { sig, error, .. } => packet_verdict(sig)
            .or_else(|| algorithm_verdict(error))
            .unwrap_or(SignatureValidity::CryptographicallyInvalid),
        _ => SignatureValidity::UnsupportedAlgorithm,
    }
}

/// The issuer key id a signature names, for a signer we could not check.
fn issuer_of(e: &sequoia_openpgp::parse::stream::VerificationError<'_>) -> Option<OpenPgpKeyId> {
    use sequoia_openpgp::parse::stream::VerificationError as E;
    match e {
        E::MissingKey { sig }
        | E::UnboundKey { sig, .. }
        | E::BadKey { sig, .. }
        | E::BadSignature { sig, .. }
        | E::MalformedSignature { sig, .. } => sig.get_issuers().first().map(key_id_from_handle),
        _ => None,
    }
}

impl VerificationHelper for Helper {
    fn get_certs(
        &mut self,
        _ids: &[sequoia_openpgp::KeyHandle],
    ) -> sequoia_openpgp::Result<Vec<Cert>> {
        Ok(self.signers.clone())
    }

    fn check(&mut self, structure: MessageStructure) -> sequoia_openpgp::Result<()> {
        for layer in structure.into_iter() {
            if self.cipher.is_none() {
                if let MessageLayer::Encryption {
                    sym_algo,
                    aead_algo,
                } = &layer
                {
                    self.cipher = Some(u8::from(*sym_algo));
                    self.aead = aead_algo.map(u8::from);
                }
            }
            if let MessageLayer::SignatureGroup { results } = layer {
                for r in results {
                    if let Some(sig) = signature_of(&r) {
                        use sequoia_openpgp::serialize::Marshal;
                        let packet = sequoia_openpgp::Packet::from(sig.clone());
                        let _ = packet.serialize(&mut self.signature_packets);
                    }
                    match r {
                        Ok(good) => {
                            self.signatures.push(SignatureInfo {
                                fingerprint: Some(fingerprint_of(good.ka.key().fingerprint())),
                                key_id: Some(key_id_of(&good.ka.key().keyid())),
                                validity: if is_weak(&good) {
                                    SignatureValidity::RefusedAlgorithm
                                } else {
                                    SignatureValidity::CryptographicallyValid
                                },
                                created_at: None,
                                weak_algorithm: is_weak(&good),
                            });
                        }
                        Err(e) => {
                            self.signatures.push(SignatureInfo {
                                fingerprint: None,
                                key_id: issuer_of(&e),
                                validity: validity_of(&e),
                                created_at: None,
                                weak_algorithm: false,
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

impl DecryptionHelper for Helper {
    fn decrypt(
        &mut self,
        pkesks: &[sequoia_openpgp::packet::PKESK],
        _skesks: &[sequoia_openpgp::packet::SKESK],
        sym_algo: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(
            Option<SymmetricAlgorithm>,
            &sequoia_openpgp::crypto::SessionKey,
        ) -> bool,
    ) -> sequoia_openpgp::Result<Option<Cert>> {
        let p = decrypt_policy();
        for ka in self
            .secret
            .keys()
            .secret()
            .with_policy(&p, None)
            .for_storage_encryption()
            .for_transport_encryption()
        {
            let key = ka.key().clone();
            // An unprotected secret is used as is, whatever passphrase was
            // given (audit 2026-12-08 O4).
            let unlocked = if key.has_unencrypted_secret() {
                key
            } else if let Some(ref pw) = self.password {
                match key.decrypt_secret(pw) {
                    Ok(k) => k,
                    Err(_) => continue,
                }
            } else {
                key
            };
            let Ok(mut pair) = unlocked.into_keypair() else {
                continue;
            };
            for pkesk in pkesks {
                // Sequoia cannot open algorithm 36 in a v3 PKESK (FUN-01).
                let opened = match crate::v3_mlkem1024::decrypt(pkesk, &mut pair) {
                    Some(result) => result.ok(),
                    None => pkesk.decrypt(&mut pair, sym_algo),
                };
                if opened
                    .map(|(algo, sk)| decrypt(algo, &sk))
                    .unwrap_or(false)
                {
                    self.opened.set(true);
                    self.recipient_algorithm = Some(u8::from(pkesk.pk_algo()));
                    self.recipient_key_id = Some(key_id_of(&ka.key().keyid()));
                    return Ok(Some(self.secret.clone()));
                }
            }
        }
        Err(anyhow::anyhow!("decryption failed"))
    }
}

pub fn decrypt(
    ciphertext: &[u8],
    private_key: &[u8],
    passphrase: Option<&str>,
    signer_public_keys: &[&[u8]],
) -> Result<DecryptOutcome> {
    let secret = parse_cert(private_key)?;
    reject_librepgp(&secret)?;
    decrypt_with_cert(ciphertext, secret, passphrase, signer_public_keys)
}

pub(crate) fn decrypt_with_cert(
    ciphertext: &[u8],
    secret: Cert,
    passphrase: Option<&str>,
    signer_public_keys: &[&[u8]],
) -> Result<DecryptOutcome> {
    crate::refuse_removed_algorithms(ciphertext)?;
    let mut signers = Vec::new();
    for b in signer_public_keys {
        let c = parse_cert(b)?;
        reject_librepgp(&c)?;
        signers.push(c);
    }
    let helper = Helper::new(secret, passphrase, signers);
    let opened = helper.opened.clone();
    let p = decrypt_policy();
    let mut decryptor = DecryptorBuilder::from_bytes(ciphertext)
        .map_err(|_| OpenPgpError::MalformedMessage)?
        .buffer_size(HELD_BACK_BYTES)
        .with_policy(&p, None, helper)
        .map_err(|e| open_error(&e.to_string(), opened.get()))?;
    let plaintext = read_limited(
        &mut decryptor,
        MAX_PLAINTEXT_BYTES,
        ciphertext.len(),
        &opened,
    )?;
    let helper = decryptor.into_helper();
    // No session key was decrypted: the message was never encrypted (a bare
    // literal or compressed packet). Returning it would show unencrypted
    // content as decrypted mail (audit 2026-12-08 O3).
    if helper.recipient_key_id.is_none() {
        return Err(OpenPgpError::DecryptionFailed);
    }
    Ok(DecryptOutcome {
        plaintext,
        recipient_key_id: helper.recipient_key_id,
        signatures: helper.signatures,
        signature_packets: helper.signature_packets,
        cipher: helper.cipher,
        aead: helper.aead,
        recipient_algorithm: helper.recipient_algorithm,
    })
}

struct VerifyHelper {
    cert: Cert,
    validity: SignatureValidity,
    fingerprint: Option<OpenPgpFingerprint>,
    key_id: Option<OpenPgpKeyId>,
    primary: Option<OpenPgpFingerprint>,
    weak: bool,
    algorithms: Option<(u8, u8, u8)>,
    signatures: Vec<SignatureDetail>,
}

/// One signature of a detached signature file, judged with one key.
#[derive(Clone, Debug)]
pub struct SignatureDetail {
    pub validity: SignatureValidity,
    /// The key that made it, or the one it names.
    pub key_id: Option<OpenPgpKeyId>,
    pub fingerprint: Option<OpenPgpFingerprint>,
    /// Version, public-key algorithm and hash.
    pub algorithms: Option<(u8, u8, u8)>,
    /// When the signer says it was made, Unix seconds.
    pub created_at: Option<i64>,
}

pub struct DetachedVerification {
    pub result: VerificationResult,
    pub algorithms: Option<(u8, u8, u8)>,
    /// In the order of the file, each judged with the given key alone.
    pub signatures: Vec<SignatureDetail>,
}

/// Which of several outcomes speaks for the given key: a signature it made
/// before one by somebody else.
fn rank(v: SignatureValidity) -> u8 {
    match v {
        SignatureValidity::CryptographicallyValid => 5,
        SignatureValidity::CryptographicallyInvalid => 4,
        SignatureValidity::RefusedAlgorithm => 3,
        SignatureValidity::UnsupportedAlgorithm => 2,
        SignatureValidity::MalformedSignature => 1,
        SignatureValidity::UnknownSigner => 0,
    }
}

fn algorithms_of(sig: &sequoia_openpgp::packet::Signature) -> (u8, u8, u8) {
    (
        sig.version(),
        u8::from(sig.pk_algo()),
        u8::from(sig.hash_algo()),
    )
}

fn created_at(sig: &sequoia_openpgp::packet::Signature) -> Option<i64> {
    let at = sig.signature_creation_time()?;
    let since = at.duration_since(std::time::UNIX_EPOCH).ok()?;
    i64::try_from(since.as_secs()).ok()
}

impl VerificationHelper for VerifyHelper {
    fn get_certs(
        &mut self,
        _ids: &[sequoia_openpgp::KeyHandle],
    ) -> sequoia_openpgp::Result<Vec<Cert>> {
        Ok(vec![self.cert.clone()])
    }

    fn check(&mut self, structure: MessageStructure) -> sequoia_openpgp::Result<()> {
        for layer in structure.into_iter() {
            if let MessageLayer::SignatureGroup { results } = layer {
                if results.is_empty() {
                    self.validity = SignatureValidity::MalformedSignature;
                    continue;
                }
                for r in results {
                    let mut detail = SignatureDetail {
                        validity: SignatureValidity::CryptographicallyValid,
                        key_id: None,
                        fingerprint: None,
                        algorithms: signature_of(&r).map(algorithms_of),
                        created_at: signature_of(&r).and_then(created_at),
                    };
                    match r {
                        Ok(good) if is_weak(&good) => {
                            detail.validity = SignatureValidity::RefusedAlgorithm;
                            detail.key_id = Some(key_id_of(&good.ka.key().keyid()));
                            self.weak = true;
                        }
                        Ok(good) => {
                            detail.key_id = Some(key_id_of(&good.ka.key().keyid()));
                            detail.fingerprint =
                                Some(fingerprint_of(good.ka.key().fingerprint()));
                            self.fingerprint = Some(fingerprint_of(good.ka.key().fingerprint()));
                            self.key_id = Some(key_id_of(&good.ka.key().keyid()));
                            self.primary = Some(fingerprint_of(good.ka.cert().fingerprint()));
                            self.algorithms = Some(algorithms_of(good.sig));
                        }
                        Err(e) => {
                            detail.validity = validity_of(&e);
                            detail.key_id = issuer_of(&e);
                        }
                    }
                    if rank(detail.validity) >= rank(self.validity) {
                        self.validity = detail.validity;
                    }
                    self.signatures.push(detail);
                }
            }
        }
        Ok(())
    }
}

pub fn verify_detached(
    data: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<VerificationResult> {
    verify_detached_with_details(data, signature, public_key).map(|v| v.result)
}

pub fn verify_detached_with_details(
    data: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<DetachedVerification> {
    let cert = parse_cert(public_key)?;
    reject_librepgp(&cert)?;
    let helper = VerifyHelper {
        cert,
        validity: SignatureValidity::UnknownSigner,
        fingerprint: None,
        key_id: None,
        primary: None,
        weak: false,
        algorithms: None,
        signatures: Vec::new(),
    };
    // Detached PGP/MIME signatures are checked under the current policy
    // (N1), so a SHA-1 signature is refused here, not judged.
    let p = generate_policy();
    let mut verifier = DetachedVerifierBuilder::from_bytes(signature)
        .map_err(|_| OpenPgpError::MalformedMessage)?
        .with_policy(&p, None, helper)
        .map_err(|_| OpenPgpError::MalformedMessage)?;
    verifier
        .verify_bytes(data)
        .map_err(|_| OpenPgpError::BadSignature)?;
    let helper = verifier.into_helper();
    let weak = helper.weak || helper.validity == SignatureValidity::RefusedAlgorithm;
    Ok(DetachedVerification {
        result: VerificationResult {
            validity: helper.validity,
            signer_fingerprint: helper.fingerprint,
            signer_key_id: helper.key_id,
            signer_primary_fingerprint: helper.primary,
            weak_algorithm: weak && helper.validity != SignatureValidity::CryptographicallyValid,
        },
        algorithms: helper.algorithms,
        signatures: helper.signatures,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_limited_accepts_the_limit_and_refuses_more() {
        assert_eq!(read_limited(&b"abcd"[..], 4, 0, &Cell::new(true)).unwrap(), b"abcd");
        assert!(matches!(
            read_limited(&b"abcde"[..], 4, 5, &Cell::new(true)),
            Err(OpenPgpError::MalformedMessage)
        ));
    }
}
