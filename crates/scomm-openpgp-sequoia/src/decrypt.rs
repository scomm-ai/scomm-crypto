use std::io::{self, Read};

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
fn open_error(message: &str) -> OpenPgpError {
    if message.contains("decrypt") {
        OpenPgpError::DecryptionFailed
    } else {
        OpenPgpError::MalformedMessage
    }
}

/// `expected` sizes the buffer: a message without compression is never longer
/// decrypted than encrypted, so it is not reallocated.
fn read_limited(reader: impl io::Read, limit: u64, expected: usize) -> Result<Vec<u8>> {
    let mut plaintext = Vec::with_capacity(expected.min(limit as usize));
    reader
        .take(limit + 1)
        .read_to_end(&mut plaintext)
        .map_err(|e| open_error(&e.to_string()))?;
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
    pub aead: Option<u8>,
    pub recipient_algorithm: Option<u8>,
}

struct Helper {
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

/// Audit 2026-12-08 O5: a signature whose key was not given is an unknown
/// signer, not a forgery. Only a signature that fails with its key is
/// invalid.
fn validity_of(e: &sequoia_openpgp::parse::stream::VerificationError<'_>) -> SignatureValidity {
    use sequoia_openpgp::parse::stream::VerificationError as E;
    match e {
        E::MissingKey { .. } => SignatureValidity::UnknownSigner,
        E::MalformedSignature { .. } => SignatureValidity::MalformedSignature,
        _ => SignatureValidity::CryptographicallyInvalid,
    }
}

/// The issuer key id a signature names, for a signer we could not check.
fn issuer_of(e: &sequoia_openpgp::parse::stream::VerificationError<'_>) -> Option<OpenPgpKeyId> {
    let sequoia_openpgp::parse::stream::VerificationError::MissingKey { sig, .. } = e else {
        return None;
    };
    sig.get_issuers().first().map(key_id_from_handle)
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
                                validity: SignatureValidity::CryptographicallyValid,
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
    let mut signers = Vec::new();
    for b in signer_public_keys {
        let c = parse_cert(b)?;
        reject_librepgp(&c)?;
        signers.push(c);
    }
    let helper = Helper::new(secret, passphrase, signers);
    let p = decrypt_policy();
    let mut decryptor = DecryptorBuilder::from_bytes(ciphertext)
        .map_err(|_| OpenPgpError::MalformedMessage)?
        .buffer_size(HELD_BACK_BYTES)
        .with_policy(&p, None, helper)
        .map_err(|e| open_error(&e.to_string()))?;
    let plaintext = read_limited(&mut decryptor, MAX_PLAINTEXT_BYTES, ciphertext.len())?;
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
                    match r {
                        Ok(good) => {
                            self.validity = SignatureValidity::CryptographicallyValid;
                            self.fingerprint = Some(fingerprint_of(good.ka.key().fingerprint()));
                            self.key_id = Some(key_id_of(&good.ka.key().keyid()));
                            self.primary = Some(fingerprint_of(good.ka.cert().fingerprint()));
                            self.weak = is_weak(&good);
                            self.algorithms = Some((
                                good.sig.version(),
                                u8::from(good.sig.pk_algo()),
                                u8::from(good.sig.hash_algo()),
                            ));
                        }
                        Err(e) => {
                            if self.validity != SignatureValidity::CryptographicallyValid {
                                self.validity = validity_of(&e);
                            }
                        }
                    }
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
    verify_detached_with_details(data, signature, public_key).map(|(verdict, _)| verdict)
}

pub fn verify_detached_with_details(
    data: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(VerificationResult, Option<(u8, u8, u8)>)> {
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
    };
    // Detached PGP/MIME signatures are checked under the current policy
    // (N1), so a SHA-1 signature does not verify here.
    let p = generate_policy();
    let mut verifier = DetachedVerifierBuilder::from_bytes(signature)
        .map_err(|_| OpenPgpError::MalformedMessage)?
        .with_policy(&p, None, helper)
        .map_err(|_| OpenPgpError::MalformedMessage)?;
    verifier
        .verify_bytes(data)
        .map_err(|_| OpenPgpError::BadSignature)?;
    let helper = verifier.into_helper();
    Ok((
        VerificationResult {
            validity: helper.validity,
            signer_fingerprint: helper.fingerprint,
            signer_key_id: helper.key_id,
            signer_primary_fingerprint: helper.primary,
            weak_algorithm: helper.weak,
        },
        helper.algorithms,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_limited_accepts_the_limit_and_refuses_more() {
        assert_eq!(read_limited(&b"abcd"[..], 4, 0).unwrap(), b"abcd");
        assert!(matches!(
            read_limited(&b"abcde"[..], 4, 5),
            Err(OpenPgpError::MalformedMessage)
        ));
    }
}
