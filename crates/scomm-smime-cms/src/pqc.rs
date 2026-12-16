use openssl::hash::{hash, MessageDigest};
use openssl::rand::rand_bytes;
use ossl::asymcipher::{EncOp, OsslAsymcipher};
use ossl::pkey::{EvpPkey, EvpPkeyType, MlkeyData, PkeyData};
use ossl::signature::{OsslSignature, SigAlg, SigOp};
use ossl::OsslSecret;
use scomm_smime_core::*;

use crate::bundle::{b64_decode, b64_encode, KeyEntry};
use crate::cert::{x25519_dh, x25519_public, x25519_raw_from_spki_or_raw};

pub(crate) const MLKEM_CT_LEN: usize = 1088;
pub(crate) const MLKEM_EK_LEN: usize = 1184;
pub(crate) const MLKEM_SEED_LEN: usize = 64;
/// ML-KEM-1024 (FIPS 203) ciphertext and encapsulation key.
pub(crate) const MLKEM1024_CT_LEN: usize = 1568;
pub(crate) const MLKEM1024_EK_LEN: usize = 1568;
/// X448 public key, private key and shared secret (RFC 7748).
pub(crate) const X448_LEN: usize = 56;

/// The ML-DSA parameter set of a signing entry: ML-DSA-65 ("Balanced") or
/// ML-DSA-87 ("High"). The seed is 32 bytes for both, so the entry's
/// algorithm name, not the seed, says which.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MlDsa {
    L65,
    L87,
}

impl MlDsa {
    pub(crate) fn of(alg: &str) -> MlDsa {
        if alg.eq_ignore_ascii_case(ALG_MLDSA87) {
            MlDsa::L87
        } else {
            MlDsa::L65
        }
    }

    /// From the raw public key length, for keys read without their entry.
    fn of_public(raw: &[u8]) -> Option<MlDsa> {
        [MlDsa::L65, MlDsa::L87]
            .into_iter()
            .find(|l| l.public_len() == raw.len())
    }

    fn evp(self) -> EvpPkeyType {
        match self {
            MlDsa::L65 => EvpPkeyType::Mldsa65,
            MlDsa::L87 => EvpPkeyType::Mldsa87,
        }
    }

    fn sig(self) -> SigAlg {
        match self {
            MlDsa::L65 => SigAlg::Mldsa65,
            MlDsa::L87 => SigAlg::Mldsa87,
        }
    }

    pub(crate) fn public_len(self) -> usize {
        match self {
            MlDsa::L65 => 1952,
            MlDsa::L87 => 2592,
        }
    }

    fn sig_len(self) -> usize {
        match self {
            MlDsa::L65 => 3309,
            MlDsa::L87 => 4627,
        }
    }

    fn alg(self) -> &'static str {
        match self {
            MlDsa::L65 => ALG_MLDSA65,
            MlDsa::L87 => ALG_MLDSA87,
        }
    }
}

fn ctx() -> ossl::OsslContext {
    ossl::OsslContext::new_lib_ctx()
}

/// An ML-DSA key as an ordinary OpenSSL key in the default library
/// context, so CMS and X.509 code can use it. The `openssl` crate has no
/// ML-DSA constructor.
fn mldsa_default_ctx<T>(level: MlDsa, data: MlkeyData) -> Result<openssl::pkey::PKey<T>> {
    use foreign_types::ForeignType;
    // A null context is OpenSSL's default one; dropping it frees nothing.
    let c = ossl::OsslContext::from_ctx(std::ptr::null_mut());
    let mut key = EvpPkey::import(&c, level.evp(), PkeyData::Mlkey(data))
        .map_err(|_| SmimeError::InvalidKey("ML-DSA key".into()))?;
    unsafe {
        let p = key.as_mut_ptr();
        if openssl_sys::EVP_PKEY_up_ref(p) != 1 {
            return Err(SmimeError::Internal("EVP_PKEY_up_ref".into()));
        }
        Ok(openssl::pkey::PKey::from_ptr(p))
    }
}

/// ML-DSA private key from its 32-byte seed.
pub(crate) fn mldsa_pkey(
    seed: &[u8],
    level: MlDsa,
) -> Result<openssl::pkey::PKey<openssl::pkey::Private>> {
    if seed.len() != 32 {
        return Err(SmimeError::InvalidKey("ML-DSA seed".into()));
    }
    mldsa_default_ctx(level, MlkeyData {
        pubkey: None,
        prikey: None,
        seed: Some(OsslSecret::from_slice(seed)),
    })
}

/// ML-DSA public key from its raw encoding (`spki_b64`): 1952 bytes for
/// ML-DSA-65, 2592 for ML-DSA-87.
pub(crate) fn mldsa_public_pkey(raw: &[u8]) -> Result<openssl::pkey::PKey<openssl::pkey::Public>> {
    let level = MlDsa::of_public(raw).ok_or(SmimeError::InvalidKey("ML-DSA public".into()))?;
    mldsa_default_ctx(level, MlkeyData {
        pubkey: Some(raw.to_vec()),
        prikey: None,
        seed: None,
    })
}

fn sha256_32(data: &[u8]) -> Result<[u8; 32]> {
    let dig =
        hash(MessageDigest::sha256(), data).map_err(|e| SmimeError::Internal(e.to_string()))?;
    let bytes: [u8; 32] = dig
        .as_ref()
        .try_into()
        .map_err(|_| SmimeError::Internal("sha256".into()))?;
    Ok(bytes)
}

fn random(n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    rand_bytes(&mut buf).map_err(|e| SmimeError::Internal(e.to_string()))?;
    Ok(buf)
}

pub(crate) fn mlkem_decaps(seed: &[u8], ciphertext: &[u8]) -> Result<[u8; 32]> {
    mlkem_decaps_as(EvpPkeyType::MlKem768, seed, ciphertext)
}

/// ML-KEM decapsulation for [kind] (ML-KEM-768 or ML-KEM-1024).
pub(crate) fn mlkem_decaps_as(
    kind: EvpPkeyType,
    seed: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; 32]> {
    let c = ctx();
    let mut key = EvpPkey::import(
        &c,
        kind,
        PkeyData::Mlkey(MlkeyData {
            pubkey: None,
            prikey: None,
            seed: Some(OsslSecret::from_slice(seed)),
        }),
    )
    .map_err(|_| SmimeError::InvalidKey("ML-KEM seed".into()))?;
    let mut decap = OsslAsymcipher::new(&c, EncOp::Decapsulate, &mut key, None)
        .map_err(|_| SmimeError::DecryptionFailed)?;
    let shared = decap
        .decapsulate(ciphertext)
        .map_err(|_| SmimeError::DecryptionFailed)?;
    let bytes: &[u8] = shared.as_ref();
    bytes.try_into().map_err(|_| SmimeError::DecryptionFailed)
}

/// The ML-KEM-768 expanded decapsulation key (2400 bytes) for a 64-byte
/// seed, as OpenSSL derives it.
pub(crate) fn mlkem_dk(seed: &[u8]) -> Result<OsslSecret> {
    let c = ctx();
    let key = EvpPkey::import(
        &c,
        EvpPkeyType::MlKem768,
        PkeyData::Mlkey(MlkeyData {
            pubkey: None,
            prikey: None,
            seed: Some(OsslSecret::from_slice(seed)),
        }),
    )
    .map_err(|_| SmimeError::InvalidKey("ML-KEM-768 seed".into()))?;
    match key.export().map_err(|e| SmimeError::Internal(e.to_string()))? {
        PkeyData::Mlkey(MlkeyData {
            prikey: Some(ref dk),
            ..
        }) => Ok(OsslSecret::from_slice(dk)),
        _ => Err(SmimeError::InvalidKey("ML-KEM-768 dk".into())),
    }
}

pub(crate) fn mlkem_encaps(ek: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    mlkem_encaps_as(EvpPkeyType::MlKem768, ek, MLKEM_CT_LEN)
}

/// ML-KEM encapsulation for [kind]; [ct_len] is its ciphertext length.
pub(crate) fn mlkem_encaps_as(
    kind: EvpPkeyType,
    ek: &[u8],
    ct_len: usize,
) -> Result<(Vec<u8>, [u8; 32])> {
    let c = ctx();
    let mut key = EvpPkey::import(
        &c,
        kind,
        PkeyData::Mlkey(MlkeyData {
            pubkey: Some(ek.to_vec()),
            prikey: None,
            seed: None,
        }),
    )
    .map_err(|_| SmimeError::InvalidKey("ML-KEM ek".into()))?;
    let mut enc = OsslAsymcipher::new(&c, EncOp::Encapsulate, &mut key, None)
        .map_err(|_| SmimeError::Internal("encapsulate".into()))?;
    let mut ct = vec![0u8; ct_len];
    let (ss, n) = enc
        .encapsulate(&mut ct)
        .map_err(|_| SmimeError::Internal("encapsulate".into()))?;
    ct.truncate(n);
    let shared: [u8; 32] = ss
        .as_slice()
        .try_into()
        .map_err(|_| SmimeError::Internal("ml-kem shared".into()))?;
    Ok((ct, shared))
}

fn mldsa_public(seed: &[u8], level: MlDsa) -> Result<Vec<u8>> {
    let c = ctx();
    let key = EvpPkey::import(
        &c,
        level.evp(),
        PkeyData::Mlkey(MlkeyData {
            pubkey: None,
            prikey: None,
            seed: Some(OsslSecret::from_slice(seed)),
        }),
    )
    .map_err(|_| SmimeError::InvalidKey("ML-DSA seed".into()))?;
    match key
        .export()
        .map_err(|e| SmimeError::Internal(e.to_string()))?
    {
        PkeyData::Mlkey(MlkeyData {
            pubkey: Some(ref pk),
            ..
        }) => Ok(pk.clone()),
        _ => Err(SmimeError::InvalidKey("ML-DSA public".into())),
    }
}

pub fn hybrid_encrypt_entry() -> Result<KeyEntry> {
    let kem_seed = random(MLKEM_SEED_LEN)?;
    let x_seed = random(32)?;
    let c = ctx();
    let kem = EvpPkey::import(
        &c,
        EvpPkeyType::MlKem768,
        PkeyData::Mlkey(MlkeyData {
            pubkey: None,
            prikey: None,
            seed: Some(OsslSecret::from_slice(&kem_seed)),
        }),
    )
    .map_err(|_| SmimeError::InvalidKey("ML-KEM-768 seed".into()))?;
    let ek = match kem
        .export()
        .map_err(|e| SmimeError::Internal(e.to_string()))?
    {
        PkeyData::Mlkey(MlkeyData {
            pubkey: Some(ref pk),
            ..
        }) => pk.clone(),
        _ => return Err(SmimeError::InvalidKey("ML-KEM ek".into())),
    };
    let x_public = x25519_public(&x_seed)?;
    let mut spki = ek;
    spki.extend_from_slice(&x_public);
    let mut secret = kem_seed;
    secret.extend_from_slice(&x_seed);
    Ok(KeyEntry {
        alg: ALG_MLKEM_HYBRID.to_string(),
        purpose: "encryption".into(),
        cert_pem: String::new(),
        spki_b64: b64_encode(&spki),
        pkcs8_b64: Some(b64_encode(&secret)),
        legacy_key_ids: Vec::new(),
        alias_certs: Vec::new(),
        chain_pem: String::new(),
    })
}

/// X448 public key for a 56-byte private key (RFC 7748).
pub(crate) fn x448_public(secret: &[u8]) -> Result<Vec<u8>> {
    use openssl::pkey::{Id, PKey};
    PKey::private_key_from_raw_bytes(secret, Id::X448)
        .and_then(|k| k.raw_public_key())
        .map_err(|_| SmimeError::InvalidKey("X448 private".into()))
}

/// Raw X448 Diffie-Hellman `K` (RFC 7748 §6.2) of [secret] and [peer].
/// An all-zero result (a low-order peer point) is refused.
pub(crate) fn x448_dh(secret: &[u8], peer: &[u8]) -> Result<Vec<u8>> {
    use openssl::derive::Deriver;
    use openssl::pkey::{Id, PKey};
    let bad = || SmimeError::InvalidKey("X448".into());
    let ours = PKey::private_key_from_raw_bytes(secret, Id::X448).map_err(|_| bad())?;
    let theirs = PKey::public_key_from_raw_bytes(peer, Id::X448).map_err(|_| bad())?;
    let mut d = Deriver::new(&ours).map_err(|_| bad())?;
    d.set_peer(&theirs).map_err(|_| bad())?;
    let k = d.derive_to_vec().map_err(|_| SmimeError::DecryptionFailed)?;
    if k.len() != X448_LEN || k.iter().all(|b| *b == 0) {
        return Err(SmimeError::DecryptionFailed);
    }
    Ok(k)
}

/// A new "High" encryption entry, `id-MLKEM1024-X448-SHA3-256`
/// (draft-ietf-lamps-pq-composite-kem-24): public `ek (1568) || X448 (56)`,
/// secret `ML-KEM seed (64) || X448 private (56)`, ML-KEM first as the
/// draft serializes them.
pub fn hybrid_encrypt_entry_high() -> Result<KeyEntry> {
    let kem_seed = random(MLKEM_SEED_LEN)?;
    let x_secret = random(X448_LEN)?;
    let c = ctx();
    let kem = EvpPkey::import(
        &c,
        EvpPkeyType::MlKem1024,
        PkeyData::Mlkey(MlkeyData {
            pubkey: None,
            prikey: None,
            seed: Some(OsslSecret::from_slice(&kem_seed)),
        }),
    )
    .map_err(|_| SmimeError::InvalidKey("ML-KEM-1024 seed".into()))?;
    let ek = match kem
        .export()
        .map_err(|e| SmimeError::Internal(e.to_string()))?
    {
        PkeyData::Mlkey(MlkeyData {
            pubkey: Some(ref pk),
            ..
        }) if pk.len() == MLKEM1024_EK_LEN => pk.clone(),
        _ => return Err(SmimeError::InvalidKey("ML-KEM-1024 ek".into())),
    };
    let mut spki = ek;
    spki.extend_from_slice(&x448_public(&x_secret)?);
    let mut secret = kem_seed;
    secret.extend_from_slice(&x_secret);
    Ok(KeyEntry {
        alg: ALG_MLKEM1024_X448.to_string(),
        purpose: "encryption".into(),
        cert_pem: String::new(),
        spki_b64: b64_encode(&spki),
        pkcs8_b64: Some(b64_encode(&secret)),
        legacy_key_ids: Vec::new(),
        alias_certs: Vec::new(),
        chain_pem: String::new(),
    })
}

/// `(ML-KEM seed, X448 private)` of a "High" encryption entry.
pub(crate) fn hybrid_secret_high(entry: &KeyEntry) -> Result<(Vec<u8>, Vec<u8>)> {
    let secret = b64_decode(
        entry
            .pkcs8_b64
            .as_ref()
            .ok_or(SmimeError::InvalidKey("hybrid sk".into()))?,
    )?;
    if secret.len() != MLKEM_SEED_LEN + X448_LEN {
        return Err(SmimeError::InvalidKey("hybrid secret".into()));
    }
    Ok((
        secret[..MLKEM_SEED_LEN].to_vec(),
        secret[MLKEM_SEED_LEN..].to_vec(),
    ))
}

/// Self-signed X.509 v3 certificate for an ML-DSA signing entry
/// (`design.md` "Signatures", Q5), built with the OpenSSL X.509 API. Same
/// profile as the Ed25519 signing certificates: `CN=<email>`, SAN
/// rfc822Name, critical key usage digitalSignature, valid 2024-01-01 to
/// 2034-01-01, random 16-byte serial. Seed and public key are unchanged.
pub(crate) fn mldsa_certificate(
    entry: &KeyEntry,
    email: &str,
    validity_years: Option<u32>,
) -> Result<String> {
    let seed = b64_decode(entry.pkcs8_b64.as_ref().ok_or(SmimeError::NoSuitableSigningKey)?)?;
    let key = mldsa_pkey(&seed, MlDsa::of(&entry.alg))?;
    // ML-DSA signs the TBS directly; X509_sign takes no digest.
    let cert = crate::ee_cert::build(
        email,
        &key,
        crate::ee_cert::Usage::Signing,
        None,
        &key,
        None,
        crate::ee_cert::new_validity(validity_years)?,
    )?;
    crate::ee_cert::pem(&cert)
}

/// The checks a new certificate must pass before the bundle is written
/// back (Q5): it parses, its self-signature holds, it carries exactly the
/// entry's public key and the mailbox address, and the stored seed makes
/// a signature that verifies under it.
fn certificate_is_sound(entry: &KeyEntry, email: &str) -> Result<()> {
    use openssl::x509::X509;
    let bad = || SmimeError::Internal("ML-DSA certificate did not verify".into());
    let cert = X509::from_pem(entry.cert_pem.as_bytes()).map_err(|_| bad())?;
    let in_cert = cert.public_key().map_err(|_| bad())?;
    if !cert.verify(&in_cert).map_err(|_| bad())? {
        return Err(bad());
    }
    let stored = mldsa_public_pkey(&b64_decode(&entry.spki_b64)?)?;
    let der = |k: &openssl::pkey::PKeyRef<openssl::pkey::Public>| k.public_key_to_der().ok();
    if der(&in_cert).is_none() || der(&in_cert) != der(&stored) {
        return Err(bad());
    }
    if !crate::trust::email_match(&cert, email) {
        return Err(bad());
    }
    let probe = b"scomm ML-DSA certificate check";
    let alg = match MlDsa::of(&entry.alg) {
        MlDsa::L65 => crate::signed::SignAlg::MlDsa65,
        MlDsa::L87 => crate::signed::SignAlg::MlDsa87,
    };
    let sig = crate::signed::sign(probe, entry, alg)?;
    let v = crate::signed::verify(probe, &sig, &[], None)?;
    if v.validity != SignatureValidity::CryptographicallyValid {
        return Err(bad());
    }
    let _ = openssl::error::ErrorStack::get();
    Ok(())
}

/// [entry] with a new certificate that passed [certificate_is_sound].
fn certified(entry: &KeyEntry, email: &str, validity_years: Option<u32>) -> Result<KeyEntry> {
    let mut updated = entry.clone();
    updated.cert_pem = mldsa_certificate(entry, email, validity_years)?;
    certificate_is_sound(&updated, email)?;
    Ok(updated)
}

/// Q5 migration, run on unlock: every ML-DSA signing entry with a seed and
/// no certificate gets one; its previous key ID goes into `legacy_key_ids`.
/// Returns the updated secret bundle, or `None` when nothing changed, so a
/// second run is a no-op. All entries are checked before anything is
/// returned; one failure returns the error and no bundle.
pub fn add_mldsa_certificates(secret_bundle: &[u8], email: &str) -> Result<Option<Vec<u8>>> {
    let email = crate::cert::parse_email(email);
    if !email.contains('@') {
        return Err(SmimeError::InvalidArgument("mailbox address".into()));
    }
    let mut bundle = crate::bundle::KeyBundle::parse(secret_bundle)?;
    let mut changed = false;
    for e in bundle.entries.iter_mut() {
        let wants_cert = e.purpose == "signing"
            && is_pqc_catalog(&e.alg)
            && e.cert_pem.is_empty()
            && e.pkcs8_b64.is_some();
        if !wants_cert {
            continue;
        }
        let mut updated = certified(e, &email, None)?;
        let old_id = crate::cert::fingerprint_of(e.spki_b64.as_bytes());
        if !updated.legacy_key_ids.contains(&old_id) {
            updated.legacy_key_ids.push(old_id);
        }
        *e = updated;
        changed = true;
    }
    if !changed {
        return Ok(None);
    }
    bundle.to_secret_json().map(Some)
}

/// A new ML-DSA-65 signing entry. With a mailbox address it carries its
/// certificate from the start (task 5.9), so it has no legacy key ID;
/// without one the unlock migration adds the certificate later.
pub fn mldsa_sign_entry(email: Option<&str>, validity_years: Option<u32>) -> Result<KeyEntry> {
    mldsa_sign_entry_at(MlDsa::L65, email, validity_years)
}

/// As [mldsa_sign_entry] for [level] (ML-DSA-87 is the "High" profile).
pub(crate) fn mldsa_sign_entry_at(
    level: MlDsa,
    email: Option<&str>,
    validity_years: Option<u32>,
) -> Result<KeyEntry> {
    let entry = bare_mldsa_sign_entry(level)?;
    match email {
        Some(email) => certified(&entry, email, validity_years),
        None => Ok(entry),
    }
}

fn bare_mldsa_sign_entry(level: MlDsa) -> Result<KeyEntry> {
    let seed = random(32)?;
    let public = mldsa_public(&seed, level)?;
    Ok(KeyEntry {
        alg: level.alg().to_string(),
        purpose: "signing".into(),
        cert_pem: String::new(),
        spki_b64: b64_encode(&public),
        pkcs8_b64: Some(b64_encode(&seed)),
        legacy_key_ids: Vec::new(),
        alias_certs: Vec::new(),
        chain_pem: String::new(),
    })
}

/// The legacy F0-scomm hybrid key-wrap mask `SHA-256(ss_mlkem || ss_x25519)`.
/// Read and written only by the legacy modules; not a KDF.
pub(crate) fn legacy_hybrid_mask(ss: &[u8; 32], shared_x: &[u8; 32]) -> Result<[u8; 32]> {
    let mut concat = Vec::with_capacity(64);
    concat.extend_from_slice(ss);
    concat.extend_from_slice(shared_x);
    sha256_32(&concat)
}

pub(crate) fn hybrid_secret(entry: &KeyEntry) -> Result<(Vec<u8>, [u8; 32])> {
    let secret = b64_decode(
        entry
            .pkcs8_b64
            .as_ref()
            .ok_or(SmimeError::InvalidKey("hybrid sk".into()))?,
    )?;
    if secret.len() < MLKEM_SEED_LEN + 32 {
        return Err(SmimeError::InvalidKey("hybrid secret".into()));
    }
    let x_seed: [u8; 32] = secret[MLKEM_SEED_LEN..MLKEM_SEED_LEN + 32]
        .try_into()
        .map_err(|_| SmimeError::InvalidKey("x25519 seed".into()))?;
    Ok((secret[..MLKEM_SEED_LEN].to_vec(), x_seed))
}

/// Proof of possession for a hybrid encryption entry: `mlkemSS || tradSS`
/// for the directory's challenge. A "High" entry takes an ML-KEM-1024
/// ciphertext and an ephemeral X448 public key (56 bytes).
pub fn pop_hybrid(
    entry: &KeyEntry,
    kem_ciphertext: &[u8],
    ephemeral_x25519: &[u8],
) -> Result<Vec<u8>> {
    if entry.alg.eq_ignore_ascii_case(ALG_MLKEM1024_X448) {
        // The directory sends the ephemeral key raw or as an RFC 8410 SPKI.
        const X448_SPKI_PREFIX: [u8; 12] = [
            0x30, 0x42, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6f, 0x03, 0x39, 0x00,
        ];
        let eph = match ephemeral_x25519.len() {
            X448_LEN => ephemeral_x25519,
            68 if ephemeral_x25519.starts_with(&X448_SPKI_PREFIX) => &ephemeral_x25519[12..],
            _ => return Err(SmimeError::InvalidArgument("X448 ephemeral key".into())),
        };
        if kem_ciphertext.len() != MLKEM1024_CT_LEN {
            return Err(SmimeError::InvalidArgument("ML-KEM-1024 ciphertext".into()));
        }
        let (kem_seed, x_secret) = hybrid_secret_high(entry)?;
        let ss = mlkem_decaps_as(EvpPkeyType::MlKem1024, &kem_seed, kem_ciphertext)?;
        let shared_x = x448_dh(&x_secret, eph)?;
        let mut out = Vec::with_capacity(32 + X448_LEN);
        out.extend_from_slice(&ss);
        out.extend_from_slice(&shared_x);
        return Ok(out);
    }
    if kem_ciphertext.len() != MLKEM_CT_LEN {
        return Err(SmimeError::InvalidArgument("ML-KEM-768 ct".into()));
    }
    let (kem_seed, x_seed) = hybrid_secret(entry)?;
    let ss = mlkem_decaps(&kem_seed, kem_ciphertext)?;
    let eph = x25519_raw_from_spki_or_raw(ephemeral_x25519)?;
    let shared_x = x25519_dh(&x_seed, &eph)?;
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&ss);
    out.extend_from_slice(&shared_x);
    Ok(out)
}

pub fn sign_mldsa(data: &[u8], entry: &KeyEntry) -> Result<Vec<u8>> {
    let seed = b64_decode(
        entry
            .pkcs8_b64
            .as_ref()
            .ok_or(SmimeError::NoSuitableSigningKey)?,
    )?;
    if seed.len() != 32 {
        return Err(SmimeError::InvalidKey("ML-DSA seed".into()));
    }
    let level = MlDsa::of(&entry.alg);
    let c = ctx();
    let mut key = EvpPkey::import(
        &c,
        level.evp(),
        PkeyData::Mlkey(MlkeyData {
            pubkey: None,
            prikey: None,
            seed: Some(OsslSecret::from_slice(&seed)),
        }),
    )
    .map_err(|_| SmimeError::InvalidKey("ML-DSA seed".into()))?;
    let mut signer = OsslSignature::new(&c, SigOp::Sign, level.sig(), &mut key, None)
        .map_err(|e| SmimeError::Internal(e.to_string()))?;
    let mut signature = vec![0u8; level.sig_len()];
    signer
        .sign(data, Some(&mut signature))
        .map_err(|e| SmimeError::Internal(e.to_string()))?;
    Ok(signature)
}

pub fn verify_mldsa(data: &[u8], sig: &[u8], entry: &KeyEntry) -> bool {
    let level = MlDsa::of(&entry.alg);
    if sig.len() != level.sig_len() {
        return false;
    }
    let Ok(vk) = b64_decode(&entry.spki_b64) else {
        return false;
    };
    if vk.len() != level.public_len() {
        return false;
    }
    let c = ctx();
    let Ok(mut key) = EvpPkey::import(
        &c,
        level.evp(),
        PkeyData::Mlkey(MlkeyData {
            pubkey: Some(vk),
            prikey: None,
            seed: None,
        }),
    ) else {
        return false;
    };
    let Ok(mut verifier) = OsslSignature::new(&c, SigOp::Verify, level.sig(), &mut key, None)
    else {
        return false;
    };
    verifier.verify(data, Some(sig)).is_ok()
}
