//! S1: RFC 5652 SignedData, detached, built and checked by OpenSSL CMS
//! (`design.md` "Signatures", R5). RSA PKCS#1 v1.5 is live from Release 1;
//! RSA-PSS, Ed25519 and ML-DSA-65 replace their S0 writers when
//! [crate::RELEASE_2_WRITERS] is on. The verifier reads every algorithm in
//! both releases.

use std::ffi::{c_int, c_uint, c_void};
use std::ptr;

use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::cms::{CMSOptions, CmsContentInfo};
use openssl::pkey::{Id, PKey, Private};
use openssl::stack::Stack;
use openssl::x509::{X509Ref, X509};
use openssl_sys as ffi;
use scomm_smime_core::*;

use crate::bundle::{b64_decode, KeyBundle, KeyEntry};
use crate::cert::rsa_from_pkcs8;
use crate::pqc;
use crate::reader::ossl_failed;
use crate::revocation;
use crate::trust::{ca_certs_pem, chain_status, email_match, spki_fingerprint, top_ca};

// Present in the linked libcrypto but not bound by openssl-sys.
extern "C" {
    fn CMS_sign_ex(
        signcert: *mut ffi::X509,
        pkey: *mut ffi::EVP_PKEY,
        certs: *mut c_void,
        data: *mut ffi::BIO,
        flags: c_uint,
        libctx: *mut c_void,
        propq: *const std::ffi::c_char,
    ) -> *mut ffi::CMS_ContentInfo;
    fn CMS_add1_signer(
        cms: *mut ffi::CMS_ContentInfo,
        signer: *mut ffi::X509,
        pk: *mut ffi::EVP_PKEY,
        md: *const ffi::EVP_MD,
        flags: c_uint,
    ) -> *mut c_void;
    fn CMS_SignerInfo_get0_pkey_ctx(si: *mut c_void) -> *mut ffi::EVP_PKEY_CTX;
    fn CMS_final(
        cms: *mut ffi::CMS_ContentInfo,
        data: *mut ffi::BIO,
        dcont: *mut ffi::BIO,
        flags: c_uint,
    ) -> c_int;
    fn EVP_PKEY_CTX_set_rsa_padding(ctx: *mut ffi::EVP_PKEY_CTX, pad: c_int) -> c_int;
    fn EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx: *mut ffi::EVP_PKEY_CTX, len: c_int) -> c_int;
    fn EVP_PKEY_CTX_set_rsa_mgf1_md(ctx: *mut ffi::EVP_PKEY_CTX, md: *const ffi::EVP_MD) -> c_int;
    fn BIO_free(b: *mut ffi::BIO) -> c_int;
    fn CMS_get0_SignerInfos(cms: *mut ffi::CMS_ContentInfo) -> *mut ffi::OPENSSL_STACK;
    fn CMS_set1_signers_certs(
        cms: *mut ffi::CMS_ContentInfo,
        certs: *mut ffi::stack_st_X509,
        flags: c_uint,
    ) -> c_int;
    fn CMS_SignerInfo_get0_algs(
        si: *mut c_void,
        pk: *mut *mut ffi::EVP_PKEY,
        signer: *mut *mut ffi::X509,
        pdig: *mut *mut ffi::X509_ALGOR,
        psig: *mut *mut ffi::X509_ALGOR,
    );
    fn CMS_SignerInfo_verify(si: *mut c_void) -> c_int;
    fn CMS_get1_certs(cms: *mut ffi::CMS_ContentInfo) -> *mut ffi::stack_st_X509;
    fn CMS_add1_cert(cms: *mut ffi::CMS_ContentInfo, cert: *mut ffi::X509) -> c_int;
    fn CMS_signed_add1_attr(si: *mut c_void, attr: *mut c_void) -> c_int;
    fn CMS_signed_add1_attr_by_NID(
        si: *mut c_void,
        nid: c_int,
        attrtype: c_int,
        bytes: *const c_void,
        len: c_int,
    ) -> c_int;
    fn CMS_signed_get_attr_by_OBJ(
        si: *const c_void,
        obj: *const ffi::ASN1_OBJECT,
        lastpos: c_int,
    ) -> c_int;
    fn CMS_signed_get_attr(si: *const c_void, loc: c_int) -> *mut c_void;
    fn X509_ATTRIBUTE_get0_type(attr: *mut c_void, idx: c_int) -> *mut ffi::ASN1_TYPE;
    fn d2i_X509_ATTRIBUTE(
        a: *mut *mut c_void,
        pp: *mut *const u8,
        length: std::ffi::c_long,
    ) -> *mut c_void;
    fn X509_ATTRIBUTE_free(attr: *mut c_void);
    fn i2d_ASN1_TYPE(a: *mut ffi::ASN1_TYPE, out: *mut *mut u8) -> c_int;
}

/// `openssl/cms.h` and `openssl/rsa.h`.
const CMS_DETACHED: c_uint = 0x40;
const CMS_BINARY: c_uint = 0x80;
const CMS_NOSMIMECAP: c_uint = 0x200;
const CMS_PARTIAL: c_uint = 0x4000;
const CMS_KEY_PARAM: c_uint = 0x40000;
const RSA_PKCS1_PSS_PADDING: c_int = 6;
const PSS_SALT_LEN: c_int = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignAlg {
    RsaPkcs1,
    RsaPss,
    Ed25519,
    MlDsa65,
    MlDsa87,
    Ecdsa(crate::ec::Curve),
}

impl SignAlg {
    pub(crate) fn from_name(name: &str) -> Option<SignAlg> {
        Some(match name {
            ALG_RSA_PKCS1 => SignAlg::RsaPkcs1,
            ALG_RSA_PSS => SignAlg::RsaPss,
            ALG_ED25519 => SignAlg::Ed25519,
            ALG_MLDSA65 => SignAlg::MlDsa65,
            ALG_MLDSA87 => SignAlg::MlDsa87,
            ALG_ECDSA_P256 => SignAlg::Ecdsa(crate::ec::Curve::P256),
            ALG_ECDSA_P384 => SignAlg::Ecdsa(crate::ec::Curve::P384),
            ALG_ECDSA_P521 => SignAlg::Ecdsa(crate::ec::Curve::P521),
            _ => return None,
        })
    }

    /// RFC 8551 section 3.5.3 name of [`Self::digest`].
    fn micalg(self) -> &'static str {
        match self {
            SignAlg::RsaPkcs1 | SignAlg::RsaPss => "sha-256",
            SignAlg::Ecdsa(crate::ec::Curve::P256) => "sha-256",
            SignAlg::Ecdsa(crate::ec::Curve::P384) => "sha-384",
            SignAlg::Ecdsa(crate::ec::Curve::P521) => "sha-512",
            SignAlg::Ed25519 | SignAlg::MlDsa65 | SignAlg::MlDsa87 => "sha-512",
        }
    }

    /// Which bundle entries can sign with this algorithm.
    pub(crate) fn matches_entry(self, alg: &str) -> bool {
        match self {
            SignAlg::RsaPkcs1 | SignAlg::RsaPss => alg.contains("rsa"),
            SignAlg::Ed25519 => alg == ALG_ED25519,
            SignAlg::MlDsa65 => is_pqc_catalog(alg) && !alg.eq_ignore_ascii_case(ALG_MLDSA87),
            SignAlg::MlDsa87 => alg.eq_ignore_ascii_case(ALG_MLDSA87),
            SignAlg::Ecdsa(curve) => alg == curve.signing(),
        }
    }

    /// Message digest: SHA-256 for RSA; SHA-512 for Ed25519 (RFC 8419) and
    /// ML-DSA-65 / ML-DSA-87 (RFC 9882).
    fn digest(self) -> *const ffi::EVP_MD {
        unsafe {
            match self {
                SignAlg::RsaPkcs1 | SignAlg::RsaPss => ffi::EVP_sha256(),
                SignAlg::Ed25519 | SignAlg::MlDsa65 | SignAlg::MlDsa87 => ffi::EVP_sha512(),
                SignAlg::Ecdsa(curve) => curve.digest().as_ptr(),
            }
        }
    }

    fn private_key(self, entry: &KeyEntry) -> Result<PKey<Private>> {
        let secret = entry
            .pkcs8_b64
            .as_ref()
            .ok_or(SmimeError::NoSuitableSigningKey)?;
        match self {
            SignAlg::RsaPkcs1 | SignAlg::RsaPss => rsa_from_pkcs8(secret.as_bytes()),
            SignAlg::Ed25519 => PKey::private_key_from_raw_bytes(&b64_decode(secret)?, Id::ED25519)
                .map_err(|_| ossl_failed(SmimeError::InvalidKey("Ed25519 seed".into()))),
            SignAlg::MlDsa65 => pqc::mldsa_pkey(&b64_decode(secret)?, pqc::MlDsa::L65),
            SignAlg::MlDsa87 => pqc::mldsa_pkey(&b64_decode(secret)?, pqc::MlDsa::L87),
            SignAlg::Ecdsa(curve) => crate::ec::private_key(entry, curve),
        }
    }
}

/// Detached SignedData over `data` with the entry's certificate as the only
/// certificate and content type, message digest and signing time as the
/// only signed attributes.
pub(crate) fn sign(data: &[u8], entry: &KeyEntry, alg: SignAlg) -> Result<Vec<u8>> {
    sign_with_digest(data, entry, alg, alg.digest(), None)
}

/// [sign] for a whole identity (D2): the signed attributes also name the
/// identity's encryption certificate, and the `certificates` field carries
/// it with the CA intermediates, so a recipient can reply encrypted.
pub(crate) fn sign_for_bundle(
    data: &[u8],
    entry: &KeyEntry,
    alg: SignAlg,
    bundle: &KeyBundle,
) -> Result<Vec<u8>> {
    sign_with_digest(data, entry, alg, alg.digest(), Some(bundle))
}

/// The OIDs D2 uses.
const OID_SMIME_CAPABILITIES: &[u64] = &[1, 2, 840, 113549, 1, 9, 15];
const OID_ENCRYP_KEY_PREF: &[u64] = &[1, 2, 840, 113549, 1, 9, 16, 2, 11];
const OID_MS_OE_KEY_PREF: &[u64] = &[1, 3, 6, 1, 4, 1, 311, 16, 4];
const OID_AES256_GCM: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 46];
const OID_AES256_CBC: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 42];
const OID_AES128_CBC: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 2];
const OID_RSAES_OAEP: &[u64] = &[1, 2, 840, 113549, 1, 1, 7];
const OID_X25519: &[u64] = &[1, 3, 101, 110];
const OID_ECDH_SHA256_KDF: &[u64] = &[1, 3, 132, 1, 11, 1];
const OID_ECDH_SHA384_KDF: &[u64] = &[1, 3, 132, 1, 11, 2];
const OID_ECDH_SHA512_KDF: &[u64] = &[1, 3, 132, 1, 11, 3];

fn yasna_oid(oid: &[u64]) -> yasna::models::ObjectIdentifier {
    yasna::models::ObjectIdentifier::from_slice(oid)
}

/// The encryption entry a recipient should reply to: the same family as the
/// signing key when there is one, else the first with a certificate.
fn encryption_entry_for<'a>(bundle: &'a KeyBundle, signing: &KeyEntry) -> Option<&'a KeyEntry> {
    let with_cert = || bundle.encryption_entries().filter(|e| !e.cert_pem.is_empty());
    let same_family = |e: &&KeyEntry| match signing.alg.as_str() {
        ALG_ED25519 => e.alg == ALG_X25519,
        alg if alg.contains("rsa") => e.alg.contains("rsa"),
        alg => crate::ec::Curve::from_signing(alg)
            .is_some_and(|c| crate::ec::Curve::from_encryption(&e.alg) == Some(c)),
    };
    with_cert().find(same_family).or_else(|| with_cert().next())
}

/// SMIMECapabilities: AES-256-GCM, AES-256-CBC, then the key algorithms
/// the identity can receive with.
fn capabilities_attribute(bundle: Option<&KeyBundle>) -> Vec<u8> {
    let mut caps: Vec<&[u64]> = vec![OID_AES256_GCM, OID_AES256_CBC, OID_AES128_CBC];
    for e in bundle.into_iter().flat_map(|b| b.encryption_entries()) {
        let oid: &[u64] = match e.alg.as_str() {
            ALG_X25519 => OID_X25519,
            ALG_ECDH_P256 => OID_ECDH_SHA256_KDF,
            ALG_ECDH_P384 => OID_ECDH_SHA384_KDF,
            ALG_ECDH_P521 => OID_ECDH_SHA512_KDF,
            alg if alg.contains("rsa") => OID_RSAES_OAEP,
            _ => continue,
        };
        if !caps.contains(&oid) {
            caps.push(oid);
        }
    }
    attribute(OID_SMIME_CAPABILITIES, |w| {
        w.write_sequence(|w| {
            for oid in &caps {
                w.next().write_sequence(|w| w.next().write_oid(&yasna_oid(oid)));
            }
        })
    })
}

/// `IssuerAndSerialNumber` of [cert], written into [w].
fn issuer_and_serial(w: &mut yasna::DERWriterSeq, cert: &X509Ref) -> Result<()> {
    let issuer = cert
        .issuer_name()
        .to_der()
        .map_err(|_| SmimeError::Internal("issuer".into()))?;
    let serial = cert
        .serial_number()
        .to_bn()
        .map_err(|_| SmimeError::Internal("serial".into()))?
        .to_vec();
    w.next().write_der(&issuer);
    w.next().write_bigint_bytes(&serial, true);
    Ok(())
}

/// `id-aa-encrypKeyPref` (RFC 8551 §2.5.3, `[0] IssuerAndSerialNumber`) and
/// Outlook's `msOE` preference (a bare `IssuerAndSerialNumber`).
fn key_preference_attributes(cert: &X509Ref) -> Result<[Vec<u8>; 2]> {
    let mut failed = None;
    let pref = attribute(OID_ENCRYP_KEY_PREF, |w| {
        w.write_tagged_implicit(yasna::Tag::context(0), |w| {
            w.write_sequence(|w| failed = issuer_and_serial(w, cert).err())
        })
    });
    let ms = attribute(OID_MS_OE_KEY_PREF, |w| {
        w.write_sequence(|w| {
            if let Err(e) = issuer_and_serial(w, cert) {
                failed = Some(e);
            }
        })
    });
    match failed {
        Some(e) => Err(e),
        None => Ok([pref, ms]),
    }
}

/// `Attribute ::= SEQUENCE { attrType, attrValues SET { value } }`.
fn attribute(oid: &[u64], value: impl FnOnce(yasna::DERWriter)) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_oid(&yasna_oid(oid));
            w.next().write_set(|w| value(w.next()));
        })
    })
}

/// Adds one DER `Attribute` to the signer's signed attributes.
unsafe fn add_signed_attribute(si: *mut c_void, der: &[u8]) -> Result<()> {
    let mut p = der.as_ptr();
    let attr = d2i_X509_ATTRIBUTE(ptr::null_mut(), &mut p, der.len() as std::ffi::c_long);
    if attr.is_null() {
        return Err(ossl_failed(SmimeError::Internal("signed attribute".into())));
    }
    let ok = CMS_signed_add1_attr(si, attr);
    X509_ATTRIBUTE_free(attr);
    if ok != 1 {
        return Err(ossl_failed(SmimeError::Internal("signed attribute".into())));
    }
    Ok(())
}

/// [sign] with an explicit message digest; tests use it to make weak
/// signatures the writer itself never produces.
fn sign_with_digest(
    data: &[u8],
    entry: &KeyEntry,
    alg: SignAlg,
    digest: *const ffi::EVP_MD,
    bundle: Option<&KeyBundle>,
) -> Result<Vec<u8>> {
    sign_signers(data, &[(entry, alg, digest)], bundle)
}

/// The classical signing entry a hybrid signature pairs with ML-DSA-65:
/// ECDSA first, then RSA, then Ed25519, so standard clients can check it.
fn classical_signer(bundle: &KeyBundle) -> Option<(&KeyEntry, SignAlg)> {
    let rank = |e: &KeyEntry| -> Option<(u8, SignAlg)> {
        if e.cert_pem.is_empty() {
            return None;
        }
        Some(match e.alg.as_str() {
            ALG_ECDSA_P256 => (0, SignAlg::Ecdsa(crate::ec::Curve::P256)),
            ALG_ECDSA_P384 => (0, SignAlg::Ecdsa(crate::ec::Curve::P384)),
            ALG_ECDSA_P521 => (0, SignAlg::Ecdsa(crate::ec::Curve::P521)),
            alg if alg.contains("rsa") => (1, SignAlg::RsaPkcs1),
            ALG_ED25519 => (2, SignAlg::Ed25519),
            _ => return None,
        })
    };
    bundle
        .signing_entries()
        .filter_map(|e| rank(e).map(|(r, alg)| (r, e, alg)))
        .min_by_key(|(r, _, _)| *r)
        .map(|(_, e, alg)| (e, alg))
}

/// The algorithm mail is signed with by this bundle and the `micalg` value
/// that goes with it. `pqc` asks for the post-quantum signature, which is
/// always hybrid. Without it an ML-DSA key in the bundle is never used.
pub fn mail_sign_algorithm(secret_bundle: &[u8], pqc: bool) -> Result<(&'static str, String)> {
    let bundle = KeyBundle::parse(secret_bundle)?;
    if pqc {
        let (_, classical) = classical_signer(&bundle).ok_or(SmimeError::NoSuitableSigningKey)?;
        let micalg = format!("{},sha-512", classical.micalg());
        return Ok((ALG_HYBRID_MLDSA65, micalg));
    }
    let has = |matches: &dyn Fn(&KeyEntry) -> bool| bundle.signing_entries().any(|e| matches(e));
    let certified_rsa = has(&|e| {
        e.alg.contains("rsa")
            && e.cert_pem.contains("BEGIN CERTIFICATE")
            && e.pkcs8_b64.as_deref().is_some_and(|k| !k.is_empty())
    });
    let ecdsa = bundle
        .signing_entries()
        .find_map(|e| match e.alg.as_str() {
            ALG_ECDSA_P256 => Some(ALG_ECDSA_P256),
            ALG_ECDSA_P384 => Some(ALG_ECDSA_P384),
            ALG_ECDSA_P521 => Some(ALG_ECDSA_P521),
            _ => None,
        });
    let name = if certified_rsa {
        ALG_RSA_PKCS1
    } else if let Some(name) = ecdsa {
        name
    } else if has(&|e| e.alg == ALG_ED25519) {
        ALG_ED25519
    } else {
        ALG_RSA_PSS
    };
    let alg = SignAlg::from_name(name).ok_or(SmimeError::NoSuitableSigningKey)?;
    Ok((name, alg.micalg().to_string()))
}

/// `pqc_bundle` with the classical signer of `classical_bundle` added, so one
/// bundle holds both halves of a hybrid signature.
pub fn with_classical_signer(pqc_bundle: &[u8], classical_bundle: &[u8]) -> Result<Vec<u8>> {
    let mut bundle = KeyBundle::parse(pqc_bundle)?;
    let other = KeyBundle::parse(classical_bundle)?;
    let (classical, _) = classical_signer(&other).ok_or(SmimeError::NoSuitableSigningKey)?;
    bundle.entries.push(classical.clone());
    bundle.to_secret_json()
}

/// Audit 2026-12-08 S3: a post-quantum S/MIME signature is never pure. The
/// SignedData carries two SignerInfos, a classical one (which standard
/// clients check) and ML-DSA-65, and [verify] requires both. The bundle
/// needs an ML-DSA-65 signing entry and a classical one, each with its
/// certificate.
pub(crate) fn sign_hybrid(data: &[u8], bundle: &KeyBundle) -> Result<Vec<u8>> {
    let pq = bundle
        .signing_entries()
        .find(|e| (e.alg == ALG_MLDSA87 || e.alg == ALG_MLDSA65) && !e.cert_pem.is_empty())
        .ok_or(SmimeError::NoSuitableSigningKey)?;
    let pq_alg = if pq.alg == ALG_MLDSA87 {
        SignAlg::MlDsa87
    } else {
        SignAlg::MlDsa65
    };
    let (classical, alg) = classical_signer(bundle).ok_or(SmimeError::NoSuitableSigningKey)?;
    sign_signers(
        data,
        &[
            (classical, alg, alg.digest()),
            (pq, pq_alg, pq_alg.digest()),
        ],
        Some(bundle),
    )
}

/// Detached SignedData over `data` with one SignerInfo per signer, in
/// order. The first signer picks the encryption certificate the signed
/// attributes name (D2).
fn sign_signers(
    data: &[u8],
    signers: &[(&KeyEntry, SignAlg, *const ffi::EVP_MD)],
    bundle: Option<&KeyBundle>,
) -> Result<Vec<u8>> {
    let Some(&(first, _, _)) = signers.first() else {
        return Err(SmimeError::NoSuitableSigningKey);
    };
    let mut loaded = Vec::with_capacity(signers.len());
    for &(entry, alg, digest) in signers {
        if entry.cert_pem.is_empty() {
            return Err(SmimeError::NoSuitableSigningKey);
        }
        let cert = X509::from_pem(entry.cert_pem.as_bytes())
            .map_err(|_| ossl_failed(SmimeError::InvalidKey("X.509".into())))?;
        let key = alg.private_key(entry)?;
        loaded.push((entry, alg, digest, cert, key));
    }
    let encryption_cert = bundle
        .and_then(|b| encryption_entry_for(b, first))
        .map(|e| {
            X509::from_pem(e.cert_pem.as_bytes())
                .map_err(|_| ossl_failed(SmimeError::InvalidKey("encryption certificate".into())))
        })
        .transpose()?;
    // CA intermediates of the signing and encryption certificates, never a
    // root: the app stores intermediates only.
    let mut extra_certs: Vec<X509> = Vec::new();
    let chains = signers
        .iter()
        .map(|(e, _, _)| Some(&e.chain_pem))
        .chain(std::iter::once(
            bundle.and_then(|b| encryption_entry_for(b, first)).map(|e| &e.chain_pem),
        ));
    for pem in chains.flatten().filter(|p| !p.is_empty()) {
        for cert in X509::stack_from_pem(pem.as_bytes()).unwrap_or_default() {
            let der = cert.to_der().ok();
            if !extra_certs.iter().any(|c| c.to_der().ok() == der) {
                extra_certs.push(cert);
            }
        }
    }
    let loaded: Vec<LoadedSigner> = loaded
        .into_iter()
        .map(|(_, alg, digest, cert, key)| LoadedSigner { alg, digest, cert, key })
        .collect();
    sign_loaded(
        data,
        &loaded,
        &capabilities_attribute(bundle),
        encryption_cert.as_ref(),
        &extra_certs,
    )
}

/// A signer ready to sign: its certificate and a key OpenSSL can use, held
/// by the Vault or by a provider (Windows certificate store).
pub(crate) struct LoadedSigner {
    pub alg: SignAlg,
    pub digest: *const ffi::EVP_MD,
    pub cert: X509,
    pub key: PKey<Private>,
}

/// SMIMECapabilities for an identity known only by its encryption
/// certificate (a Windows certificate): the content ciphers, then the
/// certificate's key transport or agreement.
pub(crate) fn capabilities_for_certificate(cert: Option<&X509>) -> Vec<u8> {
    let mut caps: Vec<&[u64]> = vec![OID_AES256_GCM, OID_AES256_CBC, OID_AES128_CBC];
    if let Some(key) = cert.and_then(|c| c.public_key().ok()) {
        match (key.id(), key.bits()) {
            (openssl::pkey::Id::RSA, _) => caps.push(OID_RSAES_OAEP),
            (openssl::pkey::Id::EC, 256) => caps.push(OID_ECDH_SHA256_KDF),
            (openssl::pkey::Id::EC, 384) => caps.push(OID_ECDH_SHA384_KDF),
            (openssl::pkey::Id::EC, 521) => caps.push(OID_ECDH_SHA512_KDF),
            _ => {}
        }
    }
    attribute(OID_SMIME_CAPABILITIES, |w| {
        w.write_sequence(|w| {
            for oid in &caps {
                w.next().write_sequence(|w| w.next().write_oid(&yasna_oid(oid)));
            }
        })
    })
}

/// Detached SignedData over `data`, one SignerInfo per signer, with `caps`
/// and the key preference for `encryption_cert` as signed attributes.
pub(crate) fn sign_loaded(
    data: &[u8],
    loaded: &[LoadedSigner],
    caps: &[u8],
    encryption_cert: Option<&X509>,
    extra_certs: &[X509],
) -> Result<Vec<u8>> {
    sign_loaded_at(data, loaded, caps, encryption_cert, extra_certs, None)
}

/// [sign_loaded] with the signingTime attribute set to `signing_time` (Unix
/// seconds) instead of now: external keys sign in two passes over the same
/// signed attributes (secMail0 `add-android-keychain-keys` K2).
pub(crate) fn sign_loaded_at(
    data: &[u8],
    loaded: &[LoadedSigner],
    caps: &[u8],
    encryption_cert: Option<&X509>,
    extra_certs: &[X509],
    signing_time: Option<i64>,
) -> Result<Vec<u8>> {
    let _ = openssl::error::ErrorStack::get();
    let len = c_int::try_from(data.len())
        .map_err(|_| SmimeError::InvalidArgument("message too large".into()))?;
    let flags = CMS_DETACHED | CMS_BINARY | CMS_NOSMIMECAP;
    unsafe {
        let raw = CMS_sign_ex(
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            flags | CMS_PARTIAL,
            ptr::null_mut(),
            ptr::null(),
        );
        if raw.is_null() {
            return Err(ossl_failed(SmimeError::Internal("CMS_sign_ex".into())));
        }
        let cms = CmsContentInfo::from_ptr(raw);
        for LoadedSigner { alg, digest, cert, key } in loaded {
            let key_param = if *alg == SignAlg::RsaPss {
                CMS_KEY_PARAM
            } else {
                0
            };
            // Checks that the key belongs to the certificate.
            let si = CMS_add1_signer(
                cms.as_ptr(),
                cert.as_ptr(),
                key.as_ptr(),
                *digest,
                flags | key_param,
            );
            if si.is_null() {
                return Err(ossl_failed(SmimeError::InvalidKey(
                    "signing key and certificate".into(),
                )));
            }
            // CMS_NOSMIMECAP keeps OpenSSL's own list (which offers 3DES and
            // RC2) out; ours lists only what Scomm writes and reads.
            add_signed_attribute(si, caps)?;
            if let Some(t) = signing_time {
                // time_t is 32 bits on some targets (armv7, i686).
                let time = t
                    .try_into()
                    .ok()
                    .and_then(|t| openssl::asn1::Asn1Time::from_unix(t).ok())
                    .ok_or_else(|| SmimeError::InvalidArgument("signing time".into()))?;
                let p = time.as_ptr();
                if CMS_signed_add1_attr_by_NID(
                    si,
                    ffi::NID_pkcs9_signingTime,
                    ffi::ASN1_STRING_type(p as *const ffi::ASN1_STRING),
                    p as *const c_void,
                    -1,
                ) != 1
                {
                    return Err(ossl_failed(SmimeError::Internal("signing time".into())));
                }
            }
            if let Some(cert) = encryption_cert {
                for attr in key_preference_attributes(cert)? {
                    add_signed_attribute(si, &attr)?;
                }
            }
            if *alg == SignAlg::RsaPss {
                let ctx = CMS_SignerInfo_get0_pkey_ctx(si);
                if ctx.is_null()
                    || EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING) <= 0
                    || EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, PSS_SALT_LEN) <= 0
                    || EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, ffi::EVP_sha256()) <= 0
                {
                    return Err(ossl_failed(SmimeError::Internal("RSA-PSS".into())));
                }
            }
        }
        if let Some(cert) = encryption_cert {
            if CMS_add1_cert(cms.as_ptr(), cert.as_ptr()) != 1 {
                return Err(ossl_failed(SmimeError::Internal("certificates".into())));
            }
        }
        for cert in extra_certs {
            if CMS_add1_cert(cms.as_ptr(), cert.as_ptr()) != 1 {
                return Err(ossl_failed(SmimeError::Internal("certificates".into())));
            }
        }
        let input = ffi::BIO_new_mem_buf(data.as_ptr().cast(), len);
        if input.is_null() {
            return Err(ossl_failed(SmimeError::Internal("BIO".into())));
        }
        let ok = CMS_final(cms.as_ptr(), input, ptr::null_mut(), flags);
        BIO_free(input);
        if ok != 1 {
            return Err(ossl_failed(SmimeError::Internal("CMS_final".into())));
        }
        cms.to_der()
            .map_err(|e| SmimeError::Internal(e.to_string()))
    }
}

/// Catalog name of the single signer's signature algorithm, for
/// `inspect_message`. ECDSA curve-specific names also require a matching
/// embedded signer key; a digest OID alone does not identify a curve.
/// `None` when the SignedData does not parse or has no single signer.
pub(crate) fn signer_algorithm(der: &[u8]) -> Option<&'static str> {
    let cms = CmsContentInfo::from_der(der).ok();
    let _ = openssl::error::ErrorStack::get();
    let cms = cms?;
    unsafe {
        let infos = CMS_get0_SignerInfos(cms.as_ptr());
        if infos.is_null() || ffi::OPENSSL_sk_num(infos) != 1 {
            return None;
        }
        let empty: Stack<X509> = Stack::new().ok()?;
        CMS_set1_signers_certs(cms.as_ptr(), empty.as_ptr(), 0);
        let si = ffi::OPENSSL_sk_value(infos, 0);
        let (mut pk, mut signer, mut dig, mut sig) = (
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        CMS_SignerInfo_get0_algs(si, &mut pk, &mut signer, &mut dig, &mut sig);
        if sig.is_null() {
            return None;
        }
        let mut obj: *const ffi::ASN1_OBJECT = ptr::null();
        ffi::X509_ALGOR_get0(&mut obj, ptr::null_mut(), ptr::null_mut(), sig);
        let mut buf = [0u8; 64];
        let n = ffi::OBJ_obj2txt(buf.as_mut_ptr().cast(), buf.len() as c_int, obj, 1);
        let oid = std::str::from_utf8(&buf[..n.max(0) as usize]).ok()?;
        if matches!(
            oid,
            "1.2.840.10045.4.3.2" | "1.2.840.10045.4.3.3" | "1.2.840.10045.4.3.4"
        ) {
            let expected = match oid {
                "1.2.840.10045.4.3.2" => crate::ec::Curve::P256,
                "1.2.840.10045.4.3.3" => crate::ec::Curve::P384,
                _ => crate::ec::Curve::P521,
            };
            let actual = if signer.is_null() {
                None
            } else {
                X509Ref::from_ptr(signer)
                    .public_key()
                    .ok()
                    .and_then(|key| crate::ec::Curve::from_key(&key).ok())
            };
            return Some(if actual == Some(expected) {
                expected.signing()
            } else {
                "smime-ecdsa"
            });
        }
        Some(match oid {
            "2.16.840.1.101.3.4.3.18" => scomm_smime_core::ALG_MLDSA65,
            "2.16.840.1.101.3.4.3.19" => scomm_smime_core::ALG_MLDSA87,
            "1.3.101.112" => scomm_smime_core::ALG_ED25519,
            _ => scomm_smime_core::ALG_RSA_PKCS1,
        })
    }
}

/// Whether [alg] is one of the digests [nids]. SHA-1 and MD5 are weak (N1
/// for S/MIME); a signature over MD5 is not even judged.
unsafe fn digest_is(alg: *mut ffi::X509_ALGOR, nids: &[c_int]) -> bool {
    if alg.is_null() {
        return false;
    }
    let mut obj: *const ffi::ASN1_OBJECT = ptr::null();
    ffi::X509_ALGOR_get0(&mut obj, ptr::null_mut(), ptr::null_mut(), alg);
    nids.contains(&ffi::OBJ_obj2nid(obj))
}

#[derive(Default)]
pub struct SignatureAlgorithms {
    pub digest_oid: Option<String>,
    pub signature_oid: Option<String>,
    /// ABI 17: the signingTime attribute, Unix seconds. A claim of the
    /// signer; validity is never judged by it.
    pub signing_time: Option<i64>,
    /// ABI 17: the SMIMECapabilities attribute's algorithm OIDs, in order.
    pub capabilities: Vec<String>,
    /// ABI 17: why an untrusted chain is untrusted (`trust::untrusted_detail`).
    pub chain_detail: Option<&'static str>,
    /// Every signature of the message, in its order (TSP-05.08).
    pub signers: Vec<SignerDetail>,
}

/// One signature of a message that may carry several.
pub struct SignerDetail {
    pub validity: SignatureValidity,
    /// A classical and an ML-DSA signature of one identity.
    pub hybrid: bool,
    pub name: Option<String>,
    pub emails: Vec<String>,
    /// As `SignatureVerdict::signer_fingerprint`.
    pub fingerprint: Option<String>,
    pub cert_pem: Option<String>,
    pub chain: Option<ChainStatus>,
    pub email_match: Option<bool>,
    pub weak_algorithm: bool,
    pub digest_oid: Option<String>,
    pub signature_oid: Option<String>,
    pub signing_time: Option<i64>,
}

extern "C" {
    fn CMS_signed_get_attr_by_NID(si: *const c_void, nid: c_int, lastpos: c_int) -> c_int;
    fn X509_ATTRIBUTE_get0_data(
        attr: *mut c_void,
        idx: c_int,
        atrtype: c_int,
        data: *mut c_void,
    ) -> *mut c_void;
}

const NID_SMIME_CAPABILITIES: c_int = 167;
const V_ASN1_SEQUENCE: c_int = 16;
const V_ASN1_UTCTIME: c_int = 23;
const V_ASN1_GENERALIZEDTIME: c_int = 24;

/// The first value of signed attribute `nid` as an ASN1_STRING of `kind`.
unsafe fn signed_attr(si: *mut c_void, nid: c_int, kind: c_int) -> Option<*mut ffi::ASN1_STRING> {
    let loc = CMS_signed_get_attr_by_NID(si, nid, -1);
    if loc < 0 {
        return None;
    }
    let attr = CMS_signed_get_attr(si, loc);
    if attr.is_null() {
        return None;
    }
    let data = X509_ATTRIBUTE_get0_data(attr, 0, kind, ptr::null_mut());
    (!data.is_null()).then_some(data.cast())
}

unsafe fn signing_time(si: *mut c_void) -> Option<i64> {
    let t = signed_attr(si, ffi::NID_pkcs9_signingTime, V_ASN1_UTCTIME)
        .or_else(|| signed_attr(si, ffi::NID_pkcs9_signingTime, V_ASN1_GENERALIZEDTIME))?;
    Some(crate::certinfo::unix(openssl::asn1::Asn1TimeRef::from_ptr(t.cast())))
}

/// `SMIMECapabilities ::= SEQUENCE OF SEQUENCE { capabilityID, parameters ANY OPTIONAL }`.
unsafe fn capabilities(si: *mut c_void) -> Vec<String> {
    let Some(seq) = signed_attr(si, NID_SMIME_CAPABILITIES, V_ASN1_SEQUENCE) else {
        return Vec::new();
    };
    let der = openssl::asn1::Asn1StringRef::from_ptr(seq).as_slice();
    yasna::parse_der(der, |r| {
        r.collect_sequence_of(|r| {
            r.read_sequence(|r| {
                let oid = r.next().read_oid()?.to_string();
                r.read_optional(|r| r.read_der())?;
                Ok(oid)
            })
        })
    })
    .unwrap_or_default()
    .into_iter()
    .take(32)
    .collect()
}

unsafe fn algorithm_oid(algorithm: *const ffi::X509_ALGOR) -> Option<String> {
    if algorithm.is_null() {
        return None;
    }
    let mut oid = ptr::null();
    ffi::X509_ALGOR_get0(&mut oid, ptr::null_mut(), ptr::null_mut(), algorithm);
    if oid.is_null() {
        return None;
    }
    let mut text = [0u8; 128];
    let len = ffi::OBJ_obj2txt(text.as_mut_ptr().cast(), text.len() as _, oid, 1);
    let len = usize::try_from(len).ok()?;
    if len == 0 || len >= text.len() {
        return None;
    }
    std::str::from_utf8(&text[..len]).ok().map(str::to_owned)
}

/// ABI 17: the digest OID of the classical SignerInfo in a SignedData (DER
/// or PEM), for the `micalg` the app writes when it stores an opaque
/// signature as `multipart/signed`. `None` when it cannot be read.
pub fn signature_digest_oid(input: &[u8]) -> Option<String> {
    let der = crate::classify::unarmor(input).ok()?;
    let cms = CmsContentInfo::from_der(&der).ok();
    let _ = openssl::error::ErrorStack::get();
    let cms = cms?;
    unsafe {
        let infos = CMS_get0_SignerInfos(cms.as_ptr());
        if infos.is_null() {
            return None;
        }
        (0..ffi::OPENSSL_sk_num(infos)).find_map(|i| {
            let si = ffi::OPENSSL_sk_value(infos, i);
            let (mut pk, mut signer, mut dig, mut sig) = (
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            );
            CMS_SignerInfo_get0_algs(si, &mut pk, &mut signer, &mut dig, &mut sig);
            if is_mldsa_oid(algorithm_oid(sig).as_deref()) {
                return None;
            }
            algorithm_oid(dig)
        })
    }
}

/// S1 verdict for a detached SignedData over `data` (task 3.2). The signer
/// certificate comes from the message, or from `known` (certificates the
/// app already holds for the sender) when the message carries none.
/// Of several signers the one that names the sender speaks for the message.
pub(crate) fn verify(
    data: &[u8],
    der: &[u8],
    known: &[X509],
    sender: Option<&str>,
) -> Result<SignatureVerdict> {
    verify_with_algorithms(data, der, known, sender, None)
}

/// Most signatures of one message that are judged.
const MAX_SIGNERS: usize = 16;

/// One SignerInfo of a message.
struct Signer {
    index: usize,
    /// From the message or the certificates the app holds.
    cert: Option<X509>,
    digest_oid: Option<String>,
    signature_oid: Option<String>,
    post_quantum: bool,
    validity: SignatureValidity,
    weak_digest: bool,
}

/// Whether the engine can compute the algorithms a SignerInfo names.
unsafe fn is_computable(digest: *const ffi::X509_ALGOR, signature: *const ffi::X509_ALGOR) -> bool {
    let nid = |alg: *const ffi::X509_ALGOR| {
        let mut obj: *const ffi::ASN1_OBJECT = ptr::null();
        ffi::X509_ALGOR_get0(&mut obj, ptr::null_mut(), ptr::null_mut(), alg);
        ffi::OBJ_obj2nid(obj)
    };
    let (digest, signature) = (nid(digest), nid(signature));
    // A plain key algorithm (`rsaEncryption`) names no digest of its own.
    let known = ffi::OBJ_find_sigid_algs(signature, ptr::null_mut(), ptr::null_mut()) == 1
        || signature == ffi::NID_rsaEncryption
        || signature == ffi::NID_X9_62_id_ecPublicKey;
    known && !ffi::EVP_get_digestbyname(ffi::OBJ_nid2sn(digest)).is_null()
}

/// The signers of `cms`, each with the verdict its own signature earns.
/// The signature is judged alone: a broken one beside it changes nothing.
unsafe fn judge_signers(
    cms: &mut CmsContentInfo,
    known: &Stack<X509>,
    data: &[u8],
) -> Vec<Signer> {
    let infos = CMS_get0_SignerInfos(cms.as_ptr());
    let count = if infos.is_null() { 0 } else { ffi::OPENSSL_sk_num(infos) };
    if count < 1 || count as usize > MAX_SIGNERS {
        return Vec::new();
    }
    CMS_set1_signers_certs(cms.as_ptr(), known.as_ptr(), 0);
    let mut signers = Vec::with_capacity(count as usize);
    for i in 0..count {
        let si = ffi::OPENSSL_sk_value(infos, i);
        let (mut pk, mut signer, mut dig, mut sig) =
            (ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        CMS_SignerInfo_get0_algs(si, &mut pk, &mut signer, &mut dig, &mut sig);
        let signature_oid = algorithm_oid(sig);
        let validity = if digest_is(dig, &[ffi::NID_md5]) {
            Some(SignatureValidity::RefusedAlgorithm)
        } else if !is_computable(dig, sig) {
            Some(SignatureValidity::UnsupportedAlgorithm)
        } else if signer.is_null() {
            Some(SignatureValidity::UnknownSigner)
        } else {
            None
        };
        signers.push(Signer {
            index: i as usize,
            cert: (!signer.is_null()).then(|| X509Ref::from_ptr(signer).to_owned()),
            digest_oid: algorithm_oid(dig),
            post_quantum: is_mldsa_oid(signature_oid.as_deref()),
            signature_oid,
            // Valid until the signature is computed below.
            validity: validity.unwrap_or(SignatureValidity::CryptographicallyValid),
            weak_digest: digest_is(dig, &[ffi::NID_sha1, ffi::NID_md5]),
        });
    }
    let judged = |s: &Signer| s.validity == SignatureValidity::CryptographicallyValid;
    // Usually every signature holds, and one pass over the message says so.
    if signers.iter().all(judged) && signature_math(cms, known, data) {
        return signers;
    }
    // One at a time: only that SignerInfo is in the message meanwhile.
    let all: Vec<*mut c_void> = (0..count).map(|_| ffi::OPENSSL_sk_pop(infos)).rev().collect();
    for s in signers.iter_mut().filter(|s| judged(s)) {
        ffi::OPENSSL_sk_push(infos, all[s.index]);
        if !signature_math(cms, known, data) {
            s.validity = SignatureValidity::CryptographicallyInvalid;
        }
        ffi::OPENSSL_sk_pop(infos);
    }
    for si in all {
        ffi::OPENSSL_sk_push(infos, si);
    }
    signers
}

/// Signature math only; the chain is judged separately. Without
/// CMS_VERIFY_PARTIAL every SignerInfo in `cms` must verify.
fn signature_math(cms: &mut CmsContentInfo, known: &Stack<X509>, data: &[u8]) -> bool {
    let ok = cms
        .verify(
            Some(known),
            None,
            Some(data),
            None,
            CMSOptions::NO_SIGNER_CERT_VERIFY | CMSOptions::BINARY | CMSOptions::DETACHED,
        )
        .is_ok();
    let _ = openssl::error::ErrorStack::get();
    ok
}

/// The signer that speaks for the message, and its post-quantum partner
/// (S3): the one that names the sender, or else the first. A classical and
/// an ML-DSA signature of one identity are one hybrid signature.
fn main_signer(signers: &[Signer], sender: Option<&str>) -> (usize, Option<usize>) {
    let names_sender = |s: &&Signer| match (&s.cert, sender) {
        (Some(cert), Some(sender)) => email_match(cert, sender),
        _ => false,
    };
    let classical = |s: &&Signer| !s.post_quantum;
    let main = signers
        .iter()
        .filter(names_sender)
        .find(classical)
        .or_else(|| signers.iter().find(names_sender))
        .or_else(|| signers.iter().find(classical))
        .unwrap_or(&signers[0]);
    (main.index, partner(signers, main))
}

/// The ML-DSA half of the hybrid signature `main` is the classical half of.
/// Without certificates the two of a pair cannot be told from strangers, so
/// two signatures alone then count as one.
fn partner(signers: &[Signer], main: &Signer) -> Option<usize> {
    if main.post_quantum {
        return None;
    }
    signers
        .iter()
        .filter(|s| s.post_quantum)
        .find(|s| match (&main.cert, &s.cert) {
            (Some(a), Some(b)) => shares_email(a, b),
            _ => signers.len() == 2,
        })
        .map(|s| s.index)
}

/// A hybrid signature holds only when both halves do. A half that fails
/// counts before one that cannot be judged.
fn combined(a: SignatureValidity, b: SignatureValidity) -> SignatureValidity {
    use SignatureValidity::*;
    [
        CryptographicallyInvalid,
        RefusedAlgorithm,
        UnsupportedAlgorithm,
        UnknownSigner,
    ]
    .into_iter()
    .find(|v| a == *v || b == *v)
    .unwrap_or(CryptographicallyValid)
}

pub(crate) fn verify_with_algorithms(
    data: &[u8],
    der: &[u8],
    known: &[X509],
    sender: Option<&str>,
    mut algorithms: Option<&mut SignatureAlgorithms>,
) -> Result<SignatureVerdict> {
    let base = SignatureVerdict {
        format: Some(SignatureFormat::S1),
        ..SignatureVerdict::malformed()
    };
    let Ok(mut cms) = CmsContentInfo::from_der(der) else {
        let _ = openssl::error::ErrorStack::get();
        return Ok(base);
    };
    let internal = |_| ossl_failed(SmimeError::Internal("stack".into()));
    let mut known_stack = Stack::new().map_err(internal)?;
    for c in known {
        known_stack.push(c.clone()).map_err(internal)?;
    }
    let signers = unsafe { judge_signers(&mut cms, &known_stack, data) };
    let _ = openssl::error::ErrorStack::get();
    if signers.is_empty() {
        return Ok(base);
    }
    let (main, half) = main_signer(&signers, sender);
    let (main, half) = (&signers[main], half.map(|i| &signers[i]));
    let validity = half.map_or(main.validity, |h| combined(main.validity, h.validity));
    let untrusted = unsafe {
        let certs = CMS_get1_certs(cms.as_ptr());
        if certs.is_null() {
            Stack::new().map_err(internal)?
        } else {
            Stack::<X509>::from_ptr(certs)
        }
    };
    if let Some(algorithms) = algorithms.as_deref_mut() {
        algorithms.digest_oid = main.digest_oid.clone();
        algorithms.signature_oid = main.signature_oid.clone();
        unsafe {
            let si = ffi::OPENSSL_sk_value(CMS_get0_SignerInfos(cms.as_ptr()), main.index as c_int);
            algorithms.signing_time = signing_time(si);
            algorithms.capabilities = capabilities(si);
        }
        algorithms.signers = signer_details(&cms, &signers, &untrusted, sender);
        let _ = openssl::error::ErrorStack::get();
    }
    let Some(cert) = main.cert.as_ref() else {
        return Ok(SignatureVerdict { validity, ..base });
    };
    let Ok(key) = cert.public_key() else {
        let _ = openssl::error::ErrorStack::get();
        return Ok(SignatureVerdict {
            validity: SignatureValidity::UnsupportedAlgorithm,
            ..base
        });
    };
    let weak_key = key.id() == Id::RSA && key.bits() < 2048;
    let judged = chain_status(cert, &untrusted, CertPurpose::SmimeSign);
    let chain = judged.status;
    if let Some(algorithms) = algorithms.as_deref_mut() {
        algorithms.chain_detail = judged.detail;
    }
    Ok(SignatureVerdict {
        validity,
        format: Some(SignatureFormat::S1),
        signer_fingerprint: Some(spki_fingerprint(&key)?),
        signer_cert_pem: pem(cert),
        encryption_cert_pem: preferred_encryption_cert(&cms, main.index, &untrusted)
            .and_then(|c| pem(&c)),
        chain_top_ca_pem: (chain == ChainStatus::UntrustedRoot)
            .then(|| top_ca(cert, &untrusted))
            .flatten()
            .and_then(|c| pem(&c)),
        revocation: judged.revocation(cert, &revocation::carried(der)),
        issuer_cert_pem: judged.issuer_pem(),
        chain,
        trust_source: judged.source,
        org_anchor_id: judged.org_anchor_id,
        email_match: sender.map(|e| email_match(cert, e)),
        weak_algorithm: main.weak_digest || half.is_some_and(|h| h.weak_digest) || weak_key,
        certificate_expired_now: openssl::asn1::Asn1Time::days_from_now(0)
            .map(|now| cert.not_after() < now)
            .unwrap_or(false),
        ca_certs_pem: ca_certs_pem(&untrusted),
        pq_signer_cert_pem: half
            .filter(|_| validity == SignatureValidity::CryptographicallyValid)
            .and_then(|h| h.cert.as_ref())
            .and_then(|c| pem(c)),
    })
}

fn pem(cert: &X509Ref) -> Option<String> {
    cert.to_pem().ok().and_then(|p| String::from_utf8(p).ok())
}

/// Every signature of the message, a hybrid pair counted once.
fn signer_details(
    cms: &CmsContentInfo,
    signers: &[Signer],
    untrusted: &Stack<X509>,
    sender: Option<&str>,
) -> Vec<SignerDetail> {
    let halves: Vec<usize> = signers.iter().filter_map(|s| partner(signers, s)).collect();
    signers
        .iter()
        .filter(|s| !halves.contains(&s.index))
        .map(|s| {
            let half = partner(signers, s).map(|i| &signers[i]);
            let cert = s.cert.as_deref();
            SignerDetail {
                validity: half.map_or(s.validity, |h| combined(s.validity, h.validity)),
                hybrid: half.is_some(),
                name: cert.and_then(|c| crate::certinfo::common_name(c)),
                emails: cert.map(crate::trust::cert_emails).unwrap_or_default(),
                fingerprint: cert
                    .and_then(|c| c.public_key().ok())
                    .and_then(|k| spki_fingerprint(&k).ok()),
                cert_pem: cert.and_then(pem),
                chain: cert.map(|c| chain_status(c, untrusted, CertPurpose::SmimeSign).status),
                email_match: cert.zip(sender).map(|(c, e)| email_match(c, e)),
                weak_algorithm: s.weak_digest,
                digest_oid: s.digest_oid.clone(),
                signature_oid: s.signature_oid.clone(),
                signing_time: unsafe {
                    let infos = CMS_get0_SignerInfos(cms.as_ptr());
                    signing_time(ffi::OPENSSL_sk_value(infos, s.index as c_int))
                },
            }
        })
        .collect()
}

const OID_MLDSA65_TEXT: &str = "2.16.840.1.101.3.4.3.18";
const OID_MLDSA87_TEXT: &str = "2.16.840.1.101.3.4.3.19";

/// ML-DSA-65 or ML-DSA-87 (FIPS 204, RFC 9881), the two Scomm writes.
fn is_mldsa_oid(oid: Option<&str>) -> bool {
    matches!(oid, Some(OID_MLDSA65_TEXT | OID_MLDSA87_TEXT))
}

/// Whether two certificates name a common email address.
fn shares_email(a: &X509Ref, b: &X509Ref) -> bool {
    let emails = |c: &X509Ref| -> Vec<String> {
        c.subject_alt_names()
            .map(|names| {
                names
                    .iter()
                    .filter_map(|n| n.email().map(|e| e.to_ascii_lowercase()))
                    .collect()
            })
            .unwrap_or_default()
    };
    let theirs = emails(b);
    emails(a).iter().any(|e| theirs.contains(e))
}

/// The certificate in [certs] that the signer's encryption-key preference
/// names (`id-aa-encrypKeyPref`, else Outlook's `msOE`), by issuer and
/// serial. Only the signed attributes count: they are covered by the
/// signature.
fn preferred_encryption_cert(
    cms: &CmsContentInfo,
    signer: usize,
    certs: &Stack<X509>,
) -> Option<X509> {
    let wanted = unsafe {
        let infos = CMS_get0_SignerInfos(cms.as_ptr());
        if infos.is_null() {
            return None;
        }
        let si = ffi::OPENSSL_sk_value(infos, signer as c_int);
        let mut found = None;
        for oid in [OID_ENCRYP_KEY_PREF, OID_MS_OE_KEY_PREF] {
            let text = oid.iter().map(u64::to_string).collect::<Vec<_>>().join(".");
            let Ok(obj) = openssl::asn1::Asn1Object::from_str(&text) else {
                continue;
            };
            let loc = CMS_signed_get_attr_by_OBJ(si, obj.as_ptr(), -1);
            if loc < 0 {
                continue;
            }
            let value = X509_ATTRIBUTE_get0_type(CMS_signed_get_attr(si, loc), 0);
            if value.is_null() {
                continue;
            }
            let mut out = ptr::null_mut();
            let n = i2d_ASN1_TYPE(value, &mut out);
            if n <= 0 || out.is_null() {
                continue;
            }
            let der = std::slice::from_raw_parts(out, n as usize).to_vec();
            ffi::CRYPTO_free(out.cast(), concat!(file!(), "\0").as_ptr().cast(), line!() as c_int);
            found = Some(der);
            break;
        }
        found
    };
    let _ = openssl::error::ErrorStack::get();
    let wanted = wanted?;
    certs.iter().find_map(|c| {
        let mut w = yasna::construct_der(|w| {
            w.write_sequence(|w| {
                let _ = issuer_and_serial(w, c);
            })
        });
        // `[0]` IMPLICIT differs from the bare SEQUENCE only in its tag.
        if wanted.first() == Some(&0xA0) {
            w[0] = 0xA0;
        }
        (w == wanted).then(|| c.to_owned())
    })
}

#[cfg(test)]
mod tests;

/// Checks every signature in a SignedData the engine just made with a key it
/// holds: a faulty calculation can reveal the private key, so such a
/// signature must never leave the engine. It covers the signed attributes,
/// which hold the digest of the message, so the message is not hashed again.
/// A hybrid pair must also name one email address, as readers require.
pub fn check_new_signature(der: &[u8]) -> Result<()> {
    let faulty = || ossl_failed(SmimeError::Internal("signature check failed".into()));
    let cms = CmsContentInfo::from_der(der).map_err(|_| faulty())?;
    unsafe {
        let infos = CMS_get0_SignerInfos(cms.as_ptr());
        let count = if infos.is_null() { 0 } else { ffi::OPENSSL_sk_num(infos) };
        if count < 1 || CMS_set1_signers_certs(cms.as_ptr(), ptr::null_mut(), 0) != count {
            return Err(faulty());
        }
        let mut signers = Vec::new();
        for i in 0..count {
            let si = ffi::OPENSSL_sk_value(infos, i);
            if CMS_SignerInfo_verify(si) != 1 {
                return Err(faulty());
            }
            let mut signer = ptr::null_mut();
            CMS_SignerInfo_get0_algs(
                si,
                ptr::null_mut(),
                &mut signer,
                ptr::null_mut(),
                ptr::null_mut(),
            );
            signers.push(X509Ref::from_ptr(signer));
        }
        if !signers.windows(2).all(|pair| shares_email(pair[0], pair[1])) {
            return Err(faulty());
        }
    }
    Ok(())
}

/// Checks a SignedData the engine built with a key it cannot read (an OS
/// store or an external key) before it leaves the engine
/// (refactor-device-key-stores N3): the signature must verify over `data`
/// and its signer must be `cert`. A key that does not belong to the
/// certificate, or a wrong external answer, fails here instead of sending
/// mail with a broken signature. Chain and revocation are not judged.
pub(crate) fn check_own_signature(data: &[u8], der: &[u8], cert: &X509) -> Result<()> {
    let verdict = verify(data, der, std::slice::from_ref(cert), None)?;
    let key = cert
        .public_key()
        .map_err(|_| ossl_failed(SmimeError::InvalidKey("certificate".into())))?;
    let expected = spki_fingerprint(&key)?;
    if verdict.validity == SignatureValidity::CryptographicallyValid
        && verdict.signer_fingerprint.as_deref() == Some(expected.as_str())
    {
        Ok(())
    } else {
        Err(SmimeError::Internal(
            "the key did not produce a valid signature for its certificate".into(),
        ))
    }
}
