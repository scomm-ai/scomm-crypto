//! Classical artifact proof of possession: Curve25519 secret export, and
//! NIST P-curve ECDSA signatures and ECDH secrets computed in place.

use sequoia_openpgp::crypto::mpi::{PublicKey as MpiPublic, SecretKeyMaterial as MpiSecret};
use sequoia_openpgp::types::Curve;
use sequoia_openpgp::crypto::Password;
use sequoia_openpgp::packet::key::SecretKeyMaterial;
use sequoia_openpgp::Cert;
use scomm_openpgp_core::*;

use crate::{parse_cert, reject_librepgp};

pub(crate) fn secret_cert(private_key: &[u8]) -> Result<Cert> {
    let cert = parse_cert(private_key)?;
    reject_librepgp(&cert)?;
    if !cert.is_tsk() {
        return Err(OpenPgpError::InvalidKey("no secret key material".into()));
    }
    Ok(cert)
}

fn password(passphrase: Option<&str>) -> Option<Password> {
    passphrase.filter(|s| !s.is_empty()).map(Password::from)
}

fn unlock_key(
    key: sequoia_openpgp::packet::Key<
        sequoia_openpgp::packet::key::SecretParts,
        sequoia_openpgp::packet::key::UnspecifiedRole,
    >,
    password: &Option<Password>,
) -> Result<
    sequoia_openpgp::packet::Key<
        sequoia_openpgp::packet::key::SecretParts,
        sequoia_openpgp::packet::key::UnspecifiedRole,
    >,
> {
    if key.has_unencrypted_secret() {
        return Ok(key);
    }
    let Some(pw) = password else {
        return Err(OpenPgpError::InvalidArgument("passphrase required".into()));
    };
    key.decrypt_secret(pw)
        .map_err(|_| OpenPgpError::DecryptionFailed)
}

pub fn export_curve_secret(
    private_key: &[u8],
    passphrase: Option<&str>,
    signing: bool,
) -> Result<Vec<u8>> {
    curve_secret(&secret_cert(private_key)?, passphrase, signing)
}

pub(crate) fn curve_secret(
    cert: &Cert,
    passphrase: Option<&str>,
    signing: bool,
) -> Result<Vec<u8>> {
    let pw = password(passphrase);
    for ka in cert.keys().secret() {
        let unlocked = unlock_key(ka.key().clone(), &pw)?;
        match unlocked.secret() {
            SecretKeyMaterial::Unencrypted(unenc) => {
                let public = ka.key().mpis();
                if let Some(bytes) = unenc.map(|mpis| curve_scalar(public, mpis, signing)) {
                    if bytes.len() != 32 {
                        return Err(OpenPgpError::InvalidKey("curve25519 secret".into()));
                    }
                    return Ok(bytes);
                }
            }
            SecretKeyMaterial::Encrypted(_) => return Err(OpenPgpError::DecryptionFailed),
        }
    }
    Err(if signing {
        OpenPgpError::NoSuitableSigningKey
    } else {
        OpenPgpError::NoSuitableEncryptionKey
    })
}

fn curve_scalar(public: &MpiPublic, mpis: &MpiSecret, signing: bool) -> Option<Vec<u8>> {
    match (public, mpis, signing) {
        // RFC 9580 (v6, or v4 with the new algorithm ids): raw native bytes.
        (_, MpiSecret::Ed25519 { x }, true) => Some(x.as_ref().to_vec()),
        (_, MpiSecret::X25519 { x }, false) => Some(x.as_ref().to_vec()),
        // v4 legacy EdDSA (22): the MPI is the 32-byte seed, big-endian with
        // leading zeros stripped.
        (MpiPublic::EdDSA { curve: Curve::Ed25519, .. }, MpiSecret::EdDSA { scalar }, true)
            if scalar.value().len() <= 32 =>
        {
            Some(scalar.value_padded(32).to_vec())
        }
        // v4 legacy ECDH (18) on Curve25519: the MPI holds the X25519 scalar
        // byte-reversed (RFC 9580 section 11.2.4 / RFC 4880bis 5.6.6).
        (MpiPublic::ECDH { curve: Curve::Cv25519, .. }, MpiSecret::ECDH { scalar }, false)
            if scalar.value().len() <= 32 =>
        {
            let mut raw = scalar.value_padded(32).to_vec();
            raw.reverse();
            Some(raw)
        }
        _ => None,
    }
}

/// NIST curve named by a directory algorithm (`openpgp-ecdsa-p384`,
/// `openpgp-ecdh-p256`, ...): the OpenPGP curve, its OpenSSL group and the
/// hash the directory verifies ECDSA proofs with.
fn nist_curve(
    algorithm: &str,
    prefix: &str,
) -> Result<(Curve, openssl::nid::Nid, openssl::hash::MessageDigest)> {
    use openssl::{hash::MessageDigest, nid::Nid};
    match algorithm.strip_prefix(prefix) {
        Some("p256") => Ok((Curve::NistP256, Nid::X9_62_PRIME256V1, MessageDigest::sha256())),
        Some("p384") => Ok((Curve::NistP384, Nid::SECP384R1, MessageDigest::sha384())),
        Some("p521") => Ok((Curve::NistP521, Nid::SECP521R1, MessageDigest::sha512())),
        _ => Err(OpenPgpError::UnsupportedAlgorithm(algorithm.into())),
    }
}

fn ssl_err(e: openssl::error::ErrorStack) -> OpenPgpError {
    OpenPgpError::Internal(format!("openssl: {e}"))
}

/// The unlocked NIST key (`signing`: ECDSA, else ECDH) on `curve`, as an
/// OpenSSL key. The scalar is copied into a BIGNUM, which OpenSSL clears on drop.
fn nist_pkey(
    cert: &Cert,
    passphrase: Option<&str>,
    curve: &Curve,
    nid: openssl::nid::Nid,
    signing: bool,
) -> Result<openssl::pkey::PKey<openssl::pkey::Private>> {
    use openssl::{bn::{BigNum, BigNumContext}, ec::{EcGroup, EcKey, EcPoint}, pkey::PKey};
    let pw = password(passphrase);
    for ka in cert.keys().secret() {
        let q = match (ka.key().mpis(), signing) {
            (MpiPublic::ECDSA { curve: c, q }, true) if c == curve => q,
            (MpiPublic::ECDH { curve: c, q, .. }, false) if c == curve => q,
            _ => continue,
        };
        let unlocked = unlock_key(ka.key().clone(), &pw)?;
        let SecretKeyMaterial::Unencrypted(unenc) = unlocked.secret() else {
            return Err(OpenPgpError::DecryptionFailed);
        };
        let scalar = unenc
            .map(|mpis| match mpis {
                MpiSecret::ECDSA { scalar } | MpiSecret::ECDH { scalar } => {
                    BigNum::from_slice(scalar.value()).ok()
                }
                _ => None,
            })
            .ok_or_else(|| OpenPgpError::InvalidKey("nist secret".into()))?;
        let group = EcGroup::from_curve_name(nid).map_err(ssl_err)?;
        let mut ctx = BigNumContext::new().map_err(ssl_err)?;
        let point = EcPoint::from_bytes(&group, q.value(), &mut ctx)
            .map_err(|_| OpenPgpError::InvalidKey("nist public point".into()))?;
        let ec = EcKey::from_private_components(&group, &scalar, &point).map_err(ssl_err)?;
        ec.check_key()
            .map_err(|_| OpenPgpError::InvalidKey("secret does not match public key".into()))?;
        return PKey::from_ec_key(ec).map_err(ssl_err);
    }
    Err(if signing {
        OpenPgpError::NoSuitableSigningKey
    } else {
        OpenPgpError::NoSuitableEncryptionKey
    })
}

/// Raw ECDSA proof (DER) over `data` with the key's NIST ECDSA key named by
/// `algorithm` (`openpgp-ecdsa-p256|p384|p521`, hashed SHA-256/384/512).
pub fn pop_sign_raw(
    data: &[u8],
    private_key: &[u8],
    passphrase: Option<&str>,
    algorithm: &str,
) -> Result<Vec<u8>> {
    sign_raw(data, &secret_cert(private_key)?, passphrase, algorithm)
}

pub(crate) fn sign_raw(
    data: &[u8],
    cert: &Cert,
    passphrase: Option<&str>,
    algorithm: &str,
) -> Result<Vec<u8>> {
    let (curve, nid, md) = nist_curve(algorithm, "openpgp-ecdsa-")?;
    let pkey = nist_pkey(cert, passphrase, &curve, nid, true)?;
    let mut signer = openssl::sign::Signer::new(md, &pkey).map_err(ssl_err)?;
    signer.update(data).map_err(ssl_err)?;
    signer.sign_to_vec().map_err(ssl_err)
}

/// Raw ECDH shared secret (the X coordinate) between the key's NIST ECDH
/// subkey named by `algorithm` (`openpgp-ecdh-p256|p384|p521`) and a peer
/// SPKI (DER) on the same curve.
pub fn pop_ecdh_shared(
    private_key: &[u8],
    passphrase: Option<&str>,
    algorithm: &str,
    peer_spki: &[u8],
) -> Result<Vec<u8>> {
    ecdh_shared(&secret_cert(private_key)?, passphrase, algorithm, peer_spki)
}

pub(crate) fn ecdh_shared(
    cert: &Cert,
    passphrase: Option<&str>,
    algorithm: &str,
    peer_spki: &[u8],
) -> Result<Vec<u8>> {
    let (curve, nid, _) = nist_curve(algorithm, "openpgp-ecdh-")?;
    let peer = openssl::pkey::PKey::public_key_from_der(peer_spki)
        .map_err(|_| OpenPgpError::InvalidArgument("peer key is not an SPKI".into()))?;
    let peer_nid = peer.ec_key().ok().and_then(|k| k.group().curve_name());
    if peer_nid != Some(nid) {
        return Err(OpenPgpError::InvalidArgument(format!(
            "peer key is not on the {algorithm} curve"
        )));
    }
    let pkey = nist_pkey(cert, passphrase, &curve, nid, false)?;
    let mut deriver = openssl::derive::Deriver::new(&pkey).map_err(ssl_err)?;
    deriver.set_peer(&peer).map_err(ssl_err)?;
    deriver.derive_to_vec().map_err(ssl_err)
}
