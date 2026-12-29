//! Classical NIST profiles. All key, certificate and CMS crypto uses OpenSSL.
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, PKey, PKeyRef, Private};
use scomm_smime_core::*;

use crate::bundle::{b64_decode, b64_encode, KeyEntry};
use crate::reader::ossl_failed;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    pub(crate) fn signing(self) -> &'static str {
        match self {
            Self::P256 => ALG_ECDSA_P256,
            Self::P384 => ALG_ECDSA_P384,
            Self::P521 => ALG_ECDSA_P521,
        }
    }

    pub(crate) fn encryption(self) -> &'static str {
        match self {
            Self::P256 => ALG_ECDH_P256,
            Self::P384 => ALG_ECDH_P384,
            Self::P521 => ALG_ECDH_P521,
        }
    }

    pub(crate) fn from_signing(alg: &str) -> Option<Self> {
        match alg {
            ALG_ECDSA_P256 => Some(Self::P256),
            ALG_ECDSA_P384 => Some(Self::P384),
            ALG_ECDSA_P521 => Some(Self::P521),
            _ => None,
        }
    }

    pub(crate) fn from_encryption(alg: &str) -> Option<Self> {
        match alg {
            ALG_ECDH_P256 => Some(Self::P256),
            ALG_ECDH_P384 => Some(Self::P384),
            ALG_ECDH_P521 => Some(Self::P521),
            _ => None,
        }
    }

    fn nid(self) -> Nid {
        match self {
            Self::P256 => Nid::X9_62_PRIME256V1,
            Self::P384 => Nid::SECP384R1,
            Self::P521 => Nid::SECP521R1,
        }
    }

    pub(crate) fn from_key<T: HasPublic>(key: &PKeyRef<T>) -> Result<Self> {
        let ec = key
            .ec_key()
            .map_err(|_| ossl_failed(SmimeError::InvalidKey("EC key".into())))?;
        match ec.group().curve_name() {
            Some(Nid::X9_62_PRIME256V1) => Ok(Self::P256),
            Some(Nid::SECP384R1) => Ok(Self::P384),
            Some(Nid::SECP521R1) => Ok(Self::P521),
            _ => Err(SmimeError::UnsupportedAlgorithm("EC curve".into())),
        }
    }

    pub(crate) fn digest(self) -> MessageDigest {
        match self {
            Self::P256 => MessageDigest::sha256(),
            Self::P384 => MessageDigest::sha384(),
            Self::P521 => MessageDigest::sha512(),
        }
    }
}

fn failed(e: openssl::error::ErrorStack) -> SmimeError {
    SmimeError::Internal(format!("EC: {e}"))
}

pub(crate) fn private_key(entry: &KeyEntry, curve: Curve) -> Result<PKey<Private>> {
    let der = b64_decode(
        entry
            .pkcs8_b64
            .as_deref()
            .ok_or(SmimeError::InvalidKey("missing EC key".into()))?,
    )?;
    let key = PKey::private_key_from_der(&der)
        .map_err(|_| ossl_failed(SmimeError::InvalidKey("EC private key".into())))?;
    if Curve::from_key(&key)? != curve {
        return Err(SmimeError::InvalidKey(
            "EC curve does not match entry".into(),
        ));
    }
    Ok(key)
}

/// The signing and/or encryption entry: each its own key pair with a
/// self-signed certificate.
pub(crate) fn entries_for(
    userid: &str,
    curve: Curve,
    years: Option<u32>,
    sign: bool,
    encrypt: bool,
) -> Result<Vec<KeyEntry>> {
    let mut out = Vec::new();
    if sign {
        out.push(entry(userid, curve, years, true)?);
    }
    if encrypt {
        out.push(entry(userid, curve, years, false)?);
    }
    Ok(out)
}

fn entry(userid: &str, curve: Curve, years: Option<u32>, signing: bool) -> Result<KeyEntry> {
    let group = EcGroup::from_curve_name(curve.nid()).map_err(failed)?;
    let key = PKey::from_ec_key(EcKey::generate(&group).map_err(failed)?).map_err(failed)?;
    // ECDH keys sign their own certificate, as other S/MIME clients expect.
    let cert = crate::ee_cert::build(
        userid,
        &key,
        if signing {
            crate::ee_cert::Usage::Signing
        } else {
            crate::ee_cert::Usage::KeyAgreement
        },
        None,
        &key,
        Some(curve.digest()),
        crate::ee_cert::new_validity(years)?,
    )?;
    if !cert.verify(&key).map_err(failed)? {
        return Err(SmimeError::Internal("EC certificate signature".into()));
    }
    Ok(KeyEntry {
        alg: if signing {
            curve.signing()
        } else {
            curve.encryption()
        }
        .into(),
        purpose: if signing { "signing" } else { "encryption" }.into(),
        cert_pem: String::from_utf8(cert.to_pem().map_err(failed)?)
            .map_err(|_| SmimeError::Internal("EC PEM".into()))?,
        spki_b64: b64_encode(&key.public_key_to_der().map_err(failed)?),
        pkcs8_b64: Some(b64_encode(&key.private_key_to_pkcs8().map_err(failed)?)),
        legacy_key_ids: Vec::new(),
        alias_certs: Vec::new(),
        chain_pem: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{bundle::KeyBundle, cert::rsa_encrypt_entry, CmsSmime};

    #[test]
    fn ec_and_rsa_recipients_open_the_same_message() {
        let engine = CmsSmime::new();
        let ec = engine
            .generate_key(&GenerateKeyOptions {
                userid: "ec@example.com".into(),
                profile: KeyProfile::ClassicalP256,
                ..Default::default()
            })
            .unwrap();
        let rsa = KeyBundle {
            v: 1,
            entries: vec![rsa_encrypt_entry("rsa@example.com").unwrap()],
        };
        let encrypted = engine
            .encrypt(
                b"mixed RSA and ECDH",
                &[&ec.public, &rsa.to_public_json().unwrap()],
                &EncryptOptions { armored: false },
            )
            .unwrap();
        for secret in [&ec.secret, &rsa.to_secret_json().unwrap()] {
            let opened = engine.decrypt(&encrypted, secret, None).unwrap();
            assert_eq!(opened.plaintext, b"mixed RSA and ECDH");
            // Standard recipients get CBC EnvelopedData (audit S1).
            assert_eq!(opened.format, FORMAT_F0_STD);
        }
    }
}
