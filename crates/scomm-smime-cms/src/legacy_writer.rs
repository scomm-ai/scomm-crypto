//! Writers of the old S0 signature format, for tests of its reader
//! ([crate::legacy]). Nothing else writes it.

use scomm_smime_core::*;
use yasna::models::ObjectIdentifier;
use yasna::Tag;

use crate::bundle::KeyEntry;
use crate::cms_envelop::{oid, sign_ed25519_raw, sign_pss_raw};
use crate::legacy::{OID_ED25519, OID_MLDSA_ORI, OID_RSA_PSS, OID_SIGNED};
use crate::pqc;

fn wrap_content_info(content_type: ObjectIdentifier, inner: Vec<u8>) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_oid(&content_type);
            w.next().write_tagged(Tag::context(0), |w| {
                w.write_der(&inner);
            });
        });
    })
}

fn s0(alg: &[u64], data: &[u8], sig: &[u8]) -> Vec<u8> {
    let signed = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_oid(&oid(alg));
            w.next().write_bytes(data);
            w.next().write_bytes(sig);
        });
    });
    wrap_content_info(oid(OID_SIGNED), signed)
}

pub fn sign_ed25519(data: &[u8], entry: &KeyEntry) -> Result<Vec<u8>> {
    Ok(s0(OID_ED25519, data, &sign_ed25519_raw(data, entry)?))
}

pub fn sign_pss(data: &[u8], entry: &KeyEntry) -> Result<Vec<u8>> {
    Ok(s0(OID_RSA_PSS, data, &sign_pss_raw(data, entry)?))
}

pub fn sign_mldsa(data: &[u8], entry: &KeyEntry) -> Result<Vec<u8>> {
    Ok(s0(OID_MLDSA_ORI, data, &pqc::sign_mldsa(data, entry)?))
}
