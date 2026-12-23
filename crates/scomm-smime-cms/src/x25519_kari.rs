//! X25519 recipients in the standard form: KeyAgreeRecipientInfo as
//! RFC 8418 defines it, for keys with a certificate. OpenSSL 4.1 CMS can
//! neither write nor open these, so the recipient is built and read here.
//! OpenSSL still encrypts the content and does every calculation.
//!
//! OpenSSL hands out no content key. A KEKRecipientInfo under a random key
//! carries it across: the writer replaces that one by the real recipients,
//! the reader puts one in their place.

use std::ffi::{c_int, c_void};
use std::ptr;

use foreign_types::ForeignType;
use openssl::cipher::Cipher;
use openssl::cipher_ctx::{CipherCtx, CipherCtxFlags};
use openssl::cms::CmsContentInfo;
use openssl::hash::MessageDigest;
use openssl::md::{Md, MdRef};
use openssl::pkey::Id;
use openssl::pkey_ctx::{HkdfMode, PkeyCtx};
use openssl::rand::rand_bytes;
use openssl::x509::X509Ref;
use openssl_sys as ffi;
use scomm_smime_core::*;
use yasna::models::ObjectIdentifier;
use yasna::{BERReader, Tag};

use crate::bundle::{b64_decode, KeyBundle};
use crate::cert::{x25519_dh, x25519_pair};
use crate::reader::{cleanse, ossl_failed, release_plaintext};

const OID_X25519: &[u64] = &[1, 3, 101, 110];
const OID_AES256_WRAP: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 45];
/// `dhSinglePass-stdDH-hkdf-sha256-scheme` (RFC 8418 section 7).
const OID_HKDF_SHA256: &[u64] = &[1, 2, 840, 113549, 1, 9, 16, 3, 19];
const KEY_LEN: usize = 32;
const ID_LEN: usize = 16;

extern "C" {
    fn CMS_add0_recipient_key(
        cms: *mut ffi::CMS_ContentInfo,
        nid: c_int,
        key: *mut u8,
        keylen: usize,
        id: *mut u8,
        idlen: usize,
        date: *mut c_void,
        other_type_id: *mut ffi::ASN1_OBJECT,
        other_type: *mut ffi::ASN1_TYPE,
    ) -> *mut c_void;
    fn CMS_decrypt_set1_key(
        cms: *mut ffi::CMS_ContentInfo,
        key: *mut u8,
        keylen: usize,
        id: *const u8,
        idlen: usize,
    ) -> c_int;
}

/// Key material wiped when dropped.
struct Wiped(Vec<u8>);

impl Drop for Wiped {
    fn drop(&mut self) {
        cleanse(&mut self.0);
    }
}

/// The recipient that carries the content key across.
pub(crate) struct Carrier {
    id: [u8; ID_LEN],
    kek: Wiped,
}

impl Carrier {
    fn new() -> Result<Self> {
        let mut out = Carrier {
            id: [0; ID_LEN],
            kek: Wiped(vec![0; KEY_LEN]),
        };
        rand_bytes(&mut out.id)
            .and_then(|()| rand_bytes(&mut out.kek.0))
            .map_err(|e| SmimeError::Internal(e.to_string()))?;
        Ok(out)
    }

    /// Adds the carrier to a message being written.
    pub(crate) fn add_to(cms: &CmsContentInfo) -> Result<Self> {
        let carrier = Self::new()?;
        unsafe {
            let key = ffi::CRYPTO_malloc(KEY_LEN, c"kari".as_ptr(), 0).cast::<u8>();
            let id = ffi::CRYPTO_malloc(ID_LEN, c"kari".as_ptr(), 0).cast::<u8>();
            if !key.is_null() && !id.is_null() {
                ptr::copy_nonoverlapping(carrier.kek.0.as_ptr(), key, KEY_LEN);
                ptr::copy_nonoverlapping(carrier.id.as_ptr(), id, ID_LEN);
                let (cms, none) = (cms.as_ptr(), ptr::null_mut());
                // NID_undef: id-aes256-wrap for a 32-byte key.
                let ri = CMS_add0_recipient_key(
                    cms, 0, key, KEY_LEN, id, ID_LEN, none, ptr::null_mut(), ptr::null_mut(),
                );
                if !ri.is_null() {
                    return Ok(carrier);
                }
                cleanse(std::slice::from_raw_parts_mut(key, KEY_LEN));
            }
            ffi::CRYPTO_free(key.cast(), c"kari".as_ptr(), 0);
            ffi::CRYPTO_free(id.cast(), c"kari".as_ptr(), 0);
        }
        Err(ossl_failed(SmimeError::Internal("KEK recipient".into())))
    }

    /// KEKRecipientInfo (RFC 5652 section 6.2.3) that wraps `cek`.
    fn recipient_info(&self, cek: &[u8]) -> Result<Vec<u8>> {
        let wrapped = wrap(&self.kek.0, cek)?;
        Ok(yasna::construct_der(|w| {
            w.write_tagged_implicit(Tag::context(2), |w| {
                w.write_sequence(|w| {
                    w.next().write_u8(4);
                    w.next().write_sequence(|w| w.next().write_bytes(&self.id));
                    write_algorithm(w.next(), OID_AES256_WRAP);
                    w.next().write_bytes(&wrapped);
                })
            })
        }))
    }

    /// The content key, when `info` is this carrier's recipient.
    fn content_key(&self, info: &[u8]) -> Option<Result<Wiped>> {
        let (id, wrapped) = yasna::parse_der(info, |r| {
            r.read_tagged_implicit(Tag::context(2), |r| {
                r.read_sequence(|r| {
                    r.next().read_u8()?;
                    // A Scomm KEM recipient has more in its identifier.
                    let id = r.next().read_sequence(|r| {
                        let id = r.next().read_bytes()?;
                        while r.read_optional(|r| r.read_der())?.is_some() {}
                        Ok(id)
                    })?;
                    r.next().read_der()?;
                    Ok((id, r.next().read_bytes()?))
                })
            })
        })
        .ok()?;
        (id == self.id).then(|| unwrap(&self.kek.0, &wrapped))
    }
}

/// `der`, a message written with `carrier`, for `recipients` instead: the
/// certificate and the raw public key of each.
pub(crate) fn address(
    der: &[u8],
    carrier: &Carrier,
    recipients: &[(&X509Ref, [u8; KEY_LEN])],
) -> Result<Vec<u8>> {
    let message = Envelope::parse(der)?;
    let mut infos = Vec::new();
    let mut cek = None;
    for info in message.infos()? {
        match carrier.content_key(info) {
            Some(key) => cek = Some(key?),
            None => infos.push(info.to_vec()),
        }
    }
    let cek = cek.ok_or_else(|| SmimeError::Internal("content key".into()))?;
    for (cert, public) in recipients {
        infos.push(recipient_info(cert, public, &cek.0)?);
    }
    Ok(message.with_infos(infos))
}

/// One KeyAgreeRecipientInfo with its own ephemeral key.
fn recipient_info(cert: &X509Ref, public: &[u8; KEY_LEN], cek: &[u8]) -> Result<Vec<u8>> {
    let (mut secret, ephemeral, _) = x25519_pair()?;
    // OpenSSL refuses the all-zero shared secret RFC 8418 forbids.
    let shared = x25519_dh(&secret, public).map(|s| Wiped(s.to_vec()));
    cleanse(&mut secret);
    let info = shared_info(OID_AES256_WRAP, None, KEY_LEN);
    let kek = Kdf::Hkdf(Md::sha256()).derive(&shared?.0, None, &info, KEY_LEN)?;
    let wrapped = wrap(&kek.0, cek)?;
    let issuer = cert
        .issuer_name()
        .to_der()
        .map_err(|_| ossl_failed(SmimeError::InvalidKey("certificate issuer".into())))?;
    let serial = cert
        .serial_number()
        .to_bn()
        .map_err(|_| ossl_failed(SmimeError::InvalidKey("certificate serial".into())))?
        .to_vec();
    Ok(yasna::construct_der(|w| {
        w.write_tagged_implicit(Tag::context(1), |w| {
            w.write_sequence(|w| {
                w.next().write_u8(3);
                w.next().write_tagged(Tag::context(0), |w| {
                    w.write_tagged_implicit(Tag::context(1), |w| {
                        w.write_sequence(|w| {
                            write_algorithm(w.next(), OID_X25519);
                            w.next().write_bitvec_bytes(&ephemeral, KEY_LEN * 8);
                        })
                    })
                });
                w.next().write_sequence(|w| {
                    w.next().write_oid(&oid(OID_HKDF_SHA256));
                    write_algorithm(w.next(), OID_AES256_WRAP);
                });
                w.next().write_sequence(|w| {
                    w.next().write_sequence(|w| {
                        w.next().write_sequence(|w| {
                            w.next().write_der(&issuer);
                            w.next().write_bigint_bytes(&serial, true);
                        });
                        w.next().write_bytes(&wrapped);
                    })
                });
            })
        })
    }))
}

/// Opens a message for one of the bundle's X25519 keys. The AES key wrap
/// says whether a key fits, so the certificate a recipient names does not
/// matter. `WrongPrivateKey` when none does.
pub(crate) fn decrypt(
    der: &[u8],
    authenticated: bool,
    bundle: &KeyBundle,
) -> Result<DecryptResult> {
    let secrets: Vec<Wiped> = bundle
        .encryption_entries()
        .filter(|e| e.alg == ALG_X25519)
        .filter_map(|e| b64_decode(e.pkcs8_b64.as_ref()?).ok())
        .filter(|raw| raw.len() == KEY_LEN)
        .map(Wiped)
        .collect();
    if secrets.is_empty() {
        return Err(SmimeError::WrongPrivateKey);
    }
    // OpenSSL's own encoding has definite lengths, whatever came in.
    let der = CmsContentInfo::from_der(der)
        .and_then(|cms| cms.to_der())
        .map_err(|_| ossl_failed(SmimeError::MalformedMessage))?;
    let message = Envelope::parse(&der)?;
    let agreements: Vec<Agreement> = message
        .infos()?
        .into_iter()
        .filter_map(|info| Agreement::parse(info))
        .collect();
    let cek = secrets
        .iter()
        .find_map(|secret| agreements.iter().find_map(|a| a.content_key(&secret.0)))
        .ok_or(SmimeError::WrongPrivateKey)?;
    let mut carrier = Carrier::new()?;
    let der = message.with_infos(vec![carrier.recipient_info(&cek.0)?]);
    let cms = CmsContentInfo::from_der(&der)
        .map_err(|_| ossl_failed(SmimeError::MalformedMessage))?;
    let set = unsafe {
        let kek = &mut carrier.kek.0;
        CMS_decrypt_set1_key(cms.as_ptr(), kek.as_mut_ptr(), kek.len(), carrier.id.as_ptr(), ID_LEN)
    };
    if set != 1 {
        return Err(ossl_failed(SmimeError::Internal("content key".into())));
    }
    Ok(DecryptResult {
        plaintext: unsafe { release_plaintext(&cms) }?,
        algorithm: ALG_X25519.to_string(),
        format: if authenticated { FORMAT_F1 } else { FORMAT_F0_STD }.to_string(),
    })
}

/// What an X25519 KeyAgreeRecipientInfo holds.
struct Agreement {
    ephemeral: [u8; KEY_LEN],
    ukm: Option<Vec<u8>>,
    kdf: Kdf,
    wrap: ObjectIdentifier,
    kek_len: usize,
    wrapped: Vec<Vec<u8>>,
}

impl Agreement {
    /// `None` for any other recipient.
    fn parse(info: &[u8]) -> Option<Self> {
        yasna::parse_der(info, |r| {
            r.read_tagged_implicit(Tag::context(1), |r| {
                r.read_sequence(|r| {
                    r.next().read_u8()?;
                    let ephemeral = r.next().read_tagged(Tag::context(0), |r| {
                        r.read_tagged_implicit(Tag::context(1), |r| {
                            r.read_sequence(|r| {
                                let algorithm = read_algorithm(r.next())?.0;
                                let (key, bits) = r.next().read_bitvec_bytes()?;
                                let fits = algorithm == oid(OID_X25519) && bits == KEY_LEN * 8;
                                key.try_into().ok().filter(|_| fits).ok_or_else(invalid)
                            })
                        })
                    })?;
                    let ukm = r.read_optional(|r| {
                        r.read_tagged(Tag::context(1), |r| r.read_bytes())
                    })?;
                    let (kdf, wrap) = r.next().read_sequence(|r| {
                        let kdf = r.next().read_oid()?;
                        Ok((kdf, read_algorithm(r.next())?.0))
                    })?;
                    let wrapped = r.next().collect_sequence_of(|r| {
                        r.read_sequence(|r| {
                            r.next().read_der()?;
                            r.next().read_bytes()
                        })
                    })?;
                    let kdf = Kdf::named(&kdf).ok_or_else(invalid)?;
                    let kek_len = wrap_key_len(&wrap).ok_or_else(invalid)?;
                    Ok(Agreement { ephemeral, ukm, kdf, wrap, kek_len, wrapped })
                })
            })
        })
        .ok()
    }

    fn content_key(&self, secret: &[u8]) -> Option<Wiped> {
        let shared = Wiped(x25519_dh(secret, &self.ephemeral).ok()?.to_vec());
        let info = shared_info(self.wrap.components(), self.ukm.as_deref(), self.kek_len);
        let kek = self
            .kdf
            .derive(&shared.0, self.ukm.as_deref(), &info, self.kek_len)
            .ok()?;
        self.wrapped.iter().find_map(|w| unwrap(&kek.0, w).ok())
    }
}

/// `ECC-CMS-SharedInfo` (RFC 5753 section 7.2).
fn shared_info(wrap: &[u64], ukm: Option<&[u8]>, kek_len: usize) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            write_algorithm(w.next(), wrap);
            if let Some(ukm) = ukm {
                w.next().write_tagged(Tag::context(0), |w| w.write_bytes(ukm));
            }
            let bits = (kek_len as u32 * 8).to_be_bytes();
            w.next().write_tagged(Tag::context(2), |w| w.write_bytes(&bits));
        })
    })
}

/// The derivations of RFC 8418 sections 2.1 and 2.2.
#[derive(Clone, Copy)]
enum Kdf {
    X963(MessageDigest),
    Hkdf(&'static MdRef),
}

impl Kdf {
    fn named(id: &ObjectIdentifier) -> Option<Self> {
        Some(match id.to_string().as_str() {
            "1.3.132.1.11.1" => Kdf::X963(MessageDigest::sha256()),
            "1.3.132.1.11.2" => Kdf::X963(MessageDigest::sha384()),
            "1.3.132.1.11.3" => Kdf::X963(MessageDigest::sha512()),
            "1.2.840.113549.1.9.16.3.19" => Kdf::Hkdf(Md::sha256()),
            "1.2.840.113549.1.9.16.3.20" => Kdf::Hkdf(Md::sha384()),
            "1.2.840.113549.1.9.16.3.21" => Kdf::Hkdf(Md::sha512()),
            _ => return None,
        })
    }

    fn derive(self, shared: &[u8], ukm: Option<&[u8]>, info: &[u8], len: usize) -> Result<Wiped> {
        let mut out = Wiped(vec![0u8; len]);
        let done = match self {
            // One block is enough: no digest here is shorter than a key.
            Kdf::X963(md) => openssl::hash::Hasher::new(md).and_then(|mut h| {
                h.update(shared)?;
                h.update(&1u32.to_be_bytes())?;
                h.update(info)?;
                let block = Wiped(h.finish()?.to_vec());
                out.0.copy_from_slice(&block.0[..len]);
                Ok(())
            }),
            Kdf::Hkdf(md) => PkeyCtx::new_id(Id::HKDF).and_then(|mut ctx| {
                ctx.derive_init()?;
                ctx.set_hkdf_md(md)?;
                ctx.set_hkdf_mode(HkdfMode::EXTRACT_THEN_EXPAND)?;
                if let Some(ukm) = ukm {
                    ctx.set_hkdf_salt(ukm)?;
                }
                ctx.set_hkdf_key(shared)?;
                ctx.add_hkdf_info(info)?;
                ctx.derive(Some(&mut out.0)).map(|_| ())
            }),
        };
        done.map_err(|e| SmimeError::Internal(format!("key derivation: {e}")))?;
        Ok(out)
    }
}

/// Key length of an AES key wrap algorithm.
fn wrap_key_len(id: &ObjectIdentifier) -> Option<usize> {
    match id.to_string().as_str() {
        "2.16.840.1.101.3.4.1.5" => Some(16),
        "2.16.840.1.101.3.4.1.25" => Some(24),
        "2.16.840.1.101.3.4.1.45" => Some(32),
        _ => None,
    }
}

fn wrap(kek: &[u8], cek: &[u8]) -> Result<Vec<u8>> {
    key_wrap(kek, cek, true).map(|mut out| std::mem::take(&mut out.0))
}

/// Fails unless `kek` is the key that wrapped it.
fn unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Wiped> {
    key_wrap(kek, wrapped, false)
}

/// AES key wrap, RFC 3394.
fn key_wrap(kek: &[u8], data: &[u8], wrapping: bool) -> Result<Wiped> {
    let name = match kek.len() {
        16 => "AES-128-WRAP",
        24 => "AES-192-WRAP",
        _ => "AES-256-WRAP",
    };
    let run = || {
        let cipher = Cipher::fetch(None, name, None)?;
        let mut ctx = CipherCtx::new()?;
        ctx.set_flags(CipherCtxFlags::FLAG_WRAP_ALLOW);
        let mut out = Wiped(Vec::with_capacity(data.len() + 16));
        if wrapping {
            ctx.encrypt_init(Some(&cipher), Some(kek), None)?;
        } else {
            ctx.decrypt_init(Some(&cipher), Some(kek), None)?;
        }
        ctx.cipher_update_vec(data, &mut out.0)?;
        Ok(out)
    };
    run().map_err(|e: openssl::error::ErrorStack| SmimeError::Internal(format!("key wrap: {e}")))
}

fn oid(arcs: &[u64]) -> ObjectIdentifier {
    ObjectIdentifier::from_slice(arcs)
}

/// An AlgorithmIdentifier without parameters.
fn write_algorithm(w: yasna::DERWriter, arcs: &[u64]) {
    w.write_sequence(|w| w.next().write_oid(&oid(arcs)));
}

fn read_algorithm(r: BERReader) -> yasna::ASN1Result<(ObjectIdentifier, Option<Vec<u8>>)> {
    r.read_sequence(|r| Ok((r.next().read_oid()?, r.read_optional(|r| r.read_der())?)))
}

fn invalid() -> yasna::ASN1Error {
    yasna::ASN1Error::new(yasna::ASN1ErrorKind::Invalid)
}

/// EnvelopedData or AuthEnvelopedData cut around its recipients, without
/// copying the content.
struct Envelope<'a> {
    content_type: &'a [u8],
    /// Version, and `originatorInfo` when there is one.
    head: &'a [u8],
    infos: &'a [u8],
    tail: &'a [u8],
}

impl<'a> Envelope<'a> {
    fn parse(der: &'a [u8]) -> Result<Self> {
        let (content_info, _) = element(der, 0x30)?;
        let (_, after_type) = element(content_info, 0x06)?;
        let content_type = &content_info[..content_info.len() - after_type.len()];
        let (body, _) = element(element(after_type, 0xa0)?.0, 0x30)?;
        let (_, mut rest) = element(body, 0x02)?;
        if rest.first() == Some(&0xa0) {
            rest = element(rest, 0xa0)?.1;
        }
        let (infos, tail) = element(rest, 0x31)?;
        Ok(Envelope {
            content_type,
            head: &body[..body.len() - rest.len()],
            infos,
            tail,
        })
    }

    fn infos(&self) -> Result<Vec<&'a [u8]>> {
        let (mut out, mut rest) = (Vec::new(), self.infos);
        while let Some(tag) = rest.first() {
            let (_, after) = element(rest, *tag)?;
            out.push(&rest[..rest.len() - after.len()]);
            rest = after;
        }
        Ok(out)
    }

    fn with_infos(&self, mut infos: Vec<Vec<u8>>) -> Vec<u8> {
        infos.sort(); // DER orders a SET OF
        let set: usize = infos.iter().map(Vec::len).sum();
        let body = self.head.len() + header_len(set) + set + self.tail.len();
        let content = header_len(body) + body;
        let all = self.content_type.len() + header_len(content) + content;
        let mut out = Vec::with_capacity(header_len(all) + all);
        write_header(&mut out, 0x30, all);
        out.extend_from_slice(self.content_type);
        write_header(&mut out, 0xa0, content);
        write_header(&mut out, 0x30, body);
        out.extend_from_slice(self.head);
        write_header(&mut out, 0x31, set);
        infos.iter().for_each(|i| out.extend_from_slice(i));
        out.extend_from_slice(self.tail);
        out
    }
}

/// The content of the DER element `input` starts with, and what follows it.
fn element(input: &[u8], tag: u8) -> Result<(&[u8], &[u8])> {
    let bad = SmimeError::MalformedMessage;
    let (&first, rest) = input.split_first().ok_or(bad.clone())?;
    let (&length, rest) = rest.split_first().ok_or(bad.clone())?;
    if first != tag {
        return Err(bad);
    }
    let (len, rest) = match length {
        0..=0x7f => (length as usize, rest),
        0x81..=0x84 => {
            let (bytes, rest) = rest
                .split_at_checked(length as usize & 0x7f)
                .ok_or(bad.clone())?;
            (bytes.iter().fold(0, |n, b| n << 8 | *b as usize), rest)
        }
        _ => return Err(bad),
    };
    rest.split_at_checked(len).ok_or(bad)
}

fn header_len(len: usize) -> usize {
    let mut out = Vec::new();
    write_header(&mut out, 0, len);
    out.len()
}

fn write_header(out: &mut Vec<u8>, tag: u8, len: usize) {
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes = len.to_be_bytes();
    let bytes = &bytes[bytes.iter().position(|b| *b != 0).unwrap_or(0)..];
    out.push(0x80 | bytes.len() as u8);
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests;
