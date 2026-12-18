//! ML-KEM-1024+X448 (algorithm 36) in a v3 PKESK, as RFC 9980 section 4.3.1
//! and the section 11 registry entry define it: the symmetric algorithm
//! octet goes in plaintext before the wrapped session key and must be AES.
//!
//! Sequoia 2.5 refuses this form (`classify_pk_algo` in packet/pkesk.rs), so a
//! SEIPDv1 message to a High key and a v4 key failed (audit FUN-01). These two
//! functions do what Sequoia does for algorithm 35, for algorithm 36.

use sequoia_openpgp::crypto::mpi::Ciphertext;
use sequoia_openpgp::crypto::{Decryptor, SessionKey};
use sequoia_openpgp::packet::key::{KeyParts, KeyRole};
use sequoia_openpgp::packet::pkesk::PKESK3;
use sequoia_openpgp::packet::{Key, PKESK};
use sequoia_openpgp::types::{PublicKeyAlgorithm, SymmetricAlgorithm};

/// A v3 PKESK wrapping [session_key] (used with [algo]) for [key].
pub(crate) fn pkesk<P: KeyParts, R: KeyRole>(
    algo: SymmetricAlgorithm,
    session_key: &SessionKey,
    key: &Key<P, R>,
) -> sequoia_openpgp::Result<PKESK> {
    if key.pk_algo() != PublicKeyAlgorithm::MLKEM1024_X448 {
        return Ok(PKESK3::for_recipient(algo, session_key, key)?.into());
    }
    let mut esk = key.encrypt(session_key)?;
    match esk {
        Ciphertext::MLKEM1024_X448 { esk: ref mut wrapped, .. } => {
            let mut with_algo = Vec::with_capacity(1 + wrapped.len());
            with_algo.push(algo.into());
            with_algo.extend_from_slice(wrapped);
            *wrapped = with_algo.into();
        }
        _ => return Err(anyhow::anyhow!("ML-KEM-1024+X448 key gave another ciphertext")),
    }
    Ok(PKESK3::new(Some(key.keyid()), key.pk_algo(), esk)?.into())
}

/// Opens a v3 PKESK for algorithm 36. None when [pkesk] is another kind, so
/// the caller uses Sequoia's own decryption.
pub(crate) fn decrypt(
    pkesk: &PKESK,
    decryptor: &mut dyn Decryptor,
) -> Option<sequoia_openpgp::Result<(Option<SymmetricAlgorithm>, SessionKey)>> {
    let PKESK::V3(p) = pkesk else { return None };
    if p.pk_algo() != PublicKeyAlgorithm::MLKEM1024_X448 {
        return None;
    }
    Some(open(p.esk(), decryptor))
}

fn open(
    esk: &Ciphertext,
    decryptor: &mut dyn Decryptor,
) -> sequoia_openpgp::Result<(Option<SymmetricAlgorithm>, SessionKey)> {
    if decryptor.public().pk_algo() != PublicKeyAlgorithm::MLKEM1024_X448 {
        return Err(anyhow::anyhow!("not an ML-KEM-1024+X448 key"));
    }
    let Ciphertext::MLKEM1024_X448 { ecdh, mlkem, esk } = esk else {
        return Err(anyhow::anyhow!("not an ML-KEM-1024+X448 ciphertext"));
    };
    let (&algo, wrapped) = esk
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("short ESK"))?;
    let algo = SymmetricAlgorithm::from(algo);
    // RFC 9980 4.3.1: only AES in a v3 PKESK.
    if !matches!(
        algo,
        SymmetricAlgorithm::AES128 | SymmetricAlgorithm::AES192 | SymmetricAlgorithm::AES256
    ) {
        return Err(anyhow::anyhow!("v3 ML-KEM PKESK must name AES"));
    }
    let size = algo.key_size()?;
    let ciphertext = Ciphertext::MLKEM1024_X448 {
        ecdh: ecdh.clone(),
        mlkem: mlkem.clone(),
        esk: wrapped.into(),
    };
    let key = decryptor.decrypt(&ciphertext, Some(size))?;
    // RFC 9980 4.3.1: the key length must match the named algorithm.
    if key.len() != size {
        return Err(anyhow::anyhow!("session key has the wrong size"));
    }
    Ok((Some(algo), key))
}
