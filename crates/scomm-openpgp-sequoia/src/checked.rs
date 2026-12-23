use sequoia_openpgp::crypto::{mpi, KeyPair, Signer};
use sequoia_openpgp::packet::{key, Key};
use sequoia_openpgp::types::HashAlgorithm;
use sequoia_openpgp::Result;

/// A signer that checks each signature against its public key before the
/// signature is used. A faulty calculation can reveal the private key, so
/// such a signature must never leave the engine. The check uses the digest
/// that was signed, so the message is hashed only once.
pub(crate) struct CheckedSigner(pub KeyPair);

impl Signer for CheckedSigner {
    fn public(&self) -> &Key<key::PublicParts, key::UnspecifiedRole> {
        self.0.public()
    }

    fn acceptable_hashes(&self) -> &[HashAlgorithm] {
        self.0.acceptable_hashes()
    }

    fn sign(&mut self, algorithm: HashAlgorithm, digest: &[u8]) -> Result<mpi::Signature> {
        let signature = self.0.sign(algorithm, digest)?;
        self.0.public().verify(&signature, algorithm, digest)?;
        Ok(signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sequoia_openpgp::packet::key::{Key4, PrimaryRole, SecretParts};
    use sequoia_openpgp::types::Curve;

    fn pair() -> KeyPair {
        let key: Key<SecretParts, PrimaryRole> =
            Key4::generate_ecc(true, Curve::Ed25519).unwrap().into();
        key.into_keypair().unwrap()
    }

    #[test]
    fn a_signature_the_public_key_does_not_accept_is_never_returned() {
        let digest = [7u8; 32];
        let good = pair();
        // The private half of one key with the public half of another stands
        // in for a calculation that went wrong.
        let faulty = KeyPair::new(good.public().clone(), pair().secret().clone()).unwrap();
        assert!(CheckedSigner(good).sign(HashAlgorithm::SHA256, &digest).is_ok());
        assert!(CheckedSigner(faulty).sign(HashAlgorithm::SHA256, &digest).is_err());
    }
}
