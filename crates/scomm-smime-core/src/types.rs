#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyProfile {
    /// Ed25519 signing and X25519 encryption (the existing default).
    Classical,
    /// Classical dual-publish plus `smime-mlkem768-x25519` encrypt and `pqc-mldsa65` sign.
    PqcCms,
    /// Only `smime-mlkem768-x25519` encrypt (ABI 4). No classical entries.
    PqcEncryption,
    /// Only `pqc-mldsa65` sign with its certificate (ABI 4). No classical entries.
    PqcSigning,
    /// ABI 24, "High": only `smime-mlkem1024-x448` encrypt.
    PqcEncryptionHigh,
    /// ABI 24, "High": only `pqc-mldsa87` sign with its certificate.
    PqcSigningHigh,
    /// ABI 8: ECDSA signing and ECDH encryption on NIST P-256.
    ClassicalP256,
    /// ABI 8: ECDSA signing and ECDH encryption on NIST P-384.
    ClassicalP384,
    /// ABI 8: ECDSA signing and ECDH encryption on NIST P-521.
    ClassicalP521,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerateKeyOptions {
    pub userid: String,
    pub passphrase: Option<String>,
    pub profile: KeyProfile,
    /// Certificate lifetime from now, in years ([MIN_VALIDITY_YEARS] to
    /// [MAX_VALIDITY_YEARS]). `None` keeps the fixed 2024-2034 window.
    pub validity_years: Option<u32>,
    /// S/MIME ABI 24: keep the signing entry. With [Self::encrypt], which
    /// entries a classical profile creates; each is its own key pair and
    /// certificate. Both true is what every earlier ABI generated. The
    /// single-purpose PQC profiles ignore these.
    pub sign: bool,
    /// Keep the encryption entry. The Ed25519/X25519 profile needs the
    /// signing entry to issue the X25519 certificate, so it refuses
    /// encryption without signing.
    pub encrypt: bool,
}

/// Shortest and longest certificate lifetime [GenerateKeyOptions] accepts.
pub const MIN_VALIDITY_YEARS: u32 = 1;
pub const MAX_VALIDITY_YEARS: u32 = 10;

impl Default for GenerateKeyOptions {
    fn default() -> Self {
        Self {
            userid: String::new(),
            passphrase: None,
            profile: KeyProfile::Classical,
            validity_years: None,
            sign: true,
            encrypt: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUsage {
    Signing,
    Encryption,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmimeCertInfo {
    pub fingerprint: String,
    pub serial: String,
    pub algorithm: String,
    pub email: Option<String>,
    pub subject: String,
    pub not_before: i64,
    pub not_after: i64,
    pub usage: KeyUsage,
    pub has_secret: bool,
    pub pqc: bool,
    /// Earlier IDs of this key (an ML-DSA key's ID before it gained a
    /// certificate); references to them still mean this key.
    pub legacy_key_ids: Vec<String>,
    /// The public key as SubjectPublicKeyInfo DER, base64; empty when the
    /// entry has none (ABI 28).
    pub spki_b64: String,
    /// Uppercase hex; what a saved contact knows this key by (ABI 28).
    pub key_fingerprint: String,
    /// False when the entry's certificate is for another key or cannot be
    /// read (ABI 28).
    pub certificate_matches: bool,
}

impl SmimeCertInfo {
    pub fn is_pqc(&self) -> bool {
        self.pqc || is_pqc_catalog(&self.algorithm)
    }
}

pub fn is_pqc_catalog(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("mlkem")
        || n.contains("mldsa")
        || n.contains("ml-kem")
        || n.contains("ml-dsa")
        || n.starts_with("pqc-")
}

/// An ML-KEM key alone, never one of Scomm's hybrid pairs.
pub fn is_mlkem_alone(alg: &str) -> bool {
    alg == ALG_MLKEM768 || alg == ALG_MLKEM1024
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmimeKeyInfo {
    pub identities: Vec<SmimeCertInfo>,
}

impl SmimeKeyInfo {
    pub fn is_pqc(&self) -> bool {
        self.identities.iter().any(|c| c.is_pqc())
    }

    pub fn is_pqc_signing(&self) -> bool {
        self.identities.iter().any(|c| {
            c.usage == KeyUsage::Signing
                && (c.pqc || c.algorithm.eq_ignore_ascii_case("pqc-mldsa65"))
        })
    }

    pub fn primary_algorithm(&self) -> String {
        self.identities
            .iter()
            .find(|c| c.usage == KeyUsage::Encryption)
            .or_else(|| self.identities.first())
            .map(|c| c.algorithm.clone())
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug)]
pub struct GeneratedKey {
    pub public: Vec<u8>,
    pub secret: Vec<u8>,
    pub info: SmimeKeyInfo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignOptions {
    pub detached: bool,
    /// Ed25519, ML-DSA, RSA or one of the curve-specific ECDSA algorithms. A bundle can hold
    /// several signing keys, so the caller always names the one it means.
    pub algorithm: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptOptions {
    pub armored: bool,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self { armored: true }
    }
}

#[derive(Clone, Debug)]
pub struct DecryptResult {
    pub plaintext: Vec<u8>,
    pub algorithm: String,
    /// Which message format was opened, for example [`FORMAT_F0_SCOMM`].
    /// Anything other than an authenticated format is shown to the user as
    /// not integrity protected.
    pub format: String,
}

/// AES-CBC EnvelopedData as older Scomm builds write it: RSA-OAEP-SHA256 key
/// transport, or X25519 / ML-KEM-768+X25519 recipients with an XOR-wrapped
/// content key. Read-only; not integrity protected.
pub const FORMAT_F0_SCOMM: &str = "f0-scomm";

/// EnvelopedData from other clients (AES-CBC, RSA key transport). Read-only;
/// standard but not integrity protected.
pub const FORMAT_F0_STD: &str = "f0-std";

/// RFC 5083 AuthEnvelopedData (AES-GCM). Integrity protected.
pub const FORMAT_F1: &str = "f1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureValidity {
    CryptographicallyValid,
    CryptographicallyInvalid,
    UnknownSigner,
    MalformedSignature,
    /// The engine cannot compute this algorithm. Says nothing about the
    /// signature.
    UnsupportedAlgorithm,
    /// The digest is too weak to prove anything (MD5). Never a valid
    /// signature.
    RefusedAlgorithm,
}

#[derive(Clone, Debug)]
pub struct VerificationResult {
    pub validity: SignatureValidity,
}

/// S1: RFC 5652 SignedData. S0: the legacy `SEQUENCE { oid, data, sig }`
/// older Scomm builds write; never a source of trust on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureFormat {
    S1,
    S0,
}

/// Path B result for the signer certificate (`design.md` "Trust model").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainStatus {
    /// Chains to a CA the system trusts, or to a bundled root the system does
    /// not know, with the S/MIME purpose, inside validity. `trust_source`
    /// says which.
    TrustedRoot,
    /// Chains to an organization anchor the user added (Phase B), whose
    /// scope covers every address in the certificate. The anchor's id is in
    /// the verdict's `org_anchor_id`.
    TrustedOrgAnchor,
    /// Self-signed, unknown CA, no roots loaded, or any other chain error.
    UntrustedRoot,
    /// No signer certificate (S0, or the signer could not be found).
    NoChain,
    Expired,
    NotYetValid,
    WrongPurpose,
    /// The operating system knows the CA and refuses it. No other list makes
    /// up for that (DOC-05 TSP-02.01).
    RefusedBySystem,
}

/// Per-signature result. Validity and trust are separate: the app decides
/// `verified` from this plus its own pins, never from validity alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureVerdict {
    pub validity: SignatureValidity,
    /// `None` when the input is not a signature at all.
    pub format: Option<SignatureFormat>,
    /// Lowercase hex SHA-256 of the signer's SubjectPublicKeyInfo DER, the
    /// same for S0 and S1 so an upgrade does not look like a key change.
    pub signer_fingerprint: Option<String>,
    /// The signer certificate as PEM, for display and saving (S1 only).
    pub signer_cert_pem: Option<String>,
    /// The sender's encryption certificate from the message (D2): the one
    /// its encryption-key preference names, as PEM. `None` when the message
    /// names none or does not carry it.
    pub encryption_cert_pem: Option<String>,
    pub chain: ChainStatus,
    /// Who vouches for a trusted chain: `system`, `system-added` (a CA added
    /// on this device), `built-in` or `organization`.
    pub trust_source: Option<&'static str>,
    /// The organization anchor that made the chain trusted, when `chain` is
    /// `TrustedOrgAnchor`.
    pub org_anchor_id: Option<String>,
    /// When the chain is untrusted: the topmost CA certificate the message
    /// carries above the signer, as PEM, which the user may choose to trust
    /// as an organization anchor (Phase B, "Trust this organization").
    pub chain_top_ca_pem: Option<String>,
    /// `X509_check_email` against the sender; `None` when no sender was
    /// given or there is no certificate.
    pub email_match: Option<bool>,
    /// SHA-1 or MD5 digest, or an RSA key under 2048 bits.
    pub weak_algorithm: bool,
    /// The signer certificate's revocation status from CRLs and OCSP
    /// responses the message carries or the app added (task 5.1). Checked
    /// only for a trusted chain.
    pub revocation: Revocation,
    /// The certificate that issued the signer's, as PEM, when the chain is
    /// trusted: what an OCSP request names (task 5.3).
    pub issuer_cert_pem: Option<String>,
    /// The signer certificate's end date is past now, even when the chain
    /// was judged at an earlier time (task 4.5: "trusted, certificate has
    /// since expired").
    pub certificate_expired_now: bool,
    /// The CA certificates the message carries, as PEM, for the app's
    /// intermediate cache (task 4.6). Never trusted by being here.
    pub ca_certs_pem: Vec<String>,
    /// The ML-DSA-65 signer's certificate when the message carries the S3
    /// hybrid pair (both signatures verified), as PEM; `None` otherwise.
    pub pq_signer_cert_pem: Option<String>,
}

impl SignatureVerdict {
    pub fn malformed() -> Self {
        SignatureVerdict {
            validity: SignatureValidity::MalformedSignature,
            format: None,
            signer_fingerprint: None,
            signer_cert_pem: None,
            encryption_cert_pem: None,
            chain: ChainStatus::NoChain,
            trust_source: None,
            org_anchor_id: None,
            chain_top_ca_pem: None,
            email_match: None,
            weak_algorithm: false,
            revocation: Revocation::default(),
            issuer_cert_pem: None,
            certificate_expired_now: false,
            ca_certs_pem: Vec::new(),
            pq_signer_cert_pem: None,
        }
    }
}

/// What a certificate is checked for against the bundled roots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertPurpose {
    SmimeSign,
    SmimeEncrypt,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertCheck {
    pub chain: ChainStatus,
    /// As in [`SignatureVerdict::org_anchor_id`].
    pub org_anchor_id: Option<String>,
    pub email_match: Option<bool>,
    /// As in [`SignatureVerdict::revocation`], from the data the app added.
    pub revocation: Revocation,
    /// As in [`SignatureVerdict::issuer_cert_pem`].
    pub issuer_cert_pem: Option<String>,
    /// As in [`SignatureVerdict::trust_source`].
    pub trust_source: Option<&'static str>,
}

/// Whether a certificate was found revoked (task 5.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RevocationStatus {
    /// No fresh CRL or OCSP response covers the certificate.
    #[default]
    NotChecked,
    Good,
    Revoked,
}

/// Where the revocation data that decided came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationSource {
    /// Carried in the signed message (RFC 5940).
    Message,
    /// Added by the user.
    Imported,
    /// Fetched online with the user's opt-in (task 5.3).
    Fetched,
    /// Known to the operating system.
    System,
}

/// A CRL or an OCSP response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationKind {
    Crl,
    Ocsp,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Revocation {
    pub status: RevocationStatus,
    /// RFC 5280 reason name (`keyCompromise`, …) when revoked and given.
    pub reason: Option<String>,
    /// Unix seconds, when revoked.
    pub revoked_at: Option<i64>,
    pub source: Option<RevocationSource>,
    pub kind: Option<RevocationKind>,
    /// The deciding CRL's or response's thisUpdate, Unix seconds.
    pub updated_at: Option<i64>,
}

#[derive(Clone, Debug, Default)]
pub struct MessageInfo {
    pub encrypted: bool,
    pub signed: bool,
    pub pqc: bool,
    /// An enveloped message also wraps the content key to a classical
    /// recipient, so it is not post-quantum confidential and a classical key
    /// may open it.
    pub classical_recipient: bool,
    pub algorithm: String,
}

pub const ALG_RSA_OAEP: &str = "smime-rsa-oaep-sha256";
pub const ALG_X25519: &str = "smime-x25519";
pub const ALG_RSA_PSS: &str = "smime-rsa-pss-sha256";
/// RSA PKCS#1 v1.5 with SHA-256, the SignedData the app has always sent.
pub const ALG_RSA_PKCS1: &str = "smime-rsa-pkcs1-sha256";
pub const ALG_ECDSA_P256: &str = "smime-ecdsa-p256-sha256";
pub const ALG_ECDSA_P384: &str = "smime-ecdsa-p384-sha384";
pub const ALG_ECDSA_P521: &str = "smime-ecdsa-p521-sha512";
pub const ALG_ECDH_P256: &str = "smime-ecdh-p256";
pub const ALG_ECDH_P384: &str = "smime-ecdh-p384";
pub const ALG_ECDH_P521: &str = "smime-ecdh-p521";
pub const ALG_ED25519: &str = "smime-ed25519";
pub const ALG_MLKEM_HYBRID: &str = "smime-mlkem768-x25519";
pub const ALG_MLDSA65: &str = "pqc-mldsa65";
/// S/MIME ABI 24, "High": ML-DSA-87 signing entry with its certificate.
pub const ALG_MLDSA87: &str = "pqc-mldsa87";
/// S/MIME ABI 24, "High": `id-MLKEM1024-X448-SHA3-256` encryption entry
/// (draft-ietf-lamps-pq-composite-kem-24).
pub const ALG_MLKEM1024_X448: &str = "smime-mlkem1024-x448";
/// ABI 27: another person's certificate with an ML-KEM key alone (RFC 9935),
/// encrypted to as RFC 9936 says. Scomm never makes such a key.
pub const ALG_MLKEM768: &str = "smime-mlkem768";
pub const ALG_MLKEM1024: &str = "smime-mlkem1024";
/// Sign with the S3 hybrid pair: a classical SignerInfo and an ML-DSA-65
/// one (audit 2026-12-08). ABI 16.
pub const ALG_HYBRID_MLDSA65: &str = "smime-hybrid-mldsa65";
