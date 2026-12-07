//! Post-quantum and Curve25519 primitives must come from OpenSSL only.
//! Fails when `Cargo.lock` gains another implementation, so a dependency
//! update cannot bring one in silently.

const FORBIDDEN: &[&str] = &[
    "ml-kem", "ml-dsa", "slh-dsa", "fips203", "fips204", "fips205", "kyber",
    "pqc_kyber", "dilithium", "x-wing", "oqs", "oqs-sys", "libcrux",
    "x25519-dalek", "ed25519-dalek", "curve25519-dalek",
];
const FORBIDDEN_PREFIXES: &[&str] = &["pqcrypto", "libcrux-", "liboqs"];

#[test]
fn lockfile_has_no_crypto_outside_openssl() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock");
    let lock = std::fs::read_to_string(&root).expect("workspace Cargo.lock");
    let bad: Vec<&str> = lock
        .lines()
        .filter_map(|l| l.strip_prefix("name = \""))
        .filter_map(|l| l.strip_suffix('"'))
        .filter(|n| FORBIDDEN.contains(n) || FORBIDDEN_PREFIXES.iter().any(|p| n.starts_with(p)))
        .collect();
    assert!(bad.is_empty(), "crypto crates outside OpenSSL in Cargo.lock: {bad:?}");
}
