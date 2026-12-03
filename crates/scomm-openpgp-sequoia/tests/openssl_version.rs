//! The engine must be built with exactly the OpenSSL release Scomm ships.
//! Bump this together with the `openssl-src` rev in the workspace
//! `Cargo.toml` and `OPENSSL_VERSION` in `.github/workflows/test.yml`.

const REQUIRED: &str = "4.1.1";

#[test]
fn links_the_required_openssl_release() {
    let version = openssl::version::version();
    assert!(
        version.starts_with(&format!("OpenSSL {REQUIRED} ")),
        "built against {version:?}, required OpenSSL {REQUIRED}"
    );
    // 0xMNN00PP0: major 4, minor 1, patch 1.
    assert_eq!(openssl::version::number(), 0x4010_0010, "{version}");
}
