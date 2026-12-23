//! Builds the operating-system key glue in `native/`: the shared OpenSSL
//! provider (`oskeys_core.c`) with the Windows backend (`winkeys.c`) on
//! Windows, the Apple backend (`mackeys.c`) on macOS and iOS, or the
//! PKCS #11 backend (`p11keys.c`, modules loaded with dlopen) on Linux.
//! Every one of them also gets external keys (`extkeys.c`); Android gets
//! only those (no store) and links no platform libraries.
//!
//! Sets `cfg(oskeys)` where a store backend is built and `cfg(extkeys)`
//! wherever the provider is.

fn main() {
    for f in [
        "oskeys.h",
        "oskeys_core.c",
        "winkeys.c",
        "mackeys.c",
        "p11keys.c",
        "pkcs11_min.h",
        "extkeys.c",
        "ostrust.h",
        "ostrust_win.c",
        "ostrust_apple.c",
    ] {
        println!("cargo:rerun-if-changed=native/{f}");
    }
    println!("cargo:rustc-check-cfg=cfg(oskeys)");
    println!("cargo:rustc-check-cfg=cfg(extkeys)");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let backend = match os.as_str() {
        "windows" => Some("native/winkeys.c"),
        "macos" | "ios" => Some("native/mackeys.c"),
        "linux" => Some("native/p11keys.c"),
        "android" => None,
        _ => return,
    };
    if backend.is_some() {
        println!("cargo:rustc-cfg=oskeys");
    }
    println!("cargo:rustc-cfg=extkeys");
    // What the system says about a certificate chain (`ostrust.rs`).
    let trust = match os.as_str() {
        "windows" => Some("native/ostrust_win.c"),
        "macos" | "ios" => Some("native/ostrust_apple.c"),
        _ => None,
    };
    let include =
        std::env::var("DEP_OPENSSL_INCLUDE").expect("openssl-sys exports its include directory");
    let mut build = cc::Build::new();
    build
        .file("native/oskeys_core.c")
        .file("native/extkeys.c")
        .files(backend)
        .files(trust)
        .include(include)
        .warnings(true);
    if os == "macos" {
        // SecKeychain* search-list APIs are deprecated but still the only way
        // to name a keychain file (tests use a temporary one).
        build.flag("-Wno-deprecated-declarations");
    }
    build.compile("scomm_oskeys");
    if os == "windows" {
        for lib in ["crypt32", "ncrypt", "user32"] {
            println!("cargo:rustc-link-lib={lib}");
        }
    } else if os == "android" {
        // Nothing: external keys need only OpenSSL.
    } else if os == "linux" {
        // dlopen and dlsym (part of libc on current glibc).
        println!("cargo:rustc-link-lib=dl");
    } else {
        for fw in ["Security", "CoreFoundation"] {
            println!("cargo:rustc-link-lib=framework={fw}");
        }
    }
}
