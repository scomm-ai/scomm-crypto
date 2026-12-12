//! Builds the operating-system key glue in `native/`: the shared OpenSSL
//! provider (`oskeys_core.c`) with the Windows backend (`winkeys.c`) on
//! Windows, or the Apple backend (`mackeys.c`) on macOS and iOS. Other
//! targets compile nothing here and link no platform libraries.
//!
//! Sets `cfg(oskeys)` where a backend is built.

fn main() {
    for f in ["oskeys.h", "oskeys_core.c", "winkeys.c", "mackeys.c"] {
        println!("cargo:rerun-if-changed=native/{f}");
    }
    println!("cargo:rustc-check-cfg=cfg(oskeys)");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let backend = match os.as_str() {
        "windows" => "native/winkeys.c",
        "macos" | "ios" => "native/mackeys.c",
        _ => return,
    };
    println!("cargo:rustc-cfg=oskeys");
    let include =
        std::env::var("DEP_OPENSSL_INCLUDE").expect("openssl-sys exports its include directory");
    let mut build = cc::Build::new();
    build
        .file("native/oskeys_core.c")
        .file(backend)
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
    } else {
        for fw in ["Security", "CoreFoundation"] {
            println!("cargo:rustc-link-lib=framework={fw}");
        }
    }
}
