//! Builds the operating-system key glue in `native/`: the shared OpenSSL
//! provider (`oskeys_core.c`) with the Windows backend (`winkeys.c`) on
//! Windows, or the macOS backend (`mackeys.c`) on macOS. Other targets
//! compile nothing here and link no platform libraries.

fn main() {
    for f in ["oskeys.h", "oskeys_core.c", "winkeys.c", "mackeys.c"] {
        println!("cargo:rerun-if-changed=native/{f}");
    }
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let backend = match os.as_str() {
        "windows" => "native/winkeys.c",
        "macos" => "native/mackeys.c",
        _ => return,
    };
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
