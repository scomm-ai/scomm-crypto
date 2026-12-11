//! Builds the Windows certificate store glue (`native/winkeys.c`) on
//! Windows targets only. Other targets compile nothing here and link no
//! Windows libraries.

fn main() {
    println!("cargo:rerun-if-changed=native/winkeys.c");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let include =
        std::env::var("DEP_OPENSSL_INCLUDE").expect("openssl-sys exports its include directory");
    cc::Build::new()
        .file("native/winkeys.c")
        .include(include)
        .warnings(true)
        .compile("scomm_winkeys");
    for lib in ["crypt32", "ncrypt", "user32"] {
        println!("cargo:rustc-link-lib={lib}");
    }
}
