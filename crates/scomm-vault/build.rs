//! Builds the operating system's key store access (`native/keystore.c`).

fn main() {
    println!("cargo:rerun-if-changed=native/keystore.c");
    println!("cargo:rerun-if-changed=native/keystore.h");
    let include =
        std::env::var("DEP_OPENSSL_INCLUDE").expect("openssl-sys exports its include directory");
    cc::Build::new()
        .file("native/keystore.c")
        .include(include)
        .warnings(true)
        .compile("scomm_keystore");
    match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("windows") => println!("cargo:rustc-link-lib=crypt32"),
        Ok("linux") => println!("cargo:rustc-link-lib=dl"),
        Ok("macos" | "ios") => {
            for framework in ["Security", "CoreFoundation"] {
                println!("cargo:rustc-link-lib=framework={framework}");
            }
        }
        _ => {}
    }
}
