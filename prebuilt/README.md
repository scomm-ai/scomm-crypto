# Prebuilt `scomm_crypto` libraries

The built libraries are files of a GitHub Release, not of this repository. CI
(`.github/workflows/prebuilt.yml`) builds the complete set, uploads it, checks
that every file downloads, and then commits `libraries.sha256`: the name of the
Release and the SHA-256 of each library.

An app build downloads the library for its target into `prebuilt/<triple>/`
(ignored by git), checks the hash on every build, and stops when it does not
match. So a pinned revision still names the exact binary. The builds do not
compile OpenSSL.

- **Pin a "Publish prebuilt" commit.** Other commits still name the libraries of
  an earlier one.
- **Never delete or change a `prebuilt-...` Release.** App versions that pin it
  could not be built again.
- `SCOMM_CRYPTO_RELEASE_URL` replaces the download address, for a mirror or a
  test (not on iOS). The hash still has to match.

One library holds OpenPGP, S/MIME, the key vault and the shared primitives.

| Triple | File |
| --- | --- |
| `x86_64-pc-windows-msvc` | `scomm_crypto.dll` |
| `i686-pc-windows-msvc` | `scomm_crypto.dll` |
| `aarch64-pc-windows-msvc` | `scomm_crypto.dll` |
| `x86_64-unknown-linux-gnu` | `libscomm_crypto.so` |
| `i686-unknown-linux-gnu` | `libscomm_crypto.so` |
| `aarch64-unknown-linux-gnu` | `libscomm_crypto.so` |
| `x86_64-apple-darwin` | `libscomm_crypto.dylib` |
| `aarch64-apple-darwin` | `libscomm_crypto.dylib` |
| `x86_64-linux-android` | `libscomm_crypto.so` |
| `i686-linux-android` | `libscomm_crypto.so` |
| `aarch64-linux-android` | `libscomm_crypto.so` |
| `armv7-linux-androideabi` | `libscomm_crypto.so` |

In a Release each file is named `<triple>-<file>`.

iOS is not a loose dylib. CI wraps the device and simulator slices into
`ios-xcframework-libscomm_crypto.xcframework.zip`. Swift Package Manager
downloads and checks it: CI writes its address and checksum into
`dart/scomm_crypto/ios/scomm_crypto/Package.swift`. CocoaPods is not supported.
