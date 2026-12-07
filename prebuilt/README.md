# Prebuilt `scomm_crypto` libraries

CI builds these cdylibs and commits them here. App builds copy the file for the
host triple from the pinned revision. They do not compile OpenSSL or download
anything, so pin a revision that CI has published.

One library holds OpenPGP, S/MIME and the shared primitives. Its exported
symbols (`scomm_openpgp_*`, `scomm_prims_*`, `scomm_smime_*`) are the same as
in the former `scomm_openpgp` library; only the file name changed.

**Not yet published.** The `scomm_openpgp` binaries that the scomm-openpgp CI
committed were removed from this folder when the library was renamed (they
remain in the history). The first `prebuilt.yml` run on `main` fills it again.

iOS is not a loose dylib. CI wraps the device and simulator slices into
`dart/scomm_crypto/ios/scomm_crypto/Frameworks/libscomm_crypto.xcframework`.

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
| `aarch64-apple-ios` | `dart/scomm_crypto/ios/scomm_crypto/Frameworks/libscomm_crypto.xcframework` (device slice) |
| `aarch64-apple-ios-sim`, `x86_64-apple-ios` | same xcframework (simulator slice) |
