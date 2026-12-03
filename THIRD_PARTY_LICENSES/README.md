# Third-party licenses

Files here are copied from the **pinned** crate release, not paraphrased.

| File | Component | Version | SPDX |
|---|---|---|---|
| `sequoia-openpgp-2.5.1-LICENSE.txt` | sequoia-openpgp | 2.5.1 | LGPL-2.0-or-later |

Crypto backend (crate features):

- Shipped libraries: Sequoia `crypto-openssl` with vendored OpenSSL 4.1.1 on every shipped OS (the only OpenSSL; `tests/openssl_version.rs` and CI enforce it), including Android and iOS. The OpenSSL sources that were under the old OpenSSL license are Apache-2.0 as of this release.

Ship the matching notices with the native library. Do not statically merge this into Scomm.AI in a way that requires distributing Scomm.AI source; prefer a replaceable shared library where the platform allows.
