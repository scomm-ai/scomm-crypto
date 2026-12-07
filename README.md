# scomm-crypto

The Scomm.AI end-to-end encryption library: OpenPGP and S/MIME in one Cargo
workspace, built into one native library (`scomm_crypto`) with one bundled
OpenSSL 4.1.1, and used from Dart through one Flutter FFI plugin
(`dart/scomm_crypto`).

This repository merges `scomm-openpgp` and `scomm-smime` with both complete
Git histories. OpenPGP and S/MIME stay separate crates with their own C API,
error codes and licence. Nothing in it contacts a network.

## Layout

```
crates/
  scomm-openpgp-core  scomm-openpgp-sequoia  scomm-openpgp-ffi   OpenPGP (Sequoia 2.5.1)
  scomm-smime-core    scomm-smime-cms        scomm-smime-ffi     S/MIME (OpenSSL CMS)
include/              scomm_openpgp.h, scomm_smime.h (unchanged), scomm_crypto.h (includes both)
dart/scomm_crypto/    Flutter FFI plugin: scomm_openpgp.dart, scomm_smime.dart, scomm_crypto.dart
abi/                  frozen ABI contract (exports, signatures, error codes, headers)
tests/contract/       differential harness: an old and a new library side by side
prebuilt/<triple>/    committed release libraries (published by prebuilt.yml)
interop/              GnuPG and sample corpora for the interop tests
scripts/              check_dead_code.py, abi_check.py
docs/                 architecture, the two original READMEs, verification matrix
```

`scomm-openpgp-ffi` builds the `scomm_crypto` library (cdylib and staticlib).
It links `scomm-smime-ffi`, so the one library exports `scomm_openpgp_*`
(ABI 7), `scomm_prims_*` and `scomm_smime_*` (ABI 13): 95 symbols, the same
as the `scomm_openpgp` library it replaces. Only the file name changed.

## Build and test

```bash
cargo test --locked --workspace
cargo build --locked --release -p scomm-openpgp-ffi   # target/release/(lib)scomm_crypto.*
```

The interop tests need `gpg` (OpenPGP) and an OpenSSL 4.1 CLI (S/MIME, path in
`SCOMM_OPENSSL_CLI`). They skip when a tool is missing unless
`SCOMM_INTEROP_REQUIRE_TOOLS=1` is set, as CI does. On Windows the GnuPG tests
also need `SCOMM_INTEROP_GNUPGHOME` (an MSYS path such as `/tmp/sgw`) and
serial test threads.

The two `rfc9980_vectors` tests that call the key directory's own encoder or
verifier are ignored by default and need `node` and `SCOMM_PUBKEY_DIR`
pointing at a `pubkey` checkout. The encoder's output is also checked
without them, from frozen fixtures in `tests/fixtures/rfc9980`.

ABI check of a checkout and a built library:

```bash
python3 scripts/abi_check.py snapshot . --out /tmp/abi
python3 scripts/abi_check.py exports target/release/libscomm_crypto.so --out /tmp/abi/exports.txt
python3 scripts/abi_check.py diff abi /tmp/abi
```

## Dart

```yaml
dependencies:
  scomm_crypto:
    git:
      url: https://github.com/scomm-ai/scomm-crypto
      path: dart/scomm_crypto
```

`package:scomm_crypto/scomm_openpgp.dart` and
`package:scomm_crypto/scomm_smime.dart` export the same classes as the old
`scomm_openpgp` and `scomm_smime` packages. The library is found through
`SCOMM_CRYPTO_LIB` (or the old `SCOMM_OPENPGP_LIB`), then by its platform
name.

## Licences

Each part keeps the licence it had in its original repository. Nothing was
relicensed by the merge.

| Path | Licence | Notice |
|---|---|---|
| `crates/scomm-openpgp-*` | LGPL-2.0-or-later | `LICENSE` |
| `crates/scomm-smime-*` | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `dart/scomm_crypto/` except `lib/scomm_smime.dart`, `lib/src/smime/`, `test/smime_*` | LGPL-2.0-or-later | `LICENSE` |
| `dart/scomm_crypto/lib/scomm_smime.dart`, `lib/src/smime/`, `test/smime_*` | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `include/scomm_openpgp.h`, `interop/gnupg/`, `prebuilt/`, `scripts/check_dead_code.py`, `docs/architecture.md`, `docs/scomm-openpgp-README.md` | LGPL-2.0-or-later | `LICENSE` |
| `include/scomm_smime.h`, `interop/samples/`, `docs/scomm-smime-README.md` | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `sequoia-openpgp` 2.5.1 (dependency) | LGPL-2.0-or-later | `THIRD_PARTY_LICENSES/` |

The built `scomm_crypto` library combines both and is distributed under
LGPL-2.0-or-later, as the `scomm_openpgp` library that contained both was
(podspec licence type unchanged; iOS ships a dynamic framework so it can be
relinked).

Files added by the merge (`include/scomm_crypto.h`, `abi/`,
`tests/contract/`, `scripts/abi_check.py`, `dart/scomm_crypto/lib/scomm_crypto.dart`,
this README and the merged workflows) have no licence assigned yet: that is
the owner's decision and is open.
