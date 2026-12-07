# Verification matrix, Part A

Baseline: `scomm-openpgp@6947553` + `scomm-smime@b3a5380`, built and tested
here. New: this repository (Linux checks at `3f9da57`, Windows at `936ab2f`;
`crates/` is identical in every Part A commit). Statuses follow plan §9:
**Passed** ran here and succeeded, **Failed** ran and did not, **Blocked**
could not run (named reason), **Not Tested** deliberately not run (reason).

Every test run sets `SCOMM_INTEROP_REQUIRE_TOOLS=1`, so a missing interop
tool fails or is counted Blocked, never Passed. Environments were cleared of
`OPENSSL_*`, `CARGO_*` (except `CARGO_HOME`), `RUSTFLAGS`, `CC*`, `AR*`,
`SCOMM_*` before each build.

Machines: Windows 11 x86_64, MSVC, Rust 1.97.1, GnuPG 2.4.9 (Git for
Windows), no OpenSSL 4.1 CLI. Linux = WSL Ubuntu x86_64, Rust 1.97.1,
gcc 15.2, GnuPG 2.4.8, OpenSSL 4.1.1 CLI built from the pinned openssl-src.

## Per platform

| Platform | Build | Rust tests | ABI | Old↔new harness | Dart | Result |
|---|---|---|---|---|---|---|
| Windows x86_64 | Passed | Passed (206 ok, 5 ignored, 6 Blocked, 0 failed) | Passed | Passed (452/452) | Passed | **Passed** with 6 Blocked S/MIME CLI interop tests |
| Linux x86_64 | Passed | Failed: 1 test, same as baseline (211 ok, 5 ignored) | Passed | Passed (452/452) | Blocked: no Linux Flutter SDK | **Passed** except the baseline GnuPG failure F3 |
| Windows i686, aarch64 | Blocked | — | — | — | — | Rust targets / ARM64 MSVC toolset not installed (download not approved) |
| Linux i686, aarch64 | Blocked | — | — | — | — | Cross toolchains not installed |
| Android (4 triples) | Blocked | — | — | — | — | OpenSSL `Configure` needs a Unix perl or a Linux NDK; neither installed (download not approved) |
| macOS (2), iOS (3) | Blocked | — | — | — | — | No Apple host; CI needs a push |
| CI workflows | Blocked | — | — | — | — | Running them needs a push (not approved) |

## Rust test inventory (plan §8)

| | Baseline | New | Missing or worse |
|---|---|---|---|
| Linux x86_64 | 216: 210 ok, 5 ignored, 1 Failed | 217: 211 ok, 5 ignored, 1 Failed | 0 |
| Windows x86_64 | 216: 205 ok, 5 ignored, 6 Blocked | 217: 206 ok, 5 ignored, 6 Blocked | 0 |

- The added test is `frozen_server_encoder_messages_decrypt_in_sequoia`
  (Passed on both). The two key directory tests stay ignored and are
  **Not Tested**: they need `node` and a `pubkey` checkout
  (`SCOMM_PUBKEY_DIR`), which the independence requirement keeps out.
- Linux Failed: `interop_gnupg::scomm_to_and_from_live_gnupg` — GnuPG
  2.4.8 / libgcrypt 1.12.0 rejects a Scomm v4 Curve25519 secret ("Bad secret
  key"). Same in the baseline; passes on Windows with GnuPG 2.4.9 (F3).
- Windows Blocked: the 6 S/MIME tests that drive the OpenSSL 4.1 CLI
  (`interop_openssl` ×2, `nist_curves_openssl_interop`,
  `d1_certificates` CLI check, two `kekri` CLI checks). They Passed on Linux.
- Windows GnuPG tests run with `SCOMM_INTEROP_GNUPGHOME=/tmp/sgw` and
  serial threads (README). With a Windows-style path they fail in the
  baseline too.

## ABI and contract (plan §4)

| Item | Windows | Linux |
|---|---|---|
| Exported symbols (95, set equal to baseline) | Passed | Passed |
| Signatures: Rust = headers = Dart = `abi/signatures.txt` | Passed (same snapshot on both) | Passed |
| Headers byte-identical (`scomm_openpgp.h`, `scomm_smime.h`) | Passed | Passed |
| Headers compile against frozen types (70/70, negative case fails) | Not Tested: `cl` not on PATH outside a VS shell | Passed (gcc) |
| Error codes table | Passed | Passed |
| Error contract: every export × empty / NULL / garbage input, same code and last-error text | Passed | Passed |
| Deterministic primitives (digest, HMAC, PBKDF2, Argon2id, X25519, Ed25519, AES-GCM/CBC, P-256, SHA-256 stream): same bytes | Passed | Passed |
| JSON: `inspect` of the same key equal in old and new, every profile | Passed | Passed |
| Cross compatibility: old→new and new→old encrypt/decrypt and sign/verify, OpenPGP profiles 0–8, S/MIME profiles 0–6 (every signing algorithm) | Passed | Passed |
| Wrong-passphrase code equal | Passed | Passed |
| Memory ownership: every buffer freed by its family's `buffer_free` | Passed (no crash, suites pass) | Passed |
| Memory ownership under debug heap / ASan / Valgrind | Not Tested: tools not installed (download not approved) | Not Tested |
| Pre-existing aborts behave identically (F1, F2) | Passed (all three abort in both) | Passed (F1 aborts in both; F2 returns an error in both) |
| ABI versions 7 and 13 | Passed | Passed |
| Dart: existing bindings against the new library (`flutter analyze`, `flutter test` 11/11, OpenPGP and S/MIME smoke) | Passed | Blocked (no Linux Flutter SDK) |
| Dart: new package against the old library (both smoke tests) | Passed | Blocked |

## Before and after (plan §10)

| Area | Baseline | New |
|---|---|---|
| OpenSSL | 4.1.1, one copy, pinned fork `697c048` | same |
| Dead-code gates, libcrypto symbol scan | Passed | Passed |
| Duplicate `openssl*`/`ossl` crates | none | none |
| Third-party packages in `Cargo.lock` | union of two locks | 175, 0 differences |
| Library size, Windows x86_64 | 10,512,896 B | 10,510,848 B (−2,048) |
| Library size, Linux x86_64 | 9,953,536 B | 9,949,440 B (−4,096) |
| Speed (median of 15, 64 KiB messages) | — | Equal: operations ≥ 1 ms within ±1 % (Windows) and ±4 % (Linux); sub-millisecond operations within timer noise |
| Peak memory of the same bench | Windows ≈ 96.6 MB, Linux 117.5 MB | Windows ≈ 96.2 MB, Linux 117.7 MB |
| Release build time (host, warm deps) | Linux 127 s, Windows 953 s | Linux 100 s, Windows 999 s (other builds ran in parallel) |
| `crates/*/src` | — | 0 lines changed |

Sizes of the other 13 committed prebuilt triples are recorded from the
baseline; their new sizes are Blocked with the builds above.

## Clean and reproducible builds (plan §7)

| Check | Result |
|---|---|
| Fresh clone outside `C:/dev/package/pubkey/crypto`, cleared environment, only the repository's own `.cargo/config.toml` | Passed (Linux) |
| `cargo fetch --locked`, then build and test `--offline` | Passed (Linux, Windows) |
| Two clean builds bit-identical | **Failed**: same size, different hashes, also at the same path. Causes: OpenSSL's `built on:` timestamp and the build path in 4 strings. Same as the baseline; not changed in Part A |

## Commands

```
python3 scripts/abi_check.py snapshot . --out /tmp/abi
python3 scripts/abi_check.py exports <lib> --out /tmp/abi/exports.txt
python3 scripts/abi_check.py diff abi /tmp/abi
python3 tests/contract/header_types.py
python3 tests/contract/contract_check.py <old lib> <new lib>
python3 tests/contract/bench.py <lib>
```
