# Part A migration report

Merge of `scomm-openpgp@6947553` and `scomm-smime@b3a5380` into
`scomm-crypto`, structural only (plan revision 2, Part A, phases 0–6).
The two original repositories, their consumers (secMail10, `sdk_pubkey`) and
the `pubkey` checkout were not changed. Nothing was pushed; the new repository
has no remote. Results per platform are in `verification-matrix.md`.

## Commits

| Phase | Commit | What |
|---|---|---|
| 1 | `78f28e5` | Merge of the S/MIME history (unrelated histories, no rewrite). Root collisions resolved only: S/MIME `LICENSE` → `LICENSES/Apache-2.0.txt`, README → `docs/scomm-smime-README.md`, `test.yml` → `smime-test.yml`, `.gitignore` union. |
| 2 | `3da10a6` | One workspace and one `Cargo.lock` (0 third-party differences from the two old locks, 175 packages). Path dependency instead of the S/MIME git rev. Per-crate licence keys. The key directory test reads `SCOMM_PUBKEY_DIR` instead of `../../../pubkey`; the encoder's output is frozen in fixtures with `PROVENANCE.md`. |
| 3 | `587fa98` | One native library: `scomm-openpgp-ffi` builds `scomm_crypto`. `include/scomm_crypto.h`. |
| 4 | `3f9da57` | One Dart package `dart/scomm_crypto` (sources moved with `git mv`). |
| 5 | `936ab2f` | One CI pipeline (`test.yml`, `dead-code.yml`, `prebuilt.yml`). |
| 5/6 | `d77dd28`, `ba57561`, `d945557` | Frozen ABI contract in `abi/`, ABI checks in CI, differential harness, bench, header type check, README with licence table. |

History checks (plan H1–H3): all 115 + 50 original commits are ancestors of
`main` with their SHAs; per-path history is the original one for both trees;
every object of both repositories is present.

Source rule: `git diff 6947553 HEAD` and `git diff b3a5380 HEAD` over
`crates/*/src/**` are **empty**. The only test change is
`crates/scomm-openpgp-sequoia/tests/rfc9980_vectors.rs` (+ fixtures), as
planned in Phase 2. Manifests differ only in the `license` key and the
path dependency.

## Deviations from the plan

1. **No new `scomm-crypto-ffi` crate (Phase 3).** A new crate needs a
   licence (decision D1), which is the owner's. Instead the existing
   `scomm-openpgp-ffi` (LGPL-2.0-or-later, unchanged) gets
   `[lib] name = "scomm_crypto"`. It already linked `scomm-smime-ffi` and
   exported all 95 symbols, so the result is the same single library with no
   source change and no new licensing question.
2. **Dart file names.** The plan named `lib/openpgp.dart`, `lib/smime.dart`,
   `lib/prims.dart`. The existing names `lib/scomm_openpgp.dart` and
   `lib/scomm_smime.dart` were kept, so a consumer changes only the package
   name in its imports. `lib/scomm_crypto.dart` exports both.
3. **Bench in Python.** `tests/contract/bench.py` (stdlib `ctypes`) instead
   of a new `examples/bench.rs`, so no Rust file is added to a crate in Part A
   and the same script measures the old and the new library.
4. **Windows GnuPG test environment.** The live GnuPG tests need
   `SCOMM_INTEROP_GNUPGHOME` as an MSYS path (`/tmp/sgw`, because the test
   sets `MSYS_NO_PATHCONV=1`) and serial test threads, because every test
   shares that one home on Windows. Test code is unchanged; the README says
   so.

## Pre-existing defects found (present in the baseline, not fixed)

Part A must not change behaviour, so these are reported, not fixed. The
differential harness probes each in a child process and confirms the old and
new library behave the same.

| # | Finding | Effect | Proposed fix (separate, approved commit) |
|---|---|---|---|
| F1 | The 28 `scomm_prims_*` exports that use `prim_out`/`prim_bool` have no `catch_unwind` (OpenPGP and S/MIME exports do). A NUL byte in the passphrase of `scomm_prims_pkcs8_decrypt` makes `openssl` panic in `CString::new`. | The panic cannot unwind across `extern "C"`: the host process aborts (Windows `0xC0000409`, Linux `SIGABRT`). Reachable from Dart. | Wrap the prims bodies in the existing `run`-style guard (Part B, B1 plumbing). |
| F2 | `parse_recipients` (identical in both families) calls `Vec::with_capacity(count)` on the unchecked u32 count. | `count = 0xFFFFFFFF` requests ~100 GB: on Windows the allocation fails and the process aborts; on Linux overcommit lets it through and the call returns "truncated recipient". The app builds this buffer itself, so the risk is low. | Cap the capacity by `buf.len() / 4`. Also candidate for B1 deduplication. |
| F3 | `scomm_to_and_from_live_gnupg` fails on Linux with GnuPG 2.4.8 / libgcrypt 1.12.0: gpg rejects a fresh Scomm Curve25519 v4 secret key ("Bad secret key"). | Same in baseline and new. Passes on Windows with GnuPG 2.4.9. An interop issue between that GnuPG build and Scomm v4 Curve25519 secrets. | Investigate separately (likely the Cv25519 secret scalar encoding expected by that libgcrypt). |
| F4 | 25 exports are not declared in any header; 3 (`scomm_prims_mldsa65_sign`, `scomm_prims_msk_sign`, `scomm_prims_pbkdf2_hmac_sha256`) are not bound in Dart. | Documentation gap only; listed in `abi/crosscheck.txt`. | Add the prototypes to the headers (an ABI-doc change). |
| F6 | OpenSSL's automatic config load at init uses the compiled-in `OPENSSLDIR`. Windows: a malformed build-machine path (`…\openssl-build\install\SYS…:[OPENSSL]\openssl.cnf`) that can never exist, so the load always fails and leaves an error on the queue that a later failing call reports (build path in the error text). Linux/Android: `/usr/local/ssl/openssl.cnf`, which is loaded if present. | Same in baseline and new. On Linux a root-owned config at that path could change OpenSSL defaults for the app. | Plan step B2 (one init that does not load a config file), measured as planned. |
| F7 | Release builds are not bit-reproducible: OpenSSL's `built on:` timestamp and the build path (4 strings). | Same in baseline. | `SOURCE_DATE_EPOCH` for the OpenSSL build and `--remap-path-prefix`, as a separate decision. |
| F5 | The plan (§2.4) and the old README state "`catch_unwind` at every export" and a RustCrypto default backend. | Both are out of date (see F1; the backend is OpenSSL). The old README is kept unchanged in `docs/scomm-openpgp-README.md`. | Correct when F1 is fixed. |

## Licensing

No existing file changed licence and no licensing decision was made.

- OpenPGP crates keep `LGPL-2.0-or-later`, S/MIME crates `Apache-2.0`,
  each in its own `Cargo.toml` (the workspace has no `license` key).
- Notices are carried over with unchanged text: `LICENSE` (LGPL),
  `LICENSES/Apache-2.0.txt` (the S/MIME `LICENSE`), `THIRD_PARTY_LICENSES/`.
- The README has a per-path table. The S/MIME Dart sources keep Apache-2.0
  inside the merged Dart package.
- The combined library and the podspecs keep `LGPL-2.0-or-later`, as the old
  `scomm_openpgp` library (which already contained S/MIME) had. iOS stays a
  dynamic framework.

**Open decision D1.** Two things need the owner's licence choice:

1. *Files added by the merge* (`include/scomm_crypto.h`, `abi/`,
   `tests/contract/`, `scripts/abi_check.py`, `lib/scomm_crypto.dart`, the
   README and merged workflows). They carry no licence header. Proposal that
   keeps the current model: files that only wrap or describe one family take
   that family's licence; files that cover both (umbrella header, contract,
   tests, README) take LGPL-2.0-or-later like the combined binary. Not
   applied.
2. *Part B `scomm-crypto-primitives`.* Most candidate code comes from
   `scomm-openpgp-ffi/src/prims.rs` (LGPL). Moving it keeps LGPL. If the
   S/MIME crates then depend on it, their own source stays Apache-2.0, but a
   standalone S/MIME build would carry an LGPL dependency. Proposal that keeps
   the boundary: two primitive modules, one per licence, each holding only
   code from its own family, and no S/MIME → LGPL dependency; or keep the
   duplicates where the licence differs. Part B does not start before D1.

## Results in short

See `verification-matrix.md`. Windows x86_64 and Linux x86_64: build, the
full Rust suite (0 tests missing or worse than the baseline), the frozen ABI
contract, and the old↔new differential harness (452/452 on both) pass. The
Dart package passes against both the new and the old library. Size −2 KiB
(Windows) / −4 KiB (Linux); speed and peak memory unchanged within noise.
All other platforms and the CI workflows are Blocked (toolchains not
installed, no push).

## Not done in Part A

- §6 shared OpenSSL init: belongs to Part B step B2.
- §4 memory ownership under the Windows debug heap / ASan / Valgrind: not
  run. The harness frees every buffer with its own family's function and the
  test suites pass; a sanitizer run needs a nightly toolchain or Valgrind
  install (download, not approved).
- CI workflows: written and checked locally where possible (ABI diff, header
  types, duplicate gate, Dart analyze/test); running them needs a push.
