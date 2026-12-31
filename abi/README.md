# Frozen ABI contract

The native library's contract, captured from the two source repositories at
`scomm-openpgp@6947553` and `scomm-smime@b3a5380` and kept unchanged by the
merge. The only addition is `include/scomm_crypto.h`, which includes the two
existing headers.

Since then: OpenPGP ABI 8 adds `scomm_openpgp_pop_sign_raw` and
`scomm_openpgp_pop_ecdh_shared` (directory proofs for NIST P-curve keys).
`scomm_prims_pkcs12_create` writes S/MIME keys and certificates as PKCS#12. S/MIME ABI 14 replaces `scomm_smime_pop_rsa_decrypt` with
`scomm_smime_pop_rsa_decrypt_v2`, which decrypts key directory RSA
challenges only under the OAEP label `SComm/Pubkey/1/decrypt_pop`, so it
cannot open a mail content key (audit 2026-12-08 S4). S/MIME ABI 15 adds
`scomm_smime_split_attached_v1` for opaque-signed mail (audit A2). S/MIME ABI 17
adds `scomm_smime_signature_digest_v1` (the digest a SignedData uses, for
`micalg`) and `scomm_smime_encrypt_v2` (encrypt with options: AES-256-GCM, RSA
PKCS#1 v1.5 key transport per recipient). S/MIME ABI 18 adds the Windows certificate store calls
(`scomm_smime_winstore_list_v1`, `_changed_v1`, `_sign_v1`, `_decrypt_v1`),
`scomm_smime_recipients_v1`, and error codes 14 to 17 (secMail0 openspec
`add-windows-certificate-store-keys`). S/MIME ABI 19 adds the macOS Keychain
calls (`scomm_smime_keychain_list_v1`, `_changed_v1`, `_sign_v1`,
`_decrypt_v1`; secMail0 openspec `add-macos-keychain-keys`). S/MIME ABI 20 makes
the Keychain calls answer on iOS (CryptoTokenKit tokens and managed
identities) and adds `scomm_smime_keychain_set_managed_v1`, called from Swift
(secMail0 openspec `add-apple-device-certificates`). S/MIME ABI 21 adds the PKCS #11 token
calls on Linux (`scomm_smime_pkcs11_list_v1`, `_changed_v1`, `_sign_v1`,
`_decrypt_v1`, `_login_v1`, `_logout_v1`; secMail0 openspec
`add-linux-pkcs11-keys`). S/MIME ABI 22 adds external keys answered in passes
(`scomm_smime_extkey_sign_v1`, `_decrypt_v1`, `_describe_v1`; Android KeyChain, secMail0
openspec `add-android-keychain-keys`). S/MIME ABI 23 adds PKCS #11 sign and
decrypt with a PIN for one operation (`scomm_smime_pkcs11_sign_v2`,
`_decrypt_v2`), binary external-key answers (`scomm_smime_extkey_sign_v2`,
`_decrypt_v2`) and public recipient certificates from the Windows store
(`scomm_smime_os_public_certificates_v1`; secMail10 openspec
`refactor-device-key-stores`). OpenPGP ABI 10 adds
`scomm_openpgp_generate_with_capabilities` and S/MIME ABI 24 adds
`scomm_smime_generate_with_capabilities`: generation with only the
signing and/or encryption capability asked for (secMail10 openspec
`update-my-keys-capability-generation`). `scomm_vault.h` is the key vault, with
its own version, 1: signing and decrypting by key id, with keys that no call
returns (secMail0 openspec `refactor-vault-to-native-key-operations`).

OpenPGP ABI 11 and S/MIME ABI 25 remove every other call that took or returned
a private key: `generate*`, `sign*`, `decrypt*`, `test_passphrase`, the
`pop_*` calls, `export_secret_v1`, `export_curve_secret`, `create_csr`,
`remove_entries`, `add_mldsa_certificates`, `reissue_self_signed_v1` and the
`scomm_prims_*` key calls. Only the vault calls work with private keys.
`scomm_smime_import` says `has_private_key` instead of giving the key. New in
the results: `signatures` (OpenPGP) and `signers` (S/MIME), the validity
`refused`, `trust_source`, the chain `refused-by-system`, `email_addresses`,
and error codes 14 (OpenPGP) and 18 (S/MIME) for a failed integrity check (114
and 218 from the vault calls).

S/MIME ABI 26 adds no call. A plain PEM certificate given as a recipient is
read by its own key type (RSA, EC, X25519) instead of as RSA, a certificate
the engine cannot encrypt to is refused as a recipient without an encryption
key, and `scomm_smime_cert_info` says `can_encrypt`.

S/MIME ABI 27 adds no call. Mail can be encrypted to certificates with an
ML-KEM-768 or ML-KEM-1024 key (RFC 9935, RFC 9936), recipient records gain the
kind `kemri`, and `scomm_smime_cert_info` says `can_sign`.

S/MIME ABI 28 adds `scomm_smime_attach_content_v1`, the inverse of
`scomm_smime_split_attached_v1`: a finished detached signature with its content
filled in. `scomm_smime_inspect` gives the `spki_b64`, `key_fingerprint` and
`certificate_matches` of each entry, and `scomm_smime_cert_info` gives
`spki_b64`.

OpenPGP ABI 12 adds `scomm_openpgp_last_error_key_v1`: the fingerprint of the
recipient without a usable encryption key, so a caller need not read it from the
error text. It also adds `scomm_openpgp_inspect_packets_v1`: the public facts
(version, algorithms, key id) of each packet of a message, signature or
certificate, up to the encrypted data. `scomm_openpgp_encrypt`, vault
decryption and `openpgp_import` refuse removed algorithms with error 5.

| File | Source | Content |
|---|---|---|
| `exports.txt` | `dumpbin /exports`, `nm -D` | The 107 `scomm_*` symbols of the built library |
| `signatures.txt` | `crates/*-ffi/src` | Every `extern "C"` export, normalised |
| `header-signatures.txt` | `include/*.h` | The prototypes the headers declare (87) |
| `dart-bindings.txt` | `dart/*/lib` | The native type every Dart lookup uses (105) |
| `crosscheck.txt` | all three | Exports not in a header (20) or not bound in Dart (2) |
| `error-codes.tsv` | `crates/*-core/src/error.rs` | Every error code per family. Codes 12 and 13 mean different things in the two families. The vault's own codes are in `scomm_vault.h`. |
| `headers/`, `headers.sha256` | `include/*.h` | The headers, byte for byte (LF) |

Check a checkout, and a built library, against it:

```
python3 scripts/abi_check.py snapshot . --out /tmp/abi
python3 scripts/abi_check.py exports target/release/libscomm_crypto.so --out /tmp/abi/exports.txt
python3 scripts/abi_check.py diff abi /tmp/abi
```

`tests/contract/contract_check.py OLD_LIB NEW_LIB` compares behaviour: return
codes, last-error text and deterministic outputs. Keys, signatures and
decryption are covered by `crates/scomm-vault/tests` and the interop tests.

A change to any file here is an ABI change and needs its own reviewed commit.
