#ifndef SCOMM_SMIME_H
#define SCOMM_SMIME_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

uint32_t scomm_smime_abi_version(void);
void scomm_smime_buffer_free(uint8_t *ptr, size_t len);
int32_t scomm_smime_last_error(uint8_t **out, size_t *out_len);

int32_t scomm_smime_inspect(
    const uint8_t *key, size_t key_len,
    uint8_t **json_out, size_t *json_len);

/* ABI 8 adds profiles 4/5/6: P-256/P-384/P-521, separate ECDSA
 * signing and ECDH encryption keys. Existing profile IDs are unchanged.
 * ABI 24 adds the "High" post-quantum profiles: 7 = only the
 * ML-KEM-1024 + X448 encryption entry (smime-mlkem1024-x448), 8 = only the
 * ML-DSA-87 signing entry with its certificate (pqc-mldsa87). */
int32_t scomm_smime_generate(
    const uint8_t *userid, size_t userid_len,
    const uint8_t *passphrase, size_t passphrase_len,
    int32_t profile,
    uint8_t **public_out, size_t *public_len,
    uint8_t **secret_out, size_t *secret_len,
    uint8_t **json_out, size_t *json_len);

/* ABI 5. As scomm_smime_generate, valid for validity_years from now (1 to
 * 10). 0 keeps the engine's previous default lifetime. */
int32_t scomm_smime_generate_with_validity(
    const uint8_t *userid, size_t userid_len,
    const uint8_t *passphrase, size_t passphrase_len,
    int32_t profile,
    uint32_t validity_years,
    uint8_t **public_out, size_t *public_len,
    uint8_t **secret_out, size_t *secret_len,
    uint8_t **json_out, size_t *json_len);

/* ABI 24. As scomm_smime_generate_with_validity, with only the capabilities
 * asked for: bit 1 signing, bit 2 encryption (3 is both, the earlier
 * layout). 0 or unknown bits are refused. Curve25519 needs the signing entry: its X25519
 * certificate is issued by the Ed25519 key. */
int32_t scomm_smime_generate_with_capabilities(
    const uint8_t *userid, size_t userid_len,
    const uint8_t *passphrase, size_t passphrase_len,
    int32_t profile,
    uint32_t validity_years,
    uint32_t capabilities,
    uint8_t **public_out, size_t *public_len,
    uint8_t **secret_out, size_t *secret_len,
    uint8_t **json_out, size_t *json_len);

/* ABI 6: S/MIME import files (PKCS#12, PKCS#7, PEM/DER certificates and
 * keys). files: u32 count, then u32 length + bytes per file (big-endian).
 * json_out: {certificates:[{cert_pem,spki_b64,is_ca,key_algorithm,
 * pkcs8_b64?}],unmatched_keys}. 12: password required, 13: wrong password. */
int32_t scomm_smime_import(
    const uint8_t *files, size_t files_len,
    const uint8_t *password, size_t password_len,
    uint8_t **json_out, size_t *json_len);

/* ABI 7: PKCS#10 request with a new RSA key for a CA-issued S/MIME
 * certificate. request: JSON {email, name?, key_bits (2048|3072), sign,
 * encrypt}. json_out: {csr_pem, pkcs8_b64, spki_b64, spki_sha256}. */
int32_t scomm_smime_create_csr(
    const uint8_t *request, size_t request_len,
    uint8_t **json_out, size_t *json_len);

int32_t scomm_smime_pqc_ready(void);

int32_t scomm_smime_export_public(
    const uint8_t *key, size_t key_len,
    uint8_t **out, size_t *out_len);

int32_t scomm_smime_encrypt(
    const uint8_t *plaintext, size_t plaintext_len,
    const uint8_t *recipients, size_t recipients_len,
    int32_t armored,
    uint8_t **out, size_t *out_len);

int32_t scomm_smime_decrypt(
    const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len,
    uint8_t **out, size_t *out_len);

/* algorithm: catalog name of the signing key to use, such as "smime-ed25519". */
int32_t scomm_smime_sign(
    const uint8_t *data, size_t data_len,
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len,
    const uint8_t *algorithm, size_t algorithm_len,
    uint8_t **out, size_t *out_len);

int32_t scomm_smime_verify(
    const uint8_t *data, size_t data_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key, size_t public_key_len,
    int32_t *valid_out);

/* ABI 3. Verdict JSON: validity, format (s1/s0), signer_fingerprint (SPKI
 * SHA-256), signer_cert_pem, chain, email_match, weak_algorithm,
 * revocation ("not-checked"). public_key and sender may be NULL. */
int32_t scomm_smime_verify_detached(
    const uint8_t *data, size_t data_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key, size_t public_key_len,
    const uint8_t *sender, size_t sender_len,
    uint8_t **json_out, size_t *json_len);

/* ABI 3. Detached signature; also accepts "smime-rsa-pkcs1-sha256". */
int32_t scomm_smime_sign_detached(
    const uint8_t *data, size_t data_len,
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len,
    const uint8_t *algorithm, size_t algorithm_len,
    uint8_t **out, size_t *out_len);

/* ABI 3. Certificate details JSON; PEM or DER input. */
int32_t scomm_smime_cert_info(
    const uint8_t *cert, size_t cert_len,
    uint8_t **json_out, size_t *json_len);

/* ABI 3. Bundled e-mail roots (PEM); empty input clears them. */
int32_t scomm_smime_set_trust_roots(
    const uint8_t *pem, size_t pem_len,
    size_t *count_out);

/* ABI 3. purpose: 0 = S/MIME signing, 1 = S/MIME encryption. JSON
 * {chain, email_match}. email may be NULL. */
int32_t scomm_smime_check_certificate(
    const uint8_t *cert_pem, size_t cert_pem_len,
    const uint8_t *email, size_t email_len,
    int32_t purpose,
    uint8_t **json_out, size_t *json_len);

/* ABI 3. Writes the updated secret bundle, or nothing (out_len 0) when no
 * ML-DSA entry needs a certificate. */
int32_t scomm_smime_add_mldsa_certificates(
    const uint8_t *secret, size_t secret_len,
    const uint8_t *email, size_t email_len,
    uint8_t **out, size_t *out_len);

/* ABI 4. Writes the secret bundle without the entries whose spki_b64 is in
 * spkis (a JSON array of strings). Fails rather than leave no entry.
 * scomm_smime_generate profile: 0 classical, 1 PQC CMS (classical + PQC),
 * 2 PQC encryption only, 3 PQC signing only. */
int32_t scomm_smime_remove_entries(
    const uint8_t *secret, size_t secret_len,
    const uint8_t *spkis, size_t spkis_len,
    uint8_t **out, size_t *out_len);

/* ABI 3. Largest plaintext scomm_smime_encrypt accepts; anything written
 * within it can be read back. */
size_t scomm_smime_max_plaintext_len(void);

/* ABI 3. As scomm_smime_decrypt, plus JSON {format, algorithm}. */
int32_t scomm_smime_decrypt_ex(
    const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len,
    uint8_t **out, size_t *out_len,
    uint8_t **json_out, size_t *json_len);

int32_t scomm_smime_inspect_message(
    const uint8_t *message, size_t message_len,
    uint8_t **json_out, size_t *json_len);

int32_t scomm_smime_test_passphrase(
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len);

int32_t scomm_smime_pop_sign_mldsa(
    const uint8_t *data, size_t data_len,
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len,
    uint8_t **out, size_t *out_len);

int32_t scomm_smime_pop_hybrid_shared(
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len,
    const uint8_t *kem_ciphertext, size_t kem_ciphertext_len,
    const uint8_t *ephemeral_x25519, size_t ephemeral_x25519_len,
    uint8_t **out, size_t *out_len);

/* Optional evidence JSON can be returned on error. Free every non-NULL buffer
   with scomm_smime_buffer_free regardless of the return code. */
int32_t scomm_smime_decrypt_with_details_v1(const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len, uint8_t **out, size_t *out_len,
    uint8_t **format, size_t *format_len, uint8_t **details, size_t *details_len);
int32_t scomm_smime_verify_detached_with_details_v1(const uint8_t *data, size_t data_len,
    const uint8_t *signature, size_t signature_len, const uint8_t *public_key, size_t public_key_len,
    const uint8_t *sender, size_t sender_len, uint8_t **verdict, size_t *verdict_len,
    uint8_t **details, size_t *details_len);

int32_t scomm_smime_inspect_public_envelope_v1(const uint8_t *envelope, size_t envelope_len,
    uint32_t input_kind, uint32_t input_extent, uint8_t **details, size_t *details_len);

/* ABI 9: directory proofs of possession. pop_sign_raw signs with the signing
   entry named `algorithm` (ECDSA in DER, RSA PKCS#1 v1.5 or RSA-PSS with
   SHA-256, Ed25519); pop_ecdh_shared returns the raw ECDH secret between the
   encryption entry named `algorithm` and a peer SPKI (DER). */
int32_t scomm_smime_pop_sign_raw(const uint8_t *data, size_t data_len,
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *algorithm, size_t algorithm_len, uint8_t **out, size_t *out_len);
int32_t scomm_smime_pop_ecdh_shared(const uint8_t *private_key, size_t private_key_len,
    const uint8_t *algorithm, size_t algorithm_len,
    const uint8_t *peer_spki, size_t peer_spki_len, uint8_t **out, size_t *out_len);

/* ABI 10: gives the user's own self-signed certificates the D1 extensions
   (KU, EKU, SAN, SKI, random serial); X25519 entries get a certificate issued
   by the Ed25519 signing certificate. The old certificate stays in the entry's
   alias_certs, its ID in legacy_key_ids. Writes the updated secret bundle, or
   nothing (out_len 0) when no certificate needs it. The verify verdict JSON
   gains encryption_cert_pem: the signer's preferred encryption certificate. */
int32_t scomm_smime_reissue_self_signed_v1(
    const uint8_t *secret, size_t secret_len,
    const uint8_t *userid, size_t userid_len,
    uint8_t **out, size_t *out_len);

/* ABI 11: organization trust anchors, a JSON array of {id, cert_pem,
   scopes: [mail domain]}. Each must be a CA certificate (CA:TRUE, and
   keyCertSign when it has a key usage). A certificate whose addresses all
   fall in an anchor's scopes and that chains to it reports chain
   "trusted-org-anchor" with org_anchor_id in the verdict and in
   check_certificate's JSON. Bundled roots are tried first. Empty array
   clears. */
int32_t scomm_smime_set_org_anchors_v1(const uint8_t *json, size_t json_len,
    size_t *count_out);

/* ABI 12: verify_detached_with_details_v2 judges the chain at at_unix (Unix
   seconds; 0 is now). add_intermediates_v1 adds CA certificates (PEM) seen in
   signed mail to an untrusted helper cache and writes its size. The verdict
   gains certificate_expired_now and ca_certs_pem; certificate requests take
   key_type (rsa-2048, rsa-3072, p256, p384); cert_info gains policy_oids. */
int32_t scomm_smime_verify_detached_with_details_v2(const uint8_t *data, size_t data_len,
    const uint8_t *signature, size_t signature_len, const uint8_t *public_key, size_t public_key_len,
    const uint8_t *sender, size_t sender_len, int64_t at_unix, uint8_t **verdict, size_t *verdict_len,
    uint8_t **details, size_t *details_len);

int32_t scomm_smime_add_intermediates_v1(const uint8_t *pem, size_t pem_len, size_t *count_out);

/* ABI 18: keys in the Windows certificate store, named by store ("My") and
   certificate SHA-256 hex. No private key or handle crosses this boundary.
   winstore_list_v1 writes a JSON array of e-mail certificates with a private
   key (properties only, never prompts). winstore_changed_v1 returns 1 when
   the store may have changed since the last call. recipients_v1 lists an
   enveloped message's recipient identifiers (any platform).
   winstore_sign_v1 request: {store, cert, encryption_cert?, chain_pem?,
   interactive}; writes DER SignedData (detached) and the micalg.
   winstore_decrypt_v1 request: {store, candidates, interactive}; writes the
   plaintext and {format, algorithm, candidate}. New codes: 14 authorization
   required (silent call), 15 cancelled by the user, 16 key unavailable,
   17 access denied. Store calls return 5 on other platforms. */
int32_t scomm_smime_winstore_list_v1(const uint8_t *store, size_t store_len,
    uint8_t **json_out, size_t *json_len);

int32_t scomm_smime_winstore_changed_v1(const uint8_t *store, size_t store_len);

int32_t scomm_smime_recipients_v1(const uint8_t *message, size_t message_len,
    uint8_t **json_out, size_t *json_len);

int32_t scomm_smime_winstore_sign_v1(const uint8_t *data, size_t data_len,
    const uint8_t *request, size_t request_len, uint8_t **out, size_t *out_len,
    uint8_t **micalg_out, size_t *micalg_len);

int32_t scomm_smime_winstore_decrypt_v1(const uint8_t *message, size_t message_len,
    const uint8_t *request, size_t request_len, uint8_t **plaintext_out, size_t *plaintext_len,
    uint8_t **details_out, size_t *details_len);

/* ABI 19: keys in the macOS Keychain. Same requests, results and codes as
   the winstore calls above. store is empty for the user's keychains (System
   keychains and tokens excluded); tests pass a keychain file path. A silent
   (interactive false) sign or decrypt never uses a key and returns 14.
   Keychain calls return 5 on other platforms; winstore calls return 5 on
   macOS. */
int32_t scomm_smime_keychain_list_v1(const uint8_t *store, size_t store_len,
    uint8_t **json_out, size_t *json_len);

int32_t scomm_smime_keychain_changed_v1(const uint8_t *store, size_t store_len);

int32_t scomm_smime_keychain_sign_v1(const uint8_t *data, size_t data_len,
    const uint8_t *request, size_t request_len, uint8_t **out, size_t *out_len,
    uint8_t **micalg_out, size_t *micalg_len);

int32_t scomm_smime_keychain_decrypt_v1(const uint8_t *message, size_t message_len,
    const uint8_t *request, size_t request_len, uint8_t **plaintext_out, size_t *plaintext_len,
    uint8_t **details_out, size_t *details_len);

/* ABI 20: the keychain calls above also answer on iOS. There store is empty
   for CryptoTokenKit token identities (smart cards, security keys) followed
   by the managed identities; tests pass "group:<access group>". Descriptors
   say storage "iOS token" (hardware), "iOS managed" or "iOS keychain".
   scomm_smime_keychain_set_managed_v1 replaces the managed identities with
   the SecIdentityRef values in identities, a CFArrayRef (NULL clears them);
   they stay in memory only. It returns 0, or 5 off iOS. */
int32_t scomm_smime_keychain_set_managed_v1(const void *identities);

/* ABI 21: keys on PKCS #11 tokens (Linux only; 5 elsewhere). Same requests,
   results and codes as the winstore calls. store is empty for p11-kit's
   modules and, outside the Flatpak, the user's NSS database (read-only);
   tests pass "module:<path>" or "nssdb:<dir>". Descriptors add "key"
   ("present", or "after_login" while the token hides private objects);
   "interaction" is "silent", "needs_pin" or "pin_pad". A token that needs a
   login this process has not done returns 14, interactive or not: log in
   with scomm_smime_pkcs11_login_v1 (cert is the certificate's SHA-256 in
   hex; pin_pad 1 uses the reader's PIN pad) and try again. Login JSON:
   {"logged_in":true}, or false with "reason" ("pin_incorrect",
   "pin_locked"), "count_low" and "final_try". */
int32_t scomm_smime_pkcs11_list_v1(const uint8_t *store, size_t store_len,
    uint8_t **json_out, size_t *json_len);

int32_t scomm_smime_pkcs11_changed_v1(const uint8_t *store, size_t store_len);

int32_t scomm_smime_pkcs11_sign_v1(const uint8_t *data, size_t data_len,
    const uint8_t *request, size_t request_len, uint8_t **out, size_t *out_len,
    uint8_t **micalg_out, size_t *micalg_len);

int32_t scomm_smime_pkcs11_decrypt_v1(const uint8_t *message, size_t message_len,
    const uint8_t *request, size_t request_len, uint8_t **plaintext_out, size_t *plaintext_len,
    uint8_t **details_out, size_t *details_len);

int32_t scomm_smime_pkcs11_login_v1(const uint8_t *store, size_t store_len,
    const uint8_t *cert, size_t cert_len, const uint8_t *pin, size_t pin_len, int32_t pin_pad,
    uint8_t **json_out, size_t *json_len);

int32_t scomm_smime_pkcs11_logout_v1(const uint8_t *store, size_t store_len,
    const uint8_t *cert, size_t cert_len);

/* ABI 22: external keys (Android KeyChain), answered in passes. `cert` is
 * the certificate DER; `answers` is JSON [{"op","input","output"}] (base64),
 * empty on the first pass. `json_out` is {"done":true,...} or
 * {"done":false,"requests":[{"op","input"}]}: perform the requests with the
 * key and call again with them added. Ops: sign-rsa-pkcs1 (DigestInfo),
 * sign-ecdsa (digest; DER signature), decrypt-rsa-pkcs1,
 * decrypt-rsa-oaep-sha256, ecdh (peer's uncompressed point; Z).
 * Signing uses `signing_time` (Unix seconds) in every pass. */
int32_t scomm_smime_extkey_sign_v1(const uint8_t *cert, size_t cert_len, const uint8_t *data,
    size_t data_len, int64_t signing_time, const uint8_t *answers, size_t answers_len,
    uint8_t **json_out, size_t *json_len);

int32_t scomm_smime_extkey_decrypt_v1(const uint8_t *cert, size_t cert_len,
    const uint8_t *message, size_t message_len, const uint8_t *answers, size_t answers_len,
    uint8_t **json_out, size_t *json_len);

/* The store-listing descriptor (JSON object, or null) for an external key's
 * certificate held in `storage`; interaction is "user_pick". */
int32_t scomm_smime_extkey_describe_v1(const uint8_t *cert, size_t cert_len,
    const uint8_t *storage, size_t storage_len, uint8_t **json_out, size_t *json_len);

/* ABI 23 (refactor-device-key-stores). PKCS #11 sign and decrypt with the
 * PIN for this one operation, for a key that asks for it on every use:
 * pin_mode 0 none, 1 the `pin` bytes, 2 the reader's PIN pad. The engine
 * never keeps a PIN; with a PIN, decrypt takes exactly one candidate. */
int32_t scomm_smime_pkcs11_sign_v2(const uint8_t *data, size_t data_len,
    const uint8_t *request, size_t request_len, const uint8_t *pin, size_t pin_len,
    int32_t pin_mode, uint8_t **out, size_t *out_len, uint8_t **micalg_out, size_t *micalg_len);

int32_t scomm_smime_pkcs11_decrypt_v2(const uint8_t *message, size_t message_len,
    const uint8_t *request, size_t request_len, const uint8_t *pin, size_t pin_len,
    int32_t pin_mode, uint8_t **plaintext_out, size_t *plaintext_len, uint8_t **details_out,
    size_t *details_len);

/* External keys with binary answers: records of op (1 byte, 1 sign-rsa-pkcs1,
 * 2 sign-ecdsa, 3 decrypt-rsa-pkcs1, 4 decrypt-rsa-oaep-sha256, 5 ecdh),
 * input length (u32 big-endian), input, output length (u32 big-endian),
 * output. An empty output answers a decrypt-rsa-pkcs1 the key refused as bad
 * padding. Decrypt writes the plaintext to its own buffer, never to JSON.
 * Every buffer is wiped by scomm_smime_buffer_free. */
int32_t scomm_smime_extkey_sign_v2(const uint8_t *cert, size_t cert_len, const uint8_t *data,
    size_t data_len, int64_t signing_time, const uint8_t *answers, size_t answers_len,
    uint8_t **json_out, size_t *json_len);

int32_t scomm_smime_extkey_decrypt_v2(const uint8_t *cert, size_t cert_len,
    const uint8_t *message, size_t message_len, const uint8_t *answers, size_t answers_len,
    uint8_t **plaintext_out, size_t *plaintext_len, uint8_t **json_out, size_t *json_len);

/* Recipient certificates for `email` from the OS stores (Windows: CurrentUser
 * AddressBook and My), a JSON array of descriptors. Being in a store makes
 * none trusted: check each. 5 on platforms not validated yet. */
int32_t scomm_smime_os_public_certificates_v1(const uint8_t *email, size_t email_len,
    uint8_t **json_out, size_t *json_len);

#ifdef __cplusplus
}
#endif

#endif
