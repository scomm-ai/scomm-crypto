#ifndef SCOMM_OPENPGP_H
#define SCOMM_OPENPGP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

uint32_t scomm_openpgp_abi_version(void);
void scomm_openpgp_buffer_free(uint8_t *ptr, size_t len);
int32_t scomm_openpgp_last_error(uint8_t **out, size_t *out_len);

/* Version text of the linked libcrypto. */
int32_t scomm_openpgp_openssl_version(uint8_t **out, size_t *out_len);

int32_t scomm_openpgp_inspect(
    const uint8_t *key, size_t key_len,
    uint8_t **json_out, size_t *json_len);

/* Profiles: 0 = Curve25519 v4, 1 = PQC v6, 2 = Curve25519 v6.
 * ABI 7 adds 3/4/5 = P-256/P-384/P-521 v4, 6/7/8 = those curves v6.
 * ABI 10 adds 9 = PQC v6 "High" (ML-DSA-87+Ed448, ML-KEM-1024+X448). */
int32_t scomm_openpgp_generate(
    const uint8_t *userid, size_t userid_len,
    const uint8_t *passphrase, size_t passphrase_len,
    int32_t profile,
    uint8_t **public_out, size_t *public_len,
    uint8_t **secret_out, size_t *secret_len,
    uint8_t **json_out, size_t *json_len);

/* ABI 6. As scomm_openpgp_generate, valid for validity_years from now (1 to
 * 10). 0 keeps the engine's previous default lifetime. */
int32_t scomm_openpgp_generate_with_validity(
    const uint8_t *userid, size_t userid_len,
    const uint8_t *passphrase, size_t passphrase_len,
    int32_t profile,
    uint32_t validity_years,
    uint8_t **public_out, size_t *public_len,
    uint8_t **secret_out, size_t *secret_len,
    uint8_t **json_out, size_t *json_len);

/* ABI 10. As scomm_openpgp_generate_with_validity, with only the capabilities
 * asked for: bit 1 signing, bit 2 encryption (3 is both, the earlier
 * layout). 0 or unknown bits are refused. The primary key is certification-only. */
int32_t scomm_openpgp_generate_with_capabilities(
    const uint8_t *userid, size_t userid_len,
    const uint8_t *passphrase, size_t passphrase_len,
    int32_t profile,
    uint32_t validity_years,
    uint32_t capabilities,
    uint8_t **public_out, size_t *public_len,
    uint8_t **secret_out, size_t *secret_len,
    uint8_t **json_out, size_t *json_len);

int32_t scomm_openpgp_rfc9980_ready(void);

int32_t scomm_openpgp_export_public(
    const uint8_t *key, size_t key_len,
    uint8_t **out, size_t *out_len);

int32_t scomm_openpgp_armor(
    int32_t kind,
    const uint8_t *binary, size_t binary_len,
    uint8_t **out, size_t *out_len);

int32_t scomm_openpgp_encrypt(
    const uint8_t *plaintext, size_t plaintext_len,
    const uint8_t *recipients, size_t recipients_len,
    int32_t armored,
    uint8_t **out, size_t *out_len);

int32_t scomm_openpgp_decrypt(
    const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len,
    uint8_t **out, size_t *out_len);

int32_t scomm_openpgp_sign(
    const uint8_t *data, size_t data_len,
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len,
    int32_t armored,
    int32_t detached,
    uint8_t **out, size_t *out_len);

int32_t scomm_openpgp_verify(
    const uint8_t *data, size_t data_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key, size_t public_key_len,
    int32_t *valid_out);

int32_t scomm_openpgp_test_passphrase(
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len);

int32_t scomm_openpgp_sign_pop(
    const uint8_t *data, size_t data_len,
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len,
    const uint8_t *notation, size_t notation_len,
    uint8_t **out, size_t *out_len);

/* ABI 8: directory proofs for NIST P-curve keys. pop_sign_raw signs with the
   ECDSA key named by `algorithm` (openpgp-ecdsa-p256|p384|p521, SHA-256/384/512,
   DER); pop_ecdh_shared returns the raw ECDH secret between the ECDH subkey
   named by `algorithm` (openpgp-ecdh-p256|p384|p521) and a peer SPKI (DER). */
int32_t scomm_openpgp_pop_sign_raw(const uint8_t *data, size_t data_len,
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len,
    const uint8_t *algorithm, size_t algorithm_len, uint8_t **out, size_t *out_len);
int32_t scomm_openpgp_pop_ecdh_shared(const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len,
    const uint8_t *algorithm, size_t algorithm_len,
    const uint8_t *peer_spki, size_t peer_spki_len, uint8_t **out, size_t *out_len);

/* Primitives. alg: 1 MD5, 2 SHA-1, 3 SHA-256, 4 SHA-384, 5 SHA-512.
 * Outputs are freed with scomm_openpgp_buffer_free. Verify calls return
 * 1 valid, 0 invalid signature, -1 error. */
int32_t scomm_prims_digest(int32_t alg, const uint8_t *data, size_t data_len,
    uint8_t **out, size_t *out_len);
int32_t scomm_prims_hmac(int32_t alg, const uint8_t *key, size_t key_len,
    const uint8_t *data, size_t data_len, uint8_t **out, size_t *out_len);
int32_t scomm_prims_pbkdf2(int32_t alg, const uint8_t *password, size_t password_len,
    const uint8_t *salt, size_t salt_len, size_t iterations, size_t key_len,
    uint8_t **out, size_t *out_len);
int32_t scomm_prims_rsa_pkcs1_sign(int32_t alg,
    const uint8_t *private_key_der, size_t private_key_len,
    const uint8_t *message, size_t message_len, uint8_t **out, size_t *out_len);
int32_t scomm_prims_rsa_pkcs1_verify(int32_t alg,
    const uint8_t *spki_der, size_t spki_len,
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len);
int32_t scomm_prims_ecdsa_verify(int32_t alg,
    const uint8_t *spki_der, size_t spki_len,
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len, int32_t raw);
int32_t scomm_prims_aes_cbc_encrypt(const uint8_t *key, size_t key_len,
    const uint8_t *iv, size_t iv_len, const uint8_t *plaintext, size_t plaintext_len,
    uint8_t **out, size_t *out_len);
int32_t scomm_prims_aes_cbc_decrypt(const uint8_t *key, size_t key_len,
    const uint8_t *iv, size_t iv_len, const uint8_t *ciphertext, size_t ciphertext_len,
    uint8_t **out, size_t *out_len);

/* Keys. kind: 1 EC P-256, 2 RSA-2048, 3 RSA-3072, 4 Ed25519.
 * scheme: 1 ECDSA-SHA256 (DER), 2 RSASSA-PKCS1-v1_5-SHA256, 3 Ed25519. */
int32_t scomm_prims_pkey_generate(int32_t kind,
    uint8_t **pkcs8_out, size_t *pkcs8_len, uint8_t **spki_out, size_t *spki_len);
int32_t scomm_prims_ec_p256_from_scalar(const uint8_t *scalar, size_t scalar_len,
    uint8_t **pkcs8_out, size_t *pkcs8_len, uint8_t **spki_out, size_t *spki_len);
int32_t scomm_prims_pkey_sign(int32_t scheme,
    const uint8_t *pkcs8, size_t pkcs8_len,
    const uint8_t *message, size_t message_len, uint8_t **out, size_t *out_len);
int32_t scomm_prims_pkcs8_encrypt(const uint8_t *pkcs8, size_t pkcs8_len,
    const uint8_t *passphrase, size_t passphrase_len, uint32_t iterations,
    uint8_t **out, size_t *out_len);
/* pem: unencrypted PKCS#8 PRIVATE KEY and CERTIFICATE blocks -> PKCS#12 DER. */
int32_t scomm_prims_pkcs12_create(const uint8_t *pem, size_t pem_len,
    const uint8_t *passphrase, size_t passphrase_len, uint32_t iterations,
    uint8_t **out, size_t *out_len);
int32_t scomm_prims_pkcs8_decrypt(const uint8_t *encrypted, size_t encrypted_len,
    const uint8_t *passphrase, size_t passphrase_len, uint8_t **out, size_t *out_len);
int32_t scomm_prims_pkcs8_public_spki(const uint8_t *pkcs8, size_t pkcs8_len,
    uint8_t **out, size_t *out_len);
int32_t scomm_prims_csr_create(const uint8_t *pkcs8, size_t pkcs8_len,
    const uint8_t *subject, size_t subject_len, uint8_t **out, size_t *out_len);

/* Optional evidence JSON. Free each returned buffer with scomm_openpgp_buffer_free. */
int32_t scomm_openpgp_decrypt_with_details_v1(const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t *private_key, size_t private_key_len,
    const uint8_t *passphrase, size_t passphrase_len, uint8_t **out, size_t *out_len,
    uint8_t **details, size_t *details_len);
int32_t scomm_openpgp_verify_detached_with_details_v1(const uint8_t *data, size_t data_len,
    const uint8_t *signature, size_t signature_len, const uint8_t *public_key, size_t public_key_len,
    uint8_t **verdict, size_t *verdict_len, uint8_t **details, size_t *details_len);
int32_t scomm_openpgp_inspect_public_envelope_v1(const uint8_t *envelope, size_t envelope_len,
    uint32_t input_kind, uint32_t input_extent, uint8_t **details, size_t *details_len);

#ifdef __cplusplus
}
#endif

#endif
