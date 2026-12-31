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
/* ABI 12: upper-case hex primary fingerprint of the key the last error on this
 * thread is about (a recipient without a usable encryption key), else empty. */
int32_t scomm_openpgp_last_error_key_v1(uint8_t **out, size_t *out_len);

/* Version text of the linked libcrypto. */
int32_t scomm_openpgp_openssl_version(uint8_t **out, size_t *out_len);

int32_t scomm_openpgp_inspect(
    const uint8_t *key, size_t key_len,
    uint8_t **json_out, size_t *json_len);

/* Packets of a message, signature or certificate up to the encrypted data:
 * JSON [{tag, version, algorithm, hash, cipher, id}]. */
int32_t scomm_openpgp_inspect_packets_v1(
    const uint8_t *data, size_t data_len,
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

int32_t scomm_openpgp_verify(
    const uint8_t *data, size_t data_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key, size_t public_key_len,
    int32_t *valid_out);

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

int32_t scomm_openpgp_verify_detached_with_details_v1(const uint8_t *data, size_t data_len,
    const uint8_t *signature, size_t signature_len, const uint8_t *public_key, size_t public_key_len,
    uint8_t **verdict, size_t *verdict_len, uint8_t **details, size_t *details_len);
int32_t scomm_openpgp_inspect_public_envelope_v1(const uint8_t *envelope, size_t envelope_len,
    uint32_t input_kind, uint32_t input_extent, uint8_t **details, size_t *details_len);

#ifdef __cplusplus
}
#endif

#endif
