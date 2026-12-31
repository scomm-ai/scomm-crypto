/* C interface of the key vault: signs and decrypts by key id.
 *
 * No function returns a private key. What leaves is a result, public data,
 * or an export encrypted under a password the user chose. The vault is one
 * encrypted container (CKVF); the application stores the container and this
 * library opens it with a key the operating system's key store protects.
 * Nothing here reads or writes a file or opens a connection.
 *
 * Every function returns 0 or an error number:
 *    1 invalid argument        8 a change is waiting for commit or abort
 *    2 session locked          9 the key may not be used for this
 *    3 key store unavailable  10 not supported for this key
 *    4 key store lost the key 11 key revoked
 *    5 no key opens this      12 passphrase required
 *    6 no such key            13 wrong password
 *    7 stored vault changed   14 backup of another mailbox
 *   15 container error; the text starts with its ERR_ code
 *   16 the user deleted this key; importing it needs restore_deleted
 *   99 internal error
 *  100 + n, 200 + n  error n of scomm_openpgp.h, of scomm_smime.h
 * After 3 the vault is still there: never treat it as empty.
 *
 * Text is UTF-8, requests and answers are JSON, and bytes in JSON are
 * base64url without padding. Outputs are empty after an error unless stated.
 * Free them with scomm_vault_buffer_free, which overwrites them first. All
 * functions can be called from any thread; a session is a number, valid in
 * the whole process.
 */
#ifndef SCOMM_VAULT_H
#define SCOMM_VAULT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

uint32_t scomm_vault_abi_version(void); /* 1 */
int32_t scomm_vault_last_error(uint8_t **out, size_t *out_len);
void scomm_vault_buffer_free(uint8_t *ptr, size_t len);

/* A new vault. request: {email, device_id, device_name?, msk?: "ed25519" |
 * "hybrid", staged_backup?}; with staged_backup, that backup's content under
 * a new device key. The caller stores container and device_key; device_key
 * holds no usable secret. json: {identity_id, generation, generation_hash,
 * msk: {msk_id, algorithm, public_key}}. */
int32_t scomm_vault_create(const uint8_t *request, size_t request_len,
                           uint8_t **container_out, size_t *container_out_len,
                           uint8_t **device_key_out, size_t *device_key_out_len,
                           uint8_t **json_out, size_t *json_out_len);

/* Adds an unlock slot for this library to a container an earlier version
 * made. request: {slot_id, replace_slot?}; legacy_kek is the 32-byte key of
 * that slot. Outputs as in scomm_vault_create. */
int32_t scomm_vault_enroll(const uint8_t *request, size_t request_len,
                           const uint8_t *container, size_t container_len,
                           const uint8_t *legacy_kek, size_t legacy_kek_len,
                           uint8_t **container_out, size_t *container_out_len,
                           uint8_t **device_key_out, size_t *device_key_out_len,
                           uint8_t **json_out, size_t *json_out_len);

int32_t scomm_vault_open(const uint8_t *container, size_t container_len,
                         const uint8_t *device_key, size_t device_key_len,
                         uint64_t *session_out);
/* 0 locks every session and drops every staged secret. */
void scomm_vault_lock(uint64_t session);

/* Removes one vault's key, or all of this application's, from the system's
 * key store. */
int32_t scomm_vault_forget(const uint8_t *device_key, size_t device_key_len);
int32_t scomm_vault_forget_all(void);

/* Everything in the vault that is not secret. */
int32_t scomm_vault_list(uint64_t session, uint8_t **json_out, size_t *json_out_len);

/* request: {family: "openpgp" | "smime", keys?: [ids to try, in order]}.
 * signature_out: the OpenPGP signature packets of the message. json:
 * {key_id, evidence, meta (S/MIME)}; after a failed S/MIME decryption it
 * still holds evidence. */
int32_t scomm_vault_decrypt(uint64_t session, const uint8_t *request, size_t request_len,
                            const uint8_t *ciphertext, size_t ciphertext_len,
                            uint8_t **out, size_t *out_len,
                            uint8_t **signature_out, size_t *signature_out_len,
                            uint8_t **json_out, size_t *json_out_len);

/* A detached mail signature, verified before it is returned. request: {key,
 * pqc? (S/MIME), classical_key? (whose classical signer joins a post-quantum
 * key that has none)}. json for S/MIME: {algorithm, micalg}. */
int32_t scomm_vault_sign(uint64_t session, const uint8_t *request, size_t request_len,
                         const uint8_t *data, size_t data_len,
                         uint8_t **out, size_t *out_len,
                         uint8_t **json_out, size_t *json_out_len);

/* Signs a key directory request with the identity key. payload must be the
 * directory's request text for this operation. */
int32_t scomm_vault_msk_sign(uint64_t session, const uint8_t *operation, size_t operation_len,
                             const uint8_t *payload, size_t payload_len,
                             uint8_t **out, size_t *out_len);

/* Proves to the key directory that a key is here. request: {key | staged,
 * method, ...}. Signing methods sign data, which must be the directory's
 * proof text: openpgp-signature {notation}, ed25519, raw {algorithm},
 * rsa-pss, mldsa. The others return the 32-byte nonce of a challenge:
 * openpgp-message {message}, rsa-oaep {ciphertext}, x25519
 * {ephemeral_public, ciphertext}, ecdh {algorithm, ephemeral_public,
 * ciphertext}, hybrid {kem_ciphertext, ephemeral_public, ciphertext}.
 * session 0 is enough for a staged key. */
int32_t scomm_vault_prove(uint64_t session, const uint8_t *request, size_t request_len,
                          const uint8_t *data, size_t data_len,
                          uint8_t **out, size_t *out_len);

/* Uses a key on a probe message. request: {key | staged, sign, encrypt}.
 * json: {opened, used}. */
int32_t scomm_vault_test_key(uint64_t session, const uint8_t *request, size_t request_len,
                             uint8_t **json_out, size_t *json_out_len);

/* Makes or reads a secret and keeps it here, for at most 30 minutes, until a
 * change stores it. data is the user's file, secret its password or a new
 * passphrase; json has the public half and an id in "staged". request.kind:
 *   openpgp_generate {userid, profile, validity_years?, sign?, encrypt?}
 *   openpgp_import {allow_removed?}  refuses a key that needs a removed
 *     algorithm (error 105), unless allow_removed
 *   key_package, backup
 *   smime_generate {userid, profile, validity_years?, sign?, encrypt?}
 *   smime_import {pending_csr?}  data: u32 count, (u32 length, file)...
 *   smime_bundle {entries: [{staged, alg, purpose, chain_pem?}]}, or data
 *   smime_csr {email, name?, key_bits, sign, encrypt}
 *   smime_csr_key  data: the PKCS#8 key of a request made earlier
 *   discard {staged: [ids]}
 * Profile numbers are those of scomm_openpgp.h and scomm_smime.h. */
int32_t scomm_vault_stage(uint64_t session, const uint8_t *request, size_t request_len,
                          const uint8_t *data, size_t data_len,
                          const uint8_t *secret, size_t secret_len,
                          uint8_t **json_out, size_t *json_out_len);

/* Prepares one new generation. The caller stores container_out and then
 * calls scomm_vault_commit, or scomm_vault_abort when storing failed.
 * container_out is empty and nothing is to be stored when json.changed is
 * false. request: {ops: [{op, ...}], expect_generation_hash?, rotate_vek?}.
 * json: as in scomm_vault_create, with changed and results, one per op. */
int32_t scomm_vault_apply(uint64_t session, const uint8_t *request, size_t request_len,
                          uint8_t **container_out, size_t *container_out_len,
                          uint8_t **json_out, size_t *json_out_len);
int32_t scomm_vault_commit(uint64_t session);
int32_t scomm_vault_abort(uint64_t session);

/* Keys for the user to keep, encrypted under password (not empty). request:
 * {kind: "backup", keys?} or {kind: "openpgp" | "pkcs12" | "package", key,
 * fingerprint?, locator?}. */
int32_t scomm_vault_export(uint64_t session, const uint8_t *request, size_t request_len,
                           const uint8_t *password, size_t password_len,
                           uint8_t **out, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif
