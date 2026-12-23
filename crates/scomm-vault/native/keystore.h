/*
 * The operating system's own secret store, for the 32-byte key that opens a
 * vault. The key goes in and out of this file only; nothing here returns it
 * to the application.
 */
#ifndef SCOMM_VAULT_KEYSTORE_H
#define SCOMM_VAULT_KEYSTORE_H

#include <stddef.h>

#define VK_KEY_LEN 32
#define VK_ID_MAX 64

#define VK_OK 0
/* The store cannot be read now: locked, no keyring, before first unlock. */
#define VK_UNAVAILABLE 1
/* The store works and does not hold this key any more. */
#define VK_LOST 2

/*
 * Protects `key` under `id` (ASCII, at most VK_ID_MAX characters). Stores
 * that wrap (Windows, Android) return the wrapped key in `blob`, to be kept by
 * the caller; the others keep the key and return nothing. `*blob_len` is the
 * capacity on entry. `detail` receives the system error number.
 */
int scomm_vk_protect(const char *id, const unsigned char *key, unsigned char *blob,
                     size_t *blob_len, long *detail);
int scomm_vk_unprotect(const char *id, const unsigned char *blob, size_t blob_len,
                       unsigned char *key, long *detail);
int scomm_vk_forget(const char *id, long *detail);
/* Every key this application protected with these calls. */
int scomm_vk_forget_all(long *detail);

#endif
