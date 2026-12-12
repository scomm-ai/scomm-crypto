/*
 * Operating-system key stores for the CMS engine: shared declarations
 * (secMail0 openspec `add-windows-certificate-store-keys` D1 and
 * `add-macos-keychain-keys` M1).
 *
 * oskeys_core.c holds the built-in OpenSSL provider that exposes a key the
 * app cannot read as an EVP_PKEY; a backend per platform (winkeys.c on
 * Windows, mackeys.c on macOS and iOS, p11keys.c with PKCS #11 tokens on
 * Linux) performs the private-key operations.
 * Never: key export, serialization of private keys, writes to any store.
 */
#ifndef SCOMM_OSKEYS_H
#define SCOMM_OSKEYS_H

#if defined(_WIN32) || defined(__APPLE__) || defined(__linux__)
#define SCOMM_OSKEYS 1
#if defined(__ANDROID__)
/* Android: external keys only (add-android-keychain-keys); no store. */
#define SCOMM_OSKEYS_EXT_ONLY 1
#elif defined(__linux__)
/* PKCS #11 tokens (add-linux-pkcs11-keys). */
#define SCOMM_OSKEYS_PKCS11 1
#endif

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif
#include <string.h>
#include <stdlib.h>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/param_build.h>
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/objects.h>
#include <openssl/kdf.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>

/* Status codes shared with winstore.rs. */
#define SW_OK 0
#define SW_BAD_ARGUMENT 1
#define SW_CERT_NOT_FOUND 2
#define SW_NO_PRIVATE_KEY 3
#define SW_AUTH_REQUIRED 4
#define SW_CANCELLED 5
#define SW_DENIED 6
#define SW_UNAVAILABLE 7
#define SW_UNSUPPORTED 8
#define SW_FAILED 9
#define SW_STORE_UNAVAILABLE 10
/* An external key met an operation it has no answer for (extkeys.c). */
#define SW_NEEDS_EXTERNAL 11

#define SW_RSA 1
#define SW_EC 2

#define SW_PAD_PKCS1 1
#define SW_PAD_PSS 2
#define SW_PAD_OAEP 3

#ifdef _WIN32
typedef volatile LONG sw_ref;
#define SW_REF_INC(p) InterlockedIncrement(p)
#define SW_REF_DEC(p) InterlockedDecrement(p)
#else
typedef long sw_ref;
#define SW_REF_INC(p) __atomic_add_fetch((p), 1, __ATOMIC_ACQ_REL)
#define SW_REF_DEC(p) __atomic_sub_fetch((p), 1, __ATOMIC_ACQ_REL)
#endif

typedef struct SW_KEY_ {
    sw_ref refs;
    int type;
    int has_private;
    int silent;
    /* Answered from outside (extkeys.c), not by the platform backend. */
    int external;
    /* The backend's key; freed by sw_backend_key_free when owned. */
    void *native;
    int owns_native;
    struct SW_KEY_ *src; /* for an OpenSSL key object: the key it wraps */
    /* Public part. */
    BIGNUM *n, *e;
    int bits;
    int curve_nid;
    unsigned char *pub; /* uncompressed EC point */
    size_t publen;
} SW_KEY;

typedef void (*sw_list_cb)(void *user, const unsigned char *der, size_t len,
    const char *provider_utf8, int cng, unsigned long keyspec);

/* Core, for backends. */
int sw_fail(int status, long code);
int sw_current_status(void);
SW_KEY *sw_key_new(int type);
int sw_field_len(int nid);
int sw_key_public_from_cert(SW_KEY **out, const unsigned char *der, long len);
void scomm_sw_key_release(SW_KEY *k);

/* Backend, for the core. Each returns 1 on success, else 0 via sw_fail. */
void sw_backend_key_free(void *native);
int sw_backend_rsa_sign(SW_KEY *k, int mdnid, int pad, int saltlen,
    const unsigned char *tbs, size_t tbslen, unsigned char *sig, size_t *siglen);
int sw_backend_rsa_decrypt(SW_KEY *k, int pad, int oaep_md, const unsigned char *label,
    size_t labellen, const unsigned char *in, size_t inlen, unsigned char *out,
    size_t *outlen);
/* ECDSA over a digest, returned as DER ECDSA-Sig-Value. */
int sw_backend_ecdsa_sign(SW_KEY *k, const unsigned char *tbs, size_t tbslen,
    unsigned char *sig, size_t *siglen);
/* Raw ECDH shared secret Z (big-endian, field length) with `peer`. */
int sw_backend_ecdh_raw(SW_KEY *k, const SW_KEY *peer, unsigned char *z, size_t zlen);

/* External keys (extkeys.c), same contract as the backend calls. */
void sw_ext_key_free(void *native);
int sw_ext_rsa_sign(SW_KEY *k, int mdnid, int pad, int saltlen,
    const unsigned char *tbs, size_t tbslen, unsigned char *sig, size_t *siglen);
int sw_ext_rsa_decrypt(SW_KEY *k, int pad, int oaep_md, const unsigned char *label,
    size_t labellen, const unsigned char *in, size_t inlen, unsigned char *out,
    size_t *outlen);
int sw_ext_ecdsa_sign(SW_KEY *k, const unsigned char *tbs, size_t tbslen,
    unsigned char *sig, size_t *siglen);
int sw_ext_ecdh_raw(SW_KEY *k, const SW_KEY *peer, unsigned char *z, size_t zlen);
/* A DigestInfo for an RSA PKCS #1 v1.5 signature over `md` (OPENSSL_free). */
int sw_digest_info(int mdnid, const unsigned char *md, size_t mdlen, unsigned char **der);

#endif /* _WIN32 || __APPLE__ || Linux || Android */
#endif /* SCOMM_OSKEYS_H */
