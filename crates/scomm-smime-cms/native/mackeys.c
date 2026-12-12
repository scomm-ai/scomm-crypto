/*
 * Apple backend for operating-system keys (secMail0 openspec
 * `add-macos-keychain-keys`, design M2 to M5; `add-apple-device-certificates`
 * A4 and A5 for iOS).
 *
 * - macOS: read-only listing of identities in the user's keychain search
 *   list (System keychains and CryptoTokenKit tokens excluded), or in one
 *   keychain file named by path (tests).
 * - iOS: read-only listing of CryptoTokenKit token identities (smart cards,
 *   security keys) and of the identities device management gave the app
 *   (held in memory only, set by scomm_mk_set_managed_identities), or of one
 *   access group named "group:<name>" (tests).
 * - The private-key operations behind the "scommmac" OpenSSL provider
 *   (oskeys_core.c): SecKeyCreateSignature, SecKeyCreateDecryptedData and
 *   SecKeyCopyKeyExchangeResult.
 * - Silent opening never touches a key: macOS cannot reliably fail a key
 *   use without showing a dialog, so background work gets SW_AUTH_REQUIRED
 *   (design M4).
 *
 * Never: key export, serialization of private keys, writes to any keychain.
 * Key references stay in this file.
 */
#ifdef __APPLE__

#include "oskeys.h"

#include <pthread.h>
#include <TargetConditionals.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#if TARGET_OS_OSX
#define MK_STORAGE "macOS Keychain"
#else
/* Storage names on iOS; the engine reports a token as hardware. */
#define MK_STORAGE_TOKEN "iOS token"
#define MK_STORAGE_MANAGED "iOS managed"
#define MK_STORAGE_GROUP "iOS keychain"
#endif

#define M(k) ((SecKeyRef)(k)->native)

void sw_backend_key_free(void *native)
{
    CFRelease((CFTypeRef)native);
}

static int mk_map(long code)
{
    switch (code) {
    case errSecInteractionNotAllowed:
        return SW_AUTH_REQUIRED;
    case errSecUserCanceled:
        return SW_CANCELLED;
    case errSecAuthFailed:
        return SW_DENIED;
    case errSecItemNotFound:
        return SW_NO_PRIVATE_KEY;
    case errSecNoSuchKeychain:
    case errSecNotAvailable:
        return SW_STORE_UNAVAILABLE;
    case errSecUnimplemented:
    case errSecParam:
        return SW_UNSUPPORTED;
    default:
        return SW_FAILED;
    }
}

static int mk_fail_status(OSStatus st)
{
    return sw_fail(mk_map((long)st), (long)st);
}

static int mk_fail_error(CFErrorRef err)
{
    long code = err != NULL ? (long)CFErrorGetCode(err) : 0;
    if (err != NULL)
        CFRelease(err);
    return sw_fail(code != 0 ? mk_map(code) : SW_FAILED, code);
}

/* ------------------------------------------------------------------ */
/* Keychain access                                                     */
/* ------------------------------------------------------------------ */

#if TARGET_OS_OSX
/* A keychain outside the user's own: never read (design M3). */
static int mk_system_path(const char *path)
{
    return strncmp(path, "/Library/", 9) == 0 || strncmp(path, "/System/", 8) == 0
        || strncmp(path, "/Network/", 9) == 0;
}

/*
 * The keychains to search: the one file at `path`, or the user's search
 * list without system keychains. Returns NULL with a status set on failure.
 */
static CFArrayRef mk_search_list(const char *path)
{
    CFMutableArrayRef out;
    CFArrayRef all = NULL;
    CFIndex i;
    OSStatus st;

    out = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    if (out == NULL) {
        sw_fail(SW_FAILED, 0);
        return NULL;
    }
    if (path != NULL && path[0] != '\0') {
        SecKeychainRef kc = NULL;
        SecKeychainStatus kst = 0;
        st = SecKeychainOpen(path, &kc);
        /* SecKeychainOpen succeeds for a missing file; the status call does not. */
        if (st == errSecSuccess)
            st = SecKeychainGetStatus(kc, &kst);
        if (st != errSecSuccess) {
            if (kc != NULL)
                CFRelease(kc);
            CFRelease(out);
            mk_fail_status(st == errSecSuccess ? errSecNoSuchKeychain : st);
            return NULL;
        }
        CFArrayAppendValue(out, kc);
        CFRelease(kc);
        return out;
    }
    st = SecKeychainCopySearchList(&all);
    if (st != errSecSuccess) {
        CFRelease(out);
        mk_fail_status(st);
        return NULL;
    }
    for (i = 0; i < CFArrayGetCount(all); i++) {
        SecKeychainRef kc = (SecKeychainRef)CFArrayGetValueAtIndex(all, i);
        char buf[1024];
        UInt32 len = sizeof(buf);
        if (SecKeychainGetPath(kc, &len, buf) != errSecSuccess)
            continue;
        buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
        if (!mk_system_path(buf))
            CFArrayAppendValue(out, kc);
    }
    CFRelease(all);
    return out;
}
#endif /* TARGET_OS_OSX */

#if !TARGET_OS_OSX
/* Identities device management gave the app (A5): memory only. */
static pthread_mutex_t mk_managed_lock = PTHREAD_MUTEX_INITIALIZER;
static CFArrayRef mk_managed;

/*
 * Replaces the managed identities with the SecIdentityRef values in
 * `identities` (NULL or empty clears them). Retains them for the process;
 * never writes them anywhere. Returns 1, or 0 for a bad argument.
 */
int scomm_mk_set_managed_identities(CFArrayRef identities)
{
    CFMutableArrayRef kept = NULL;
    CFIndex i;

    if (identities != NULL) {
        if (CFGetTypeID(identities) != CFArrayGetTypeID())
            return sw_fail(SW_BAD_ARGUMENT, 0);
        kept = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
        if (kept == NULL)
            return sw_fail(SW_FAILED, 0);
        for (i = 0; i < CFArrayGetCount(identities); i++) {
            CFTypeRef v = CFArrayGetValueAtIndex(identities, i);
            if (v != NULL && CFGetTypeID(v) == SecIdentityGetTypeID())
                CFArrayAppendValue(kept, v);
        }
        if (CFArrayGetCount(kept) == 0) {
            CFRelease(kept);
            kept = NULL;
        }
    }
    pthread_mutex_lock(&mk_managed_lock);
    if (mk_managed != NULL)
        CFRelease(mk_managed);
    mk_managed = kept;
    pthread_mutex_unlock(&mk_managed_lock);
    return 1;
}

/* A copy of the managed identities, or NULL. */
static CFArrayRef mk_managed_copy(void)
{
    CFArrayRef out = NULL;
    pthread_mutex_lock(&mk_managed_lock);
    if (mk_managed != NULL)
        out = CFArrayCreateCopy(NULL, mk_managed);
    pthread_mutex_unlock(&mk_managed_lock);
    return out;
}

/* The dictionary shape SecItemCopyMatching returns, for a managed identity. */
static CFDictionaryRef mk_managed_entry(CFTypeRef identity)
{
    const void *keys[] = { kSecValueRef };
    const void *values[] = { identity };
    return CFDictionaryCreate(NULL, keys, values, 1, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
}
#endif /* !TARGET_OS_OSX */

#if TARGET_OS_OSX
/*
 * Every identity in the search list, as dictionaries with kSecValueRef and
 * attributes. Token identities are dropped by the caller. NULL when none.
 */
static CFArrayRef mk_identities(const char *path)
{
    CFArrayRef search = mk_search_list(path);
    CFMutableDictionaryRef q;
    CFTypeRef result = NULL;
    OSStatus st;

    if (search == NULL)
        return NULL;
    if (CFArrayGetCount(search) == 0) {
        CFRelease(search);
        return NULL;
    }
    q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    if (q == NULL) {
        CFRelease(search);
        sw_fail(SW_FAILED, 0);
        return NULL;
    }
    CFDictionarySetValue(q, kSecClass, kSecClassIdentity);
    CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitAll);
    CFDictionarySetValue(q, kSecReturnRef, kCFBooleanTrue);
    CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue);
    CFDictionarySetValue(q, kSecMatchSearchList, search);
    st = SecItemCopyMatching(q, &result);
    CFRelease(q);
    CFRelease(search);
    if (st == errSecItemNotFound)
        return NULL;
    if (st != errSecSuccess) {
        mk_fail_status(st);
        return NULL;
    }
    if (CFGetTypeID(result) != CFArrayGetTypeID()) {
        CFRelease(result);
        return NULL;
    }
    return (CFArrayRef)result;
}
#else
/*
 * The token identities (or, for "group:<name>", that access group's) and
 * then the managed identities, as dictionaries with kSecValueRef. NULL
 * when none.
 */
static CFArrayRef mk_identities(const char *path)
{
    CFMutableArrayRef out;
    CFMutableDictionaryRef q;
    CFStringRef group = NULL;
    CFTypeRef result = NULL;
    CFArrayRef managed;
    OSStatus st;
    int is_group = path != NULL && strncmp(path, "group:", 6) == 0;

    if (path != NULL && path[0] != '\0' && !is_group) {
        sw_fail(SW_STORE_UNAVAILABLE, 0);
        return NULL;
    }
    out = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    if (is_group)
        group = CFStringCreateWithCString(NULL, path + 6, kCFStringEncodingUTF8);
    if (out == NULL || q == NULL || (is_group && group == NULL)) {
        if (out != NULL)
            CFRelease(out);
        if (q != NULL)
            CFRelease(q);
        if (group != NULL)
            CFRelease(group);
        sw_fail(SW_FAILED, 0);
        return NULL;
    }
    CFDictionarySetValue(q, kSecClass, kSecClassIdentity);
    CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitAll);
    CFDictionarySetValue(q, kSecReturnRef, kCFBooleanTrue);
    CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue);
    CFDictionarySetValue(q, kSecAttrAccessGroup, is_group ? group : kSecAttrAccessGroupToken);
    st = SecItemCopyMatching(q, &result);
    CFRelease(q);
    if (group != NULL)
        CFRelease(group);
    if (st == errSecSuccess && result != NULL && CFGetTypeID(result) == CFArrayGetTypeID())
        CFArrayAppendArray(out, (CFArrayRef)result,
            CFRangeMake(0, CFArrayGetCount((CFArrayRef)result)));
    if (result != NULL)
        CFRelease(result);
    /* No token entitlement or no token: still list the managed identities. */
    if (st != errSecSuccess && st != errSecItemNotFound && st != errSecMissingEntitlement) {
        CFRelease(out);
        mk_fail_status(st);
        return NULL;
    }
    if (!is_group && (managed = mk_managed_copy()) != NULL) {
        CFIndex i;
        for (i = 0; i < CFArrayGetCount(managed); i++) {
            CFDictionaryRef e = mk_managed_entry(CFArrayGetValueAtIndex(managed, i));
            if (e != NULL) {
                CFArrayAppendValue(out, e);
                CFRelease(e);
            }
        }
        CFRelease(managed);
    }
    if (CFArrayGetCount(out) == 0) {
        CFRelease(out);
        return NULL;
    }
    return out;
}
#endif

/* The storage name of entry `i` for descriptors. */
static const char *mk_storage_at(CFArrayRef items, CFIndex i, const char *path)
{
#if TARGET_OS_OSX
    (void)items;
    (void)i;
    (void)path;
    return MK_STORAGE;
#else
    CFDictionaryRef d = (CFDictionaryRef)CFArrayGetValueAtIndex(items, i);
    if (path != NULL && strncmp(path, "group:", 6) == 0)
        return MK_STORAGE_GROUP;
    if (CFDictionaryContainsKey(d, kSecAttrTokenID))
        return MK_STORAGE_TOKEN;
    return MK_STORAGE_MANAGED;
#endif
}

/* The identity of entry `i`, or NULL for a token identity or a bad entry. */
static SecIdentityRef mk_identity_at(CFArrayRef items, CFIndex i)
{
    CFDictionaryRef d = (CFDictionaryRef)CFArrayGetValueAtIndex(items, i);
    CFTypeRef v;
    if (d == NULL || CFGetTypeID(d) != CFDictionaryGetTypeID())
        return NULL;
#if TARGET_OS_OSX
    /* Smart cards and other CryptoTokenKit tokens are out of scope on macOS. */
    if (CFDictionaryContainsKey(d, kSecAttrTokenID))
        return NULL;
#endif
    v = CFDictionaryGetValue(d, kSecValueRef);
    if (v == NULL || CFGetTypeID(v) != SecIdentityGetTypeID())
        return NULL;
    return (SecIdentityRef)v;
}

/* The certificate DER of `id`; the caller releases it. */
static CFDataRef mk_cert_der(SecIdentityRef id)
{
    SecCertificateRef cert = NULL;
    CFDataRef der;
    if (SecIdentityCopyCertificate(id, &cert) != errSecSuccess || cert == NULL)
        return NULL;
    der = SecCertificateCopyData(cert);
    CFRelease(cert);
    return der;
}

/*
 * Calls cb for every identity in the keychain at `path` (NULL or empty: the
 * user's keychains on macOS; tokens and managed identities on iOS). Reads
 * certificates only: never uses a key.
 */
int scomm_mk_list(const char *path, sw_list_cb cb, void *user)
{
    CFArrayRef items;
    CFIndex i;

    if (cb == NULL)
        return sw_fail(SW_BAD_ARGUMENT, 0);
    items = mk_identities(path);
    if (items == NULL)
        return sw_current_status() == SW_OK ? 1 : 0;
    for (i = 0; i < CFArrayGetCount(items); i++) {
        SecIdentityRef id = mk_identity_at(items, i);
        CFDataRef der;
        if (id == NULL)
            continue;
        der = mk_cert_der(id);
        if (der == NULL)
            continue;
        cb(user, CFDataGetBytePtr(der), (size_t)CFDataGetLength(der),
            mk_storage_at(items, i, path), 0, 0);
        CFRelease(der);
    }
    CFRelease(items);
    return 1;
}

/*
 * The private key of the certificate whose DER SHA-256 is `sha256`. With
 * `silent` the key is not touched and the call fails with SW_AUTH_REQUIRED
 * once the certificate is found (design M4).
 */
SW_KEY *scomm_mk_open_key(const char *path, const unsigned char sha256[32], int silent)
{
    CFArrayRef items;
    CFIndex i;
    SW_KEY *k = NULL;

    if (sha256 == NULL) {
        sw_fail(SW_BAD_ARGUMENT, 0);
        return NULL;
    }
    items = mk_identities(path);
    if (items == NULL) {
        if (sw_current_status() == SW_OK)
            sw_fail(SW_CERT_NOT_FOUND, 0);
        return NULL;
    }
    for (i = 0; i < CFArrayGetCount(items); i++) {
        SecIdentityRef id = mk_identity_at(items, i);
        CFDataRef der;
        unsigned char md[32];
        SecKeyRef priv = NULL;
        OSStatus st;

        if (id == NULL || (der = mk_cert_der(id)) == NULL)
            continue;
        SHA256(CFDataGetBytePtr(der), (size_t)CFDataGetLength(der), md);
        if (memcmp(md, sha256, 32) != 0) {
            CFRelease(der);
            continue;
        }
        if (!sw_key_public_from_cert(&k, CFDataGetBytePtr(der), (long)CFDataGetLength(der))) {
            CFRelease(der);
            CFRelease(items);
            return NULL;
        }
        CFRelease(der);
        if (silent) {
            scomm_sw_key_release(k);
            CFRelease(items);
            sw_fail(SW_AUTH_REQUIRED, 0);
            return NULL;
        }
        /* A reference only: nothing is used or shown yet. */
        st = SecIdentityCopyPrivateKey(id, &priv);
        CFRelease(items);
        if (st != errSecSuccess || priv == NULL) {
            scomm_sw_key_release(k);
            mk_fail_status(st != errSecSuccess ? st : errSecItemNotFound);
            return NULL;
        }
        k->native = (void *)priv;
        k->owns_native = 1;
        k->has_private = 1;
        k->silent = 0;
        return k;
    }
    CFRelease(items);
    sw_fail(SW_CERT_NOT_FOUND, 0);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Store changes (design M5)                                           */
/* ------------------------------------------------------------------ */

static pthread_mutex_t mk_watch_lock = PTHREAD_MUTEX_INITIALIZER;
static int mk_watch_primed;
static unsigned char mk_watch_digest[32];

static int mk_cmp32(const void *a, const void *b)
{
    return memcmp(a, b, 32);
}

typedef struct {
    unsigned char *buf; /* 32-byte SHA-256 values */
    size_t n;
} MK_HASHES;

static void mk_fingerprint_cb(void *user, const unsigned char *der, size_t len,
    const char *provider, int cng, unsigned long keyspec)
{
    MK_HASHES *acc = user;
    unsigned char *grown;
    (void)provider;
    (void)cng;
    (void)keyspec;
    grown = OPENSSL_realloc(acc->buf, (acc->n + 1) * 32);
    if (grown == NULL)
        return;
    acc->buf = grown;
    SHA256(der, len, acc->buf + acc->n * 32);
    acc->n++;
}

/*
 * 1 when the listed certificates may have changed since the last call
 * (always 1 on the first call), else 0. Lists certificates only.
 */
int scomm_mk_store_changed(const char *path)
{
    MK_HASHES acc = { NULL, 0 };
    unsigned char digest[32];
    int changed;

    if (!scomm_mk_list(path, mk_fingerprint_cb, &acc)) {
        OPENSSL_free(acc.buf);
        return 1;
    }
    if (acc.n > 1)
        qsort(acc.buf, acc.n, 32, mk_cmp32);
    SHA256(acc.buf != NULL ? acc.buf : (const unsigned char *)"", acc.n * 32, digest);
    OPENSSL_free(acc.buf);
    pthread_mutex_lock(&mk_watch_lock);
    changed = !mk_watch_primed || memcmp(digest, mk_watch_digest, 32) != 0;
    memcpy(mk_watch_digest, digest, 32);
    mk_watch_primed = 1;
    pthread_mutex_unlock(&mk_watch_lock);
    return changed;
}

/* ------------------------------------------------------------------ */
/* Native operations                                                   */
/* ------------------------------------------------------------------ */

static int mk_digest_len(int mdnid)
{
    switch (mdnid) {
    case NID_sha256:
        return 32;
    case NID_sha384:
        return 48;
    case NID_sha512:
        return 64;
    default:
        return 0;
    }
}

/* Runs `alg` over `in` with the key; copies the result into out/outlen. */
static int mk_run(int sign, SecKeyRef key, SecKeyAlgorithm alg, const unsigned char *in,
    size_t inlen, unsigned char *out, size_t *outlen)
{
    CFDataRef data, result;
    CFErrorRef err = NULL;
    size_t n;

    if (!SecKeyIsAlgorithmSupported(key,
            sign ? kSecKeyOperationTypeSign : kSecKeyOperationTypeDecrypt, alg))
        return sw_fail(SW_UNSUPPORTED, 0);
    data = CFDataCreate(NULL, in, (CFIndex)inlen);
    if (data == NULL)
        return sw_fail(SW_FAILED, 0);
    result = sign ? SecKeyCreateSignature(key, alg, data, &err)
                  : SecKeyCreateDecryptedData(key, alg, data, &err);
    CFRelease(data);
    if (result == NULL)
        return mk_fail_error(err);
    n = (size_t)CFDataGetLength(result);
    if (n > *outlen) {
        CFRelease(result);
        return sw_fail(SW_FAILED, 0);
    }
    memcpy(out, CFDataGetBytePtr(result), n);
    if (!sign)
        OPENSSL_cleanse((void *)CFDataGetBytePtr(result), n);
    CFRelease(result);
    *outlen = n;
    return 1;
}

int sw_backend_rsa_sign(SW_KEY *k, int mdnid, int pad, int saltlen,
    const unsigned char *tbs, size_t tbslen, unsigned char *sig, size_t *siglen)
{
    SecKeyAlgorithm alg = NULL;
    if (mk_digest_len(mdnid) == 0 || (size_t)mk_digest_len(mdnid) != tbslen)
        return sw_fail(SW_UNSUPPORTED, 0);
    if (pad == SW_PAD_PSS) {
        /* Security.framework's PSS uses a salt as long as the digest. */
        if (saltlen != (int)tbslen)
            return sw_fail(SW_UNSUPPORTED, 0);
        alg = mdnid == NID_sha256 ? kSecKeyAlgorithmRSASignatureDigestPSSSHA256
            : mdnid == NID_sha384 ? kSecKeyAlgorithmRSASignatureDigestPSSSHA384
                                  : kSecKeyAlgorithmRSASignatureDigestPSSSHA512;
    } else if (pad == SW_PAD_PKCS1) {
        alg = mdnid == NID_sha256 ? kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256
            : mdnid == NID_sha384 ? kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA384
                                  : kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA512;
    } else {
        return sw_fail(SW_UNSUPPORTED, 0);
    }
    return mk_run(1, M(k), alg, tbs, tbslen, sig, siglen);
}

int sw_backend_rsa_decrypt(SW_KEY *k, int pad, int oaep_md, const unsigned char *label,
    size_t labellen, const unsigned char *in, size_t inlen, unsigned char *out,
    size_t *outlen)
{
    SecKeyAlgorithm alg;
    (void)label;
    if (pad == SW_PAD_OAEP) {
        if (labellen != 0)
            return sw_fail(SW_UNSUPPORTED, 0);
        switch (oaep_md) {
        case NID_sha1:
            alg = kSecKeyAlgorithmRSAEncryptionOAEPSHA1;
            break;
        case NID_sha256:
            alg = kSecKeyAlgorithmRSAEncryptionOAEPSHA256;
            break;
        case NID_sha384:
            alg = kSecKeyAlgorithmRSAEncryptionOAEPSHA384;
            break;
        case NID_sha512:
            alg = kSecKeyAlgorithmRSAEncryptionOAEPSHA512;
            break;
        default:
            return sw_fail(SW_UNSUPPORTED, 0);
        }
    } else if (pad == SW_PAD_PKCS1) {
        alg = kSecKeyAlgorithmRSAEncryptionPKCS1;
    } else {
        return sw_fail(SW_UNSUPPORTED, 0);
    }
    return mk_run(0, M(k), alg, in, inlen, out, outlen);
}

int sw_backend_ecdsa_sign(SW_KEY *k, const unsigned char *tbs, size_t tbslen,
    unsigned char *sig, size_t *siglen)
{
    if (sw_field_len(k->curve_nid) == 0)
        return sw_fail(SW_UNSUPPORTED, 0);
    /* X9.62 output is already a DER ECDSA-Sig-Value. */
    return mk_run(1, M(k), kSecKeyAlgorithmECDSASignatureDigestX962, tbs, tbslen, sig,
        siglen);
}

int sw_backend_ecdh_raw(SW_KEY *k, const SW_KEY *peer, unsigned char *z, size_t zlen)
{
    int fl = sw_field_len(k->curve_nid);
    CFDataRef point = NULL, secret = NULL;
    CFMutableDictionaryRef attrs = NULL;
    CFDictionaryRef params = NULL;
    SecKeyRef pk = NULL;
    CFErrorRef err = NULL;
    int ok = 0;

    if (fl == 0 || peer->curve_nid != k->curve_nid || peer->publen != (size_t)(1 + 2 * fl)
        || peer->pub[0] != 0x04 || zlen < (size_t)fl)
        return sw_fail(SW_UNSUPPORTED, 0);
    if (!SecKeyIsAlgorithmSupported(M(k), kSecKeyOperationTypeKeyExchange,
            kSecKeyAlgorithmECDHKeyExchangeStandard))
        return sw_fail(SW_UNSUPPORTED, 0);
    point = CFDataCreate(NULL, peer->pub, (CFIndex)peer->publen);
    attrs = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    params = CFDictionaryCreate(NULL, NULL, NULL, 0, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    if (point == NULL || attrs == NULL || params == NULL) {
        sw_fail(SW_FAILED, 0);
        goto end;
    }
    CFDictionarySetValue(attrs, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    CFDictionarySetValue(attrs, kSecAttrKeyClass, kSecAttrKeyClassPublic);
    pk = SecKeyCreateWithData(point, attrs, &err);
    if (pk == NULL) {
        mk_fail_error(err);
        goto end;
    }
    secret = SecKeyCopyKeyExchangeResult(M(k), kSecKeyAlgorithmECDHKeyExchangeStandard, pk,
        params, &err);
    if (secret == NULL) {
        mk_fail_error(err);
        goto end;
    }
    if (CFDataGetLength(secret) != fl) {
        sw_fail(SW_FAILED, 0);
        goto end;
    }
    memcpy(z, CFDataGetBytePtr(secret), (size_t)fl);
    ok = 1;
end:
    if (secret != NULL) {
        OPENSSL_cleanse((void *)CFDataGetBytePtr(secret), (size_t)CFDataGetLength(secret));
        CFRelease(secret);
    }
    if (pk != NULL)
        CFRelease(pk);
    if (params != NULL)
        CFRelease(params);
    if (attrs != NULL)
        CFRelease(attrs);
    if (point != NULL)
        CFRelease(point);
    return ok;
}

#endif /* __APPLE__ */
