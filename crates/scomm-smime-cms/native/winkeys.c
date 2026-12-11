/*
 * Windows certificate store keys for the CMS engine
 * (secMail0 openspec `add-windows-certificate-store-keys`, design D1, D4, D5).
 *
 * - Read-only listing of a CurrentUser certificate store.
 * - Acquiring a certificate's private key (CNG first, CryptoAPI fallback),
 *   silently or with a prompt owned by the app window.
 * - A built-in OpenSSL provider, "scommwin", that exposes such a key as an
 *   EVP_PKEY. Its RSA and EC key manager, RSA and ECDSA signature, RSA
 *   decryption and ECDH key exchange call NCrypt (or CryptoAPI). OpenSSL's
 *   own CMS code then signs and decrypts with it unchanged.
 *
 * Never: key export, serialization of private keys, writes to any store.
 * Native handles stay in this file.
 */
#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <ncrypt.h>
#include <bcrypt.h>
#include <winerror.h>
#include <winscard.h>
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

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "user32.lib")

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

static __declspec(thread) int sw_status = SW_OK;
static __declspec(thread) long sw_hresult = 0;

static int sw_fail(int status, long hr)
{
    sw_status = status;
    sw_hresult = hr;
    return 0;
}

void scomm_sw_clear_status(void)
{
    sw_status = SW_OK;
    sw_hresult = 0;
}

int scomm_sw_last_status(long *hresult)
{
    if (hresult != NULL)
        *hresult = sw_hresult;
    return sw_status;
}

static int sw_map_error(DWORD e)
{
    switch (e) {
    case (DWORD)NTE_SILENT_CONTEXT:
        return SW_AUTH_REQUIRED;
    case (DWORD)SCARD_W_CANCELLED_BY_USER:
    case (DWORD)SCARD_E_CANCELLED:
    case 0x800704C7u: /* HRESULT_FROM_WIN32(ERROR_CANCELLED) */
    case ERROR_CANCELLED:
#ifdef NTE_USER_CANCELLED
    case (DWORD)NTE_USER_CANCELLED:
#endif
        return SW_CANCELLED;
    case (DWORD)SCARD_W_WRONG_CHV:
    case (DWORD)SCARD_W_CHV_BLOCKED:
    case (DWORD)NTE_PERM:
    case (DWORD)E_ACCESSDENIED:
    case ERROR_ACCESS_DENIED:
        return SW_DENIED;
    case (DWORD)SCARD_E_NO_SMARTCARD:
    case (DWORD)SCARD_W_REMOVED_CARD:
    case (DWORD)SCARD_E_NO_READERS_AVAILABLE:
    case (DWORD)SCARD_E_READER_UNAVAILABLE:
#ifdef NTE_DEVICE_NOT_READY
    case (DWORD)NTE_DEVICE_NOT_READY:
#endif
        return SW_UNAVAILABLE;
    case (DWORD)CRYPT_E_NO_KEY_PROPERTY:
    case (DWORD)NTE_BAD_KEYSET:
    case (DWORD)NTE_NO_KEY:
    case (DWORD)NTE_NOT_FOUND:
        return SW_NO_PRIVATE_KEY;
    case (DWORD)NTE_NOT_SUPPORTED:
    case (DWORD)NTE_BAD_ALGID:
    case (DWORD)NTE_BAD_FLAGS:
        return SW_UNSUPPORTED;
    default:
        return SW_FAILED;
    }
}

static int sw_fail_win(DWORD e)
{
    return sw_fail(sw_map_error(e), (long)e);
}

/* ------------------------------------------------------------------ */
/* Key object                                                          */
/* ------------------------------------------------------------------ */

#define SW_RSA 1
#define SW_EC 2

typedef struct SW_KEY_ {
    volatile LONG refs;
    int type;
    int has_private;
    /* CNG key, or a CryptoAPI provider with its key spec. */
    NCRYPT_KEY_HANDLE nkey;
    HCRYPTPROV csp;
    DWORD keyspec;
    int caller_free;
    PCCERT_CONTEXT owner; /* kept when the handle belongs to the context */
    struct SW_KEY_ *src;  /* for an OpenSSL key object: the key it wraps */
    int silent;
    /* Public part. */
    BIGNUM *n, *e;
    int bits;
    int curve_nid;
    unsigned char *pub; /* uncompressed EC point */
    size_t publen;
} SW_KEY;

static SW_KEY *sw_key_new(int type)
{
    SW_KEY *k = OPENSSL_zalloc(sizeof(*k));
    if (k != NULL) {
        k->refs = 1;
        k->type = type;
    }
    return k;
}

static void sw_key_up(SW_KEY *k)
{
    if (k != NULL)
        InterlockedIncrement(&k->refs);
}

void scomm_sw_key_release(SW_KEY *k)
{
    if (k == NULL || InterlockedDecrement(&k->refs) > 0)
        return;
    if (k->caller_free) {
        if (k->nkey != 0)
            NCryptFreeObject(k->nkey);
        if (k->csp != 0)
            CryptReleaseContext(k->csp, 0);
    }
    if (k->owner != NULL)
        CertFreeCertificateContext(k->owner);
    if (k->src != NULL)
        scomm_sw_key_release(k->src);
    BN_free(k->n);
    BN_free(k->e);
    OPENSSL_free(k->pub);
    OPENSSL_free(k);
}

static int sw_field_len(int nid)
{
    switch (nid) {
    case NID_X9_62_prime256v1:
        return 32;
    case NID_secp384r1:
        return 48;
    case NID_secp521r1:
        return 66;
    default:
        return 0;
    }
}

static int sw_curve_from_name(const char *name)
{
    int nid;
    if (name == NULL)
        return NID_undef;
    nid = OBJ_txt2nid(name);
    if (nid == NID_undef)
        nid = EC_curve_nist2nid(name);
    return sw_field_len(nid) != 0 ? nid : NID_undef;
}

/* Fills the public part from the certificate's SubjectPublicKeyInfo. */
static int sw_key_public_from_cert(SW_KEY **out, const unsigned char *der, long len)
{
    const unsigned char *p = der;
    X509 *x = d2i_X509(NULL, &p, len);
    EVP_PKEY *pub;
    SW_KEY *k = NULL;
    int ok = 0;

    if (x == NULL)
        return sw_fail(SW_FAILED, 0);
    pub = X509_get0_pubkey(x);
    if (pub == NULL)
        goto end;
    if (EVP_PKEY_is_a(pub, "RSA")) {
        k = sw_key_new(SW_RSA);
        if (k == NULL || !EVP_PKEY_get_bn_param(pub, OSSL_PKEY_PARAM_RSA_N, &k->n)
            || !EVP_PKEY_get_bn_param(pub, OSSL_PKEY_PARAM_RSA_E, &k->e))
            goto end;
        k->bits = BN_num_bits(k->n);
    } else if (EVP_PKEY_is_a(pub, "EC")) {
        char group[64];
        size_t glen = 0, plen = 0;
        k = sw_key_new(SW_EC);
        if (k == NULL
            || !EVP_PKEY_get_utf8_string_param(pub, OSSL_PKEY_PARAM_GROUP_NAME, group,
                sizeof(group), &glen))
            goto end;
        k->curve_nid = sw_curve_from_name(group);
        if (k->curve_nid == NID_undef) {
            sw_fail(SW_UNSUPPORTED, 0);
            goto end;
        }
        if (!EVP_PKEY_get_octet_string_param(pub, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0,
                &plen)
            || (k->pub = OPENSSL_malloc(plen)) == NULL
            || !EVP_PKEY_get_octet_string_param(pub, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                k->pub, plen, &k->publen))
            goto end;
        k->bits = sw_field_len(k->curve_nid) == 66 ? 521 : sw_field_len(k->curve_nid) * 8;
    } else {
        sw_fail(SW_UNSUPPORTED, 0);
        goto end;
    }
    *out = k;
    k = NULL;
    ok = 1;
end:
    if (!ok && sw_status == SW_OK)
        sw_fail(SW_FAILED, 0);
    scomm_sw_key_release(k);
    X509_free(x);
    return ok;
}

/* ------------------------------------------------------------------ */
/* Store access                                                        */
/* ------------------------------------------------------------------ */

static HCERTSTORE sw_open_store(const wchar_t *name)
{
    return CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG
            | CERT_STORE_OPEN_EXISTING_FLAG,
        name);
}

typedef void (*sw_list_cb)(void *user, const unsigned char *der, size_t len,
    const char *provider_utf8, int cng, unsigned long keyspec);

/*
 * Calls cb for every certificate in CurrentUser\<name> that has a private key
 * association. Reads properties only: never acquires a key.
 */
int scomm_sw_list(const wchar_t *name, sw_list_cb cb, void *user)
{
    HCERTSTORE store;
    PCCERT_CONTEXT ctx = NULL;

    if (name == NULL || cb == NULL)
        return sw_fail(SW_BAD_ARGUMENT, 0);
    store = sw_open_store(name);
    if (store == NULL)
        return sw_fail(SW_STORE_UNAVAILABLE, (long)GetLastError());
    while ((ctx = CertEnumCertificatesInStore(store, ctx)) != NULL) {
        DWORD cb_len = 0;
        CRYPT_KEY_PROV_INFO *info;
        char prov[256] = { 0 };

        if (!CertGetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID, NULL, &cb_len)
            || cb_len == 0)
            continue;
        info = (CRYPT_KEY_PROV_INFO *)malloc(cb_len);
        if (info == NULL)
            continue;
        if (CertGetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID, info, &cb_len)) {
            if (info->pwszProvName != NULL)
                WideCharToMultiByte(CP_UTF8, 0, info->pwszProvName, -1, prov,
                    (int)sizeof(prov) - 1, NULL, NULL);
            cb(user, ctx->pbCertEncoded, ctx->cbCertEncoded, prov, info->dwProvType == 0,
                info->dwKeySpec);
        }
        free(info);
    }
    CertCloseStore(store, 0);
    return 1;
}

/* A visible top-level window of this process, to own PIN dialogs. */
static BOOL CALLBACK sw_find_window_cb(HWND hwnd, LPARAM lp)
{
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == GetCurrentProcessId() && IsWindowVisible(hwnd)
        && GetWindow(hwnd, GW_OWNER) == NULL) {
        *(HWND *)lp = hwnd;
        return FALSE;
    }
    return TRUE;
}

static HWND sw_app_window(void)
{
    HWND fg = GetForegroundWindow(), found = NULL;
    DWORD pid = 0;
    if (fg != NULL) {
        GetWindowThreadProcessId(fg, &pid);
        if (pid == GetCurrentProcessId())
            return fg;
    }
    EnumWindows(sw_find_window_cb, (LPARAM)&found);
    return found;
}

/*
 * Opens the private key of the certificate whose DER SHA-256 is `sha256` in
 * CurrentUser\<name>. With `silent` no UI may be shown; a key that needs it
 * fails with SW_AUTH_REQUIRED.
 */
SW_KEY *scomm_sw_open_key(const wchar_t *name, const unsigned char sha256[32], int silent)
{
    HCERTSTORE store;
    PCCERT_CONTEXT ctx = NULL;
    SW_KEY *k = NULL;
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE handle = 0;
    DWORD spec = 0, flags;
    BOOL caller_free = FALSE;
    HWND hwnd = NULL;

    if (name == NULL || sha256 == NULL) {
        sw_fail(SW_BAD_ARGUMENT, 0);
        return NULL;
    }
    store = sw_open_store(name);
    if (store == NULL) {
        sw_fail(SW_STORE_UNAVAILABLE, (long)GetLastError());
        return NULL;
    }
    while ((ctx = CertEnumCertificatesInStore(store, ctx)) != NULL) {
        unsigned char md[32];
        SHA256(ctx->pbCertEncoded, ctx->cbCertEncoded, md);
        if (memcmp(md, sha256, 32) == 0)
            break;
    }
    if (ctx == NULL) {
        CertCloseStore(store, 0);
        sw_fail(SW_CERT_NOT_FOUND, 0);
        return NULL;
    }
    if (!sw_key_public_from_cert(&k, ctx->pbCertEncoded, (long)ctx->cbCertEncoded))
        goto fail;

    flags = CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_COMPARE_KEY_FLAG;
    if (silent) {
        flags |= CRYPT_ACQUIRE_SILENT_FLAG;
    } else {
        hwnd = sw_app_window();
        if (hwnd != NULL)
            flags |= CRYPT_ACQUIRE_WINDOW_HANDLE_FLAG;
    }
    if (!CryptAcquireCertificatePrivateKey(ctx, flags, hwnd != NULL ? &hwnd : NULL, &handle,
            &spec, &caller_free)) {
        sw_fail_win(GetLastError());
        goto fail;
    }
    k->has_private = 1;
    k->silent = silent;
    k->caller_free = caller_free ? 1 : 0;
    if (!caller_free)
        k->owner = CertDuplicateCertificateContext(ctx);
    if (spec == CERT_NCRYPT_KEY_SPEC) {
        k->nkey = (NCRYPT_KEY_HANDLE)handle;
        if (!silent && hwnd != NULL)
            NCryptSetProperty(k->nkey, NCRYPT_WINDOW_HANDLE_PROPERTY, (PBYTE)&hwnd,
                sizeof(hwnd), 0);
    } else {
        k->csp = (HCRYPTPROV)handle;
        k->keyspec = spec;
        if (k->type != SW_RSA) {
            scomm_sw_key_release(k);
            k = NULL;
            CertFreeCertificateContext(ctx);
            CertCloseStore(store, 0);
            sw_fail(SW_UNSUPPORTED, 0);
            return NULL;
        }
    }
    CertFreeCertificateContext(ctx);
    CertCloseStore(store, 0);
    return k;
fail:
    scomm_sw_key_release(k);
    CertFreeCertificateContext(ctx);
    CertCloseStore(store, 0);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Store change notification (design D4)                               */
/* ------------------------------------------------------------------ */

static CRITICAL_SECTION sw_watch_lock;
static INIT_ONCE sw_watch_once = INIT_ONCE_STATIC_INIT;
static HCERTSTORE sw_watch_store;
static HANDLE sw_watch_event;

static BOOL CALLBACK sw_watch_init(PINIT_ONCE o, PVOID p, PVOID *c)
{
    (void)o;
    (void)p;
    (void)c;
    InitializeCriticalSection(&sw_watch_lock);
    return TRUE;
}

/*
 * 1 when CurrentUser\<name> may have changed since the last call (always 1
 * on the first call), else 0. Never blocks.
 */
int scomm_sw_store_changed(const wchar_t *name)
{
    int changed = 0;
    InitOnceExecuteOnce(&sw_watch_once, sw_watch_init, NULL, NULL);
    EnterCriticalSection(&sw_watch_lock);
    if (sw_watch_store == NULL) {
        sw_watch_store = sw_open_store(name);
        sw_watch_event = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (sw_watch_store != NULL && sw_watch_event != NULL)
            CertControlStore(sw_watch_store, 0, CERT_STORE_CTRL_NOTIFY_CHANGE, &sw_watch_event);
        changed = 1;
    } else if (sw_watch_event != NULL
        && WaitForSingleObject(sw_watch_event, 0) == WAIT_OBJECT_0) {
        ResetEvent(sw_watch_event);
        CertControlStore(sw_watch_store, 0, CERT_STORE_CTRL_RESYNC, &sw_watch_event);
        changed = 1;
    }
    LeaveCriticalSection(&sw_watch_lock);
    return changed;
}

/* ------------------------------------------------------------------ */
/* Native operations                                                   */
/* ------------------------------------------------------------------ */

static LPCWSTR sw_cng_hash(int mdnid)
{
    switch (mdnid) {
    case NID_sha256:
        return BCRYPT_SHA256_ALGORITHM;
    case NID_sha384:
        return BCRYPT_SHA384_ALGORITHM;
    case NID_sha512:
        return BCRYPT_SHA512_ALGORITHM;
    case NID_sha1:
        return BCRYPT_SHA1_ALGORITHM;
    default:
        return NULL;
    }
}

static ALG_ID sw_capi_hash(int mdnid)
{
    switch (mdnid) {
    case NID_sha256:
        return CALG_SHA_256;
    case NID_sha384:
        return CALG_SHA_384;
    case NID_sha512:
        return CALG_SHA_512;
    default:
        return 0;
    }
}

static void sw_reverse(unsigned char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n / 2; i++) {
        unsigned char t = b[i];
        b[i] = b[n - 1 - i];
        b[n - 1 - i] = t;
    }
}

static DWORD sw_ncrypt_flags(const SW_KEY *k)
{
    return k->silent ? NCRYPT_SILENT_FLAG : 0;
}

#define SW_PAD_PKCS1 1
#define SW_PAD_PSS 2
#define SW_PAD_OAEP 3

/* RSA signature over a digest. */
static int sw_rsa_sign(SW_KEY *k, int mdnid, int pad, int saltlen, const unsigned char *tbs,
    size_t tbslen, unsigned char *sig, size_t *siglen)
{
    DWORD n = 0;
    if (k->nkey != 0) {
        SECURITY_STATUS st;
        LPCWSTR alg = sw_cng_hash(mdnid);
        if (alg == NULL)
            return sw_fail(SW_UNSUPPORTED, 0);
        if (pad == SW_PAD_PSS) {
            BCRYPT_PSS_PADDING_INFO pi = { alg, (ULONG)saltlen };
            st = NCryptSignHash(k->nkey, &pi, (PBYTE)tbs, (DWORD)tbslen, sig, (DWORD)*siglen, &n,
                BCRYPT_PAD_PSS | sw_ncrypt_flags(k));
        } else {
            BCRYPT_PKCS1_PADDING_INFO pi = { alg };
            st = NCryptSignHash(k->nkey, &pi, (PBYTE)tbs, (DWORD)tbslen, sig, (DWORD)*siglen, &n,
                BCRYPT_PAD_PKCS1 | sw_ncrypt_flags(k));
        }
        if (st != ERROR_SUCCESS)
            return sw_fail_win((DWORD)st);
        *siglen = n;
        return 1;
    } else {
        HCRYPTHASH h = 0;
        ALG_ID calg = sw_capi_hash(mdnid);
        BOOL ok;
        if (pad != SW_PAD_PKCS1 || calg == 0)
            return sw_fail(SW_UNSUPPORTED, 0);
        if (!CryptCreateHash(k->csp, calg, 0, 0, &h))
            return sw_fail_win(GetLastError());
        n = (DWORD)*siglen;
        ok = CryptSetHashParam(h, HP_HASHVAL, tbs, 0)
            && CryptSignHashW(h, k->keyspec, NULL, 0, sig, &n);
        if (!ok) {
            DWORD e = GetLastError();
            CryptDestroyHash(h);
            return sw_fail_win(e);
        }
        CryptDestroyHash(h);
        sw_reverse(sig, n); /* CryptoAPI is little-endian */
        *siglen = n;
        return 1;
    }
}

static int sw_rsa_decrypt(SW_KEY *k, int pad, int oaep_md, const unsigned char *label,
    size_t labellen, const unsigned char *in, size_t inlen, unsigned char *out, size_t *outlen)
{
    if (k->nkey != 0) {
        SECURITY_STATUS st;
        DWORD n = 0;
        if (pad == SW_PAD_OAEP) {
            BCRYPT_OAEP_PADDING_INFO pi;
            pi.pszAlgId = sw_cng_hash(oaep_md);
            pi.pbLabel = (PUCHAR)label;
            pi.cbLabel = (ULONG)labellen;
            if (pi.pszAlgId == NULL)
                return sw_fail(SW_UNSUPPORTED, 0);
            st = NCryptDecrypt(k->nkey, (PBYTE)in, (DWORD)inlen, &pi, out, (DWORD)*outlen, &n,
                NCRYPT_PAD_OAEP_FLAG | sw_ncrypt_flags(k));
        } else {
            st = NCryptDecrypt(k->nkey, (PBYTE)in, (DWORD)inlen, NULL, out, (DWORD)*outlen, &n,
                NCRYPT_PAD_PKCS1_FLAG | sw_ncrypt_flags(k));
        }
        if (st != ERROR_SUCCESS)
            return sw_fail_win((DWORD)st);
        *outlen = n;
        return 1;
    } else {
        HCRYPTKEY hk = 0;
        unsigned char *buf;
        DWORD n = (DWORD)inlen;
        DWORD flags = 0;
        if (pad == SW_PAD_OAEP) {
            if (oaep_md != NID_sha1 || labellen != 0)
                return sw_fail(SW_UNSUPPORTED, 0);
            flags = CRYPT_OAEP;
        }
        if (!CryptGetUserKey(k->csp, k->keyspec, &hk))
            return sw_fail_win(GetLastError());
        buf = OPENSSL_malloc(inlen);
        if (buf == NULL) {
            CryptDestroyKey(hk);
            return sw_fail(SW_FAILED, 0);
        }
        memcpy(buf, in, inlen);
        sw_reverse(buf, inlen);
        if (!CryptDecrypt(hk, 0, TRUE, flags, buf, &n)) {
            DWORD e = GetLastError();
            OPENSSL_clear_free(buf, inlen);
            CryptDestroyKey(hk);
            return sw_fail_win(e);
        }
        CryptDestroyKey(hk);
        if (n > *outlen) {
            OPENSSL_clear_free(buf, inlen);
            return sw_fail(SW_FAILED, 0);
        }
        memcpy(out, buf, n);
        OPENSSL_clear_free(buf, inlen);
        *outlen = n;
        return 1;
    }
}

/* ECDSA over a digest, returned as DER ECDSA-Sig-Value. */
static int sw_ecdsa_sign(SW_KEY *k, const unsigned char *tbs, size_t tbslen, unsigned char *sig,
    size_t *siglen)
{
    unsigned char raw[132];
    DWORD n = 0;
    int fl = sw_field_len(k->curve_nid);
    SECURITY_STATUS st;
    ECDSA_SIG *es = NULL;
    BIGNUM *r = NULL, *s = NULL;
    int dlen;
    unsigned char *p = sig;

    if (k->nkey == 0 || fl == 0)
        return sw_fail(SW_UNSUPPORTED, 0);
    st = NCryptSignHash(k->nkey, NULL, (PBYTE)tbs, (DWORD)tbslen, raw, sizeof(raw), &n,
        sw_ncrypt_flags(k));
    if (st != ERROR_SUCCESS)
        return sw_fail_win((DWORD)st);
    if (n != (DWORD)(2 * fl))
        return sw_fail(SW_FAILED, 0);
    r = BN_bin2bn(raw, fl, NULL);
    s = BN_bin2bn(raw + fl, fl, NULL);
    es = ECDSA_SIG_new();
    if (r == NULL || s == NULL || es == NULL || !ECDSA_SIG_set0(es, r, s)) {
        BN_free(r);
        BN_free(s);
        ECDSA_SIG_free(es);
        return sw_fail(SW_FAILED, 0);
    }
    dlen = i2d_ECDSA_SIG(es, NULL);
    if (dlen <= 0 || (size_t)dlen > *siglen) {
        ECDSA_SIG_free(es);
        return sw_fail(SW_FAILED, 0);
    }
    i2d_ECDSA_SIG(es, &p);
    ECDSA_SIG_free(es);
    *siglen = (size_t)dlen;
    return 1;
}

/* Raw ECDH shared secret Z (big-endian, field length) with `peer`. */
static int sw_ecdh_raw(SW_KEY *k, const SW_KEY *peer, unsigned char *z, size_t zlen)
{
    NCRYPT_PROV_HANDLE prov = 0;
    NCRYPT_KEY_HANDLE pk = 0;
    NCRYPT_SECRET_HANDLE sec = 0;
    DWORD cb = 0, n = 0;
    wchar_t alg[64] = { 0 };
    unsigned char blob[sizeof(BCRYPT_ECCKEY_BLOB) + 2 * 66];
    BCRYPT_ECCKEY_BLOB *hdr = (BCRYPT_ECCKEY_BLOB *)blob;
    int fl = sw_field_len(k->curve_nid);
    SECURITY_STATUS st;
    int ok = 0;

    if (k->nkey == 0 || fl == 0 || peer->curve_nid != k->curve_nid
        || peer->publen != (size_t)(1 + 2 * fl) || peer->pub[0] != 0x04 || zlen < (size_t)fl)
        return sw_fail(SW_UNSUPPORTED, 0);
    if (NCryptGetProperty(k->nkey, NCRYPT_ALGORITHM_PROPERTY, (PBYTE)alg, sizeof(alg) - 2, &cb, 0)
            != ERROR_SUCCESS
        || wcsncmp(alg, L"ECDH", 4) != 0)
        return sw_fail(SW_UNSUPPORTED, 0);
    switch (k->curve_nid) {
    case NID_X9_62_prime256v1:
        hdr->dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
        break;
    case NID_secp384r1:
        hdr->dwMagic = BCRYPT_ECDH_PUBLIC_P384_MAGIC;
        break;
    default:
        hdr->dwMagic = BCRYPT_ECDH_PUBLIC_P521_MAGIC;
        break;
    }
    hdr->cbKey = (ULONG)fl;
    memcpy(blob + sizeof(*hdr), peer->pub + 1, 2 * fl);
    cb = 0;
    if (NCryptGetProperty(k->nkey, NCRYPT_PROVIDER_HANDLE_PROPERTY, (PBYTE)&prov, sizeof(prov),
            &cb, 0)
        != ERROR_SUCCESS)
        return sw_fail(SW_FAILED, 0);
    st = NCryptImportKey(prov, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, &pk, blob,
        (DWORD)(sizeof(*hdr) + 2 * fl), 0);
    if (st != ERROR_SUCCESS) {
        sw_fail_win((DWORD)st);
        goto end;
    }
    st = NCryptSecretAgreement(k->nkey, pk, &sec, sw_ncrypt_flags(k));
    if (st != ERROR_SUCCESS) {
        sw_fail_win((DWORD)st);
        goto end;
    }
    st = NCryptDeriveKey(sec, BCRYPT_KDF_RAW_SECRET, NULL, z, (DWORD)fl, &n, 0);
    if (st != ERROR_SUCCESS || n != (DWORD)fl) {
        sw_fail_win((DWORD)st);
        goto end;
    }
    sw_reverse(z, fl); /* BCRYPT_KDF_RAW_SECRET is little-endian */
    ok = 1;
end:
    if (sec != 0)
        NCryptFreeObject(sec);
    if (pk != 0)
        NCryptFreeObject(pk);
    if (prov != 0)
        NCryptFreeObject(prov);
    return ok;
}

/* ------------------------------------------------------------------ */
/* Provider: key manager                                               */
/* ------------------------------------------------------------------ */

#define SW_KEYOBJ_PARAM "scommwin-key"

static void km_free(void *kd)
{
    scomm_sw_key_release((SW_KEY *)kd);
}

static int km_has(const void *kd, int selection)
{
    const SW_KEY *k = kd;
    if (k == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) && !k->has_private)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
        && (k->type == SW_RSA ? k->n == NULL : k->pub == NULL))
        return 0;
    return 1;
}

static int km_match(const void *a, const void *b, int selection)
{
    const SW_KEY *x = a, *y = b;
    if (x == NULL || y == NULL || x->type != y->type)
        return 0;
    if (x->type == SW_EC && (selection & OSSL_KEYMGMT_SELECT_ALL_PARAMETERS)
        && x->curve_nid != y->curve_nid)
        return 0;
    if (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) {
        if (x->type == SW_RSA)
            return x->n != NULL && y->n != NULL && BN_cmp(x->n, y->n) == 0
                && x->e != NULL && y->e != NULL && BN_cmp(x->e, y->e) == 0;
        return x->pub != NULL && y->pub != NULL && x->publen == y->publen
            && memcmp(x->pub, y->pub, x->publen) == 0;
    }
    return 1;
}

/* Public data: an ECDH peer, or a public key to compare with. */
static int km_import_common(SW_KEY *k, int selection, const OSSL_PARAM params[])
{
    const OSSL_PARAM *p;
    (void)selection;
    if (k->has_private)
        return 0;
    /* Software private keys stay in their own provider. */
    if (OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_D) != NULL
        || OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY) != NULL)
        return 0;
    if (k->type == SW_RSA) {
        if ((p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_N)) != NULL
            && !OSSL_PARAM_get_BN(p, &k->n))
            return 0;
        if ((p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_E)) != NULL
            && !OSSL_PARAM_get_BN(p, &k->e))
            return 0;
        if (k->n != NULL)
            k->bits = BN_num_bits(k->n);
        return 1;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME)) != NULL) {
        const char *g = NULL;
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &g))
            return 0;
        k->curve_nid = sw_curve_from_name(g);
        if (k->curve_nid == NID_undef)
            return 0;
        k->bits = sw_field_len(k->curve_nid) == 66 ? 521 : sw_field_len(k->curve_nid) * 8;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL
        || (p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) != NULL) {
        const void *v = NULL;
        size_t len = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &v, &len) || len == 0)
            return 0;
        OPENSSL_free(k->pub);
        k->pub = OPENSSL_memdup(v, len);
        k->publen = k->pub != NULL ? len : 0;
        if (k->pub == NULL)
            return 0;
    }
    return 1;
}

/* OpenSSL calls new() then import(). */
static void *km_new_rsa(void *provctx)
{
    (void)provctx;
    return sw_key_new(SW_RSA);
}

static void *km_new_ec(void *provctx)
{
    (void)provctx;
    return sw_key_new(SW_EC);
}

/* Moves `src`'s fields into `dst` (the object new() returned). */
static void sw_key_adopt(SW_KEY *dst, SW_KEY *src)
{
    dst->type = src->type;
    dst->has_private = src->has_private;
    dst->nkey = src->nkey;
    dst->csp = src->csp;
    dst->keyspec = src->keyspec;
    dst->caller_free = 0; /* src keeps ownership of the handles */
    dst->silent = src->silent;
    dst->bits = src->bits;
    dst->curve_nid = src->curve_nid;
    dst->n = src->n != NULL ? BN_dup(src->n) : NULL;
    dst->e = src->e != NULL ? BN_dup(src->e) : NULL;
    if (src->pub != NULL) {
        dst->pub = OPENSSL_memdup(src->pub, src->publen);
        dst->publen = dst->pub != NULL ? src->publen : 0;
    }
}

/*
 * Import: our key object (from scomm_sw_key_to_evp), which the new object
 * wraps and keeps alive, or public data (an ECDH peer, or a public key to
 * compare with).
 */
static int km_import_any(void *kd, int selection, const OSSL_PARAM params[])
{
    SW_KEY *k = kd;
    const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, SW_KEYOBJ_PARAM);
    if (k == NULL)
        return 0;
    if (p != NULL) {
        SW_KEY *src = NULL;
        size_t len = 0;
        const void *v = NULL;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &v, &len) || len != sizeof(SW_KEY *))
            return 0;
        memcpy(&src, v, sizeof(src));
        if (src == NULL || src->type != k->type)
            return 0;
        if (k->src != NULL || k->has_private)
            return 0;
        sw_key_adopt(k, src);
        /* The source owns the native handle; keep it alive. */
        sw_key_up(src);
        k->src = src;
        return 1;
    }
    return km_import_common(k, selection, params);
}

static void *km_dup(const void *from, int selection)
{
    const SW_KEY *f = from;
    SW_KEY *k;
    if (f == NULL)
        return NULL;
    k = sw_key_new(f->type);
    if (k == NULL)
        return NULL;
    /* Parameters and the public key only: a private key is never copied. */
    k->curve_nid = f->curve_nid;
    k->bits = f->bits;
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        k->n = f->n != NULL ? BN_dup(f->n) : NULL;
        k->e = f->e != NULL ? BN_dup(f->e) : NULL;
        if (f->pub != NULL) {
            k->pub = OPENSSL_memdup(f->pub, f->publen);
            k->publen = k->pub != NULL ? f->publen : 0;
        }
    }
    return k;
}

static const OSSL_PARAM km_rsa_types[] = {
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
    OSSL_PARAM_octet_string(SW_KEYOBJ_PARAM, NULL, 0),
    OSSL_PARAM_END,
};

static const OSSL_PARAM km_ec_types[] = {
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(SW_KEYOBJ_PARAM, NULL, 0),
    OSSL_PARAM_END,
};

static const OSSL_PARAM *km_rsa_import_types(int selection)
{
    (void)selection;
    return km_rsa_types;
}

static const OSSL_PARAM *km_ec_import_types(int selection)
{
    (void)selection;
    return km_ec_types;
}

static int km_export(void *kd, int selection, OSSL_CALLBACK *cb, void *cbarg)
{
    SW_KEY *k = kd;
    OSSL_PARAM_BLD *bld;
    OSSL_PARAM *params = NULL;
    int ok = 0;
    if (k == NULL)
        return 0;
    /*
     * A private key never leaves this provider, not even as its public half:
     * OpenSSL would then run the operation in another provider on a key
     * that has no private part. Refusing makes it use ours.
     */
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) && k->has_private)
        return 0;
    bld = OSSL_PARAM_BLD_new();
    if (bld == NULL)
        return 0;
    if (k->type == SW_RSA) {
        if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) && k->n != NULL
            && (!OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, k->n)
                || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, k->e)))
            goto end;
    } else {
        if (!OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                OBJ_nid2sn(k->curve_nid), 0))
            goto end;
        if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) && k->pub != NULL
            && !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, k->pub,
                k->publen))
            goto end;
    }
    /* Private parts are never exported. */
    params = OSSL_PARAM_BLD_to_param(bld);
    if (params == NULL)
        goto end;
    ok = cb(params, cbarg);
end:
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    return ok;
}

static const OSSL_PARAM km_rsa_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_DEFAULT_DIGEST, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
    OSSL_PARAM_END,
};

static const OSSL_PARAM km_ec_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_DEFAULT_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_END,
};

static const OSSL_PARAM *km_rsa_gettable_params(void *provctx)
{
    (void)provctx;
    return km_rsa_gettable;
}

static const OSSL_PARAM *km_ec_gettable_params(void *provctx)
{
    (void)provctx;
    return km_ec_gettable;
}

static int km_get_params(void *kd, OSSL_PARAM params[])
{
    SW_KEY *k = kd;
    OSSL_PARAM *p;
    int fl;
    if (k == NULL)
        return 0;
    fl = k->type == SW_EC ? sw_field_len(k->curve_nid) : 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS)) != NULL
        && !OSSL_PARAM_set_int(p, k->bits))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS)) != NULL
        && !OSSL_PARAM_set_int(p, k->type == SW_RSA ? BN_security_bits(k->bits, -1) : k->bits / 2))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE)) != NULL
        && !OSSL_PARAM_set_int(p, k->type == SW_RSA ? (k->bits + 7) / 8 : 2 * fl + 9))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_DEFAULT_DIGEST)) != NULL
        && !OSSL_PARAM_set_utf8_string(p, fl == 48 ? "SHA384" : fl == 66 ? "SHA512" : "SHA256"))
        return 0;
    if (k->type == SW_RSA) {
        if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_RSA_N)) != NULL
            && (k->n == NULL || !OSSL_PARAM_set_BN(p, k->n)))
            return 0;
        if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_RSA_E)) != NULL
            && (k->e == NULL || !OSSL_PARAM_set_BN(p, k->e)))
            return 0;
    } else {
        if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_GROUP_NAME)) != NULL
            && !OSSL_PARAM_set_utf8_string(p, OBJ_nid2sn(k->curve_nid)))
            return 0;
        if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) != NULL
            && (k->pub == NULL || !OSSL_PARAM_set_octet_string(p, k->pub, k->publen)))
            return 0;
        if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL
            && (k->pub == NULL || !OSSL_PARAM_set_octet_string(p, k->pub, k->publen)))
            return 0;
    }
    return 1;
}

static const OSSL_PARAM km_ec_settable[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_END,
};

static const OSSL_PARAM *km_ec_settable_params(void *provctx)
{
    (void)provctx;
    return km_ec_settable;
}

/* EVP_PKEY_set1_encoded_public_key on a peer copied from our key. */
static int km_ec_set_params(void *kd, const OSSL_PARAM params[])
{
    SW_KEY *k = kd;
    const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    const void *v = NULL;
    size_t len = 0;
    if (k == NULL)
        return 0;
    if (p == NULL)
        return 1;
    if (k->has_private || !OSSL_PARAM_get_octet_string_ptr(p, &v, &len) || len == 0)
        return 0;
    OPENSSL_free(k->pub);
    k->pub = OPENSSL_memdup(v, len);
    k->publen = k->pub != NULL ? len : 0;
    return k->pub != NULL;
}

static const char *km_ec_query_operation_name(int op)
{
    switch (op) {
    case OSSL_OP_SIGNATURE:
        return "ECDSA";
    case OSSL_OP_KEYEXCH:
        return "ECDH";
    default:
        return NULL;
    }
}

static const OSSL_DISPATCH sw_rsa_keymgmt[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))km_new_rsa },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))km_free },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))km_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))km_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))km_import_any },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))km_rsa_import_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))km_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))km_rsa_import_types },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))km_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))km_rsa_gettable_params },
    { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))km_dup },
    OSSL_DISPATCH_END,
};

static const OSSL_DISPATCH sw_ec_keymgmt[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))km_new_ec },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))km_free },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))km_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))km_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))km_import_any },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))km_ec_import_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))km_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))km_ec_import_types },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))km_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))km_ec_gettable_params },
    { OSSL_FUNC_KEYMGMT_SET_PARAMS, (void (*)(void))km_ec_set_params },
    { OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS, (void (*)(void))km_ec_settable_params },
    { OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, (void (*)(void))km_ec_query_operation_name },
    { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))km_dup },
    OSSL_DISPATCH_END,
};

/* ------------------------------------------------------------------ */
/* Provider: signature                                                 */
/* ------------------------------------------------------------------ */

typedef struct {
    SW_KEY *key;
    int mdnid;
    EVP_MD *md;
    EVP_MD_CTX *mdctx;
    int pad;
    int saltlen; /* -1 digest length, -2 maximum */
} SW_SIG;

static void *sig_newctx(void *provctx, const char *propq)
{
    SW_SIG *c = OPENSSL_zalloc(sizeof(*c));
    (void)provctx;
    (void)propq;
    if (c != NULL) {
        c->pad = SW_PAD_PKCS1;
        c->saltlen = -1;
    }
    return c;
}

static void sig_freectx(void *vc)
{
    SW_SIG *c = vc;
    if (c == NULL)
        return;
    scomm_sw_key_release(c->key);
    EVP_MD_free(c->md);
    EVP_MD_CTX_free(c->mdctx);
    OPENSSL_free(c);
}

static void *sig_dupctx(void *vc)
{
    SW_SIG *c = vc, *d = OPENSSL_memdup(c, sizeof(*c));
    if (d == NULL)
        return NULL;
    d->mdctx = NULL;
    sw_key_up(d->key);
    if (d->md != NULL && !EVP_MD_up_ref(d->md))
        d->md = NULL;
    if (c->mdctx != NULL) {
        d->mdctx = EVP_MD_CTX_new();
        if (d->mdctx == NULL || !EVP_MD_CTX_copy_ex(d->mdctx, c->mdctx)) {
            sig_freectx(d);
            return NULL;
        }
    }
    return d;
}

static int sig_set_md(SW_SIG *c, const char *name)
{
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
    if (md == NULL)
        return 0;
    EVP_MD_free(c->md);
    c->md = md;
    c->mdnid = EVP_MD_get_type(md);
    return 1;
}

static int sig_set_ctx_params(void *vc, const OSSL_PARAM params[])
{
    SW_SIG *c = vc;
    const OSSL_PARAM *p;
    if (c == NULL)
        return 0;
    if (params == NULL)
        return 1;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST)) != NULL) {
        const char *name = NULL;
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &name) || !sig_set_md(c, name))
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PAD_MODE)) != NULL) {
        int mode = 0;
        const char *s = NULL;
        if (p->data_type == OSSL_PARAM_UTF8_STRING && OSSL_PARAM_get_utf8_string_ptr(p, &s))
            mode = strcmp(s, OSSL_PKEY_RSA_PAD_MODE_PSS) == 0 ? RSA_PKCS1_PSS_PADDING
                : strcmp(s, OSSL_PKEY_RSA_PAD_MODE_PKCSV15) == 0 ? RSA_PKCS1_PADDING : -1;
        else if (!OSSL_PARAM_get_int(p, &mode))
            return 0;
        if (mode == RSA_PKCS1_PSS_PADDING)
            c->pad = SW_PAD_PSS;
        else if (mode == RSA_PKCS1_PADDING)
            c->pad = SW_PAD_PKCS1;
        else
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PSS_SALTLEN)) != NULL) {
        const char *s = NULL;
        int len = 0;
        if (p->data_type == OSSL_PARAM_UTF8_STRING && OSSL_PARAM_get_utf8_string_ptr(p, &s)) {
            if (strcmp(s, OSSL_PKEY_RSA_PSS_SALT_LEN_DIGEST) == 0)
                c->saltlen = -1;
            else if (strcmp(s, OSSL_PKEY_RSA_PSS_SALT_LEN_MAX) == 0
                || strcmp(s, OSSL_PKEY_RSA_PSS_SALT_LEN_AUTO) == 0)
                c->saltlen = -2;
            else
                c->saltlen = atoi(s);
        } else if (OSSL_PARAM_get_int(p, &len)) {
            c->saltlen = len;
        } else {
            return 0;
        }
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_MGF1_DIGEST)) != NULL) {
        const char *name = NULL;
        EVP_MD *mgf;
        int same;
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &name))
            return 0;
        /* CNG uses the signature digest for MGF1. */
        mgf = EVP_MD_fetch(NULL, name, NULL);
        same = mgf != NULL && (c->md == NULL || EVP_MD_get_type(mgf) == c->mdnid);
        EVP_MD_free(mgf);
        if (!same)
            return 0;
    }
    return 1;
}

static const OSSL_PARAM sig_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_PAD_MODE, NULL),
    OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, NULL),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_MGF1_DIGEST, NULL, 0),
    OSSL_PARAM_END,
};

static const OSSL_PARAM *sig_settable_ctx_params(void *vc, void *provctx)
{
    (void)vc;
    (void)provctx;
    return sig_settable;
}

static int sig_get_ctx_params(void *vc, OSSL_PARAM params[])
{
    SW_SIG *c = vc;
    OSSL_PARAM *p;
    if (c == NULL)
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_DIGEST)) != NULL
        && !OSSL_PARAM_set_utf8_string(p, c->md != NULL ? EVP_MD_get0_name(c->md) : ""))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_PAD_MODE)) != NULL) {
        int mode = c->pad == SW_PAD_PSS ? RSA_PKCS1_PSS_PADDING : RSA_PKCS1_PADDING;
        if (p->data_type == OSSL_PARAM_UTF8_STRING) {
            if (!OSSL_PARAM_set_utf8_string(p, c->pad == SW_PAD_PSS ? OSSL_PKEY_RSA_PAD_MODE_PSS
                                                                   : OSSL_PKEY_RSA_PAD_MODE_PKCSV15))
                return 0;
        } else if (!OSSL_PARAM_set_int(p, mode)) {
            return 0;
        }
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_PSS_SALTLEN)) != NULL
        && p->data_type != OSSL_PARAM_UTF8_STRING && !OSSL_PARAM_set_int(p, c->saltlen))
        return 0;
    return 1;
}

static const OSSL_PARAM sig_gettable[] = {
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_PAD_MODE, NULL),
    OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, NULL),
    OSSL_PARAM_END,
};

static const OSSL_PARAM *sig_gettable_ctx_params(void *vc, void *provctx)
{
    (void)vc;
    (void)provctx;
    return sig_gettable;
}

static int sig_init(void *vc, void *provkey, const OSSL_PARAM params[])
{
    SW_SIG *c = vc;
    SW_KEY *k = provkey;
    if (c == NULL || k == NULL || !k->has_private)
        return 0;
    sw_key_up(k);
    scomm_sw_key_release(c->key);
    c->key = k;
    return sig_set_ctx_params(c, params);
}

static size_t sig_max(const SW_SIG *c)
{
    if (c->key->type == SW_RSA)
        return (size_t)(c->key->bits + 7) / 8;
    return (size_t)(2 * sw_field_len(c->key->curve_nid) + 9);
}

static int sig_mdnid_for(SW_SIG *c, size_t tbslen)
{
    if (c->md != NULL)
        return c->mdnid;
    return tbslen == 32 ? NID_sha256 : tbslen == 48 ? NID_sha384 : tbslen == 64 ? NID_sha512 : 0;
}

static int sig_sign(void *vc, unsigned char *sig, size_t *siglen, size_t sigsize,
    const unsigned char *tbs, size_t tbslen)
{
    SW_SIG *c = vc;
    size_t max;
    int mdnid, salt;
    if (c == NULL || c->key == NULL)
        return 0;
    max = sig_max(c);
    if (sig == NULL) {
        *siglen = max;
        return 1;
    }
    if (sigsize < max)
        return 0;
    *siglen = sigsize;
    if (c->key->type == SW_EC)
        return sw_ecdsa_sign(c->key, tbs, tbslen, sig, siglen);
    mdnid = sig_mdnid_for(c, tbslen);
    if (mdnid == NID_sha1 || mdnid == 0)
        return sw_fail(SW_UNSUPPORTED, 0); /* no SHA-1 for new signatures */
    salt = c->saltlen == -1 ? (int)tbslen
        : c->saltlen == -2 ? (int)max - (int)tbslen - 2 : c->saltlen;
    return sw_rsa_sign(c->key, mdnid, c->pad, salt, tbs, tbslen, sig, siglen);
}

static int sig_digest_sign_init(void *vc, const char *mdname, void *provkey,
    const OSSL_PARAM params[])
{
    SW_SIG *c = vc;
    if (!sig_init(vc, provkey, params))
        return 0;
    if (mdname != NULL && mdname[0] != '\0' && !sig_set_md(c, mdname))
        return 0;
    if (c->md == NULL && !sig_set_md(c, "SHA256"))
        return 0;
    EVP_MD_CTX_free(c->mdctx);
    c->mdctx = EVP_MD_CTX_new();
    return c->mdctx != NULL && EVP_DigestInit_ex2(c->mdctx, c->md, NULL);
}

static int sig_digest_sign_update(void *vc, const unsigned char *data, size_t len)
{
    SW_SIG *c = vc;
    return c != NULL && c->mdctx != NULL && EVP_DigestUpdate(c->mdctx, data, len);
}

static int sig_digest_sign_final(void *vc, unsigned char *sig, size_t *siglen, size_t sigsize)
{
    SW_SIG *c = vc;
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    if (c == NULL || c->mdctx == NULL)
        return 0;
    if (sig == NULL) {
        *siglen = sig_max(c);
        return 1;
    }
    if (!EVP_DigestFinal_ex(c->mdctx, md, &mdlen))
        return 0;
    return sig_sign(c, sig, siglen, sigsize, md, mdlen);
}

static const OSSL_DISPATCH sw_signature[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))sig_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))sig_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))sig_dupctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))sig_init },
    { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))sig_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void (*)(void))sig_digest_sign_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (void (*)(void))sig_digest_sign_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (void (*)(void))sig_digest_sign_final },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))sig_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void (*)(void))sig_settable_ctx_params },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))sig_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void (*)(void))sig_gettable_ctx_params },
    OSSL_DISPATCH_END,
};

/* ------------------------------------------------------------------ */
/* Provider: RSA decryption                                            */
/* ------------------------------------------------------------------ */

typedef struct {
    SW_KEY *key;
    int pad;
    int oaep_md;
    int mgf1_md;
    unsigned char *label;
    size_t labellen;
} SW_ASYM;

static void *asym_newctx(void *provctx)
{
    SW_ASYM *c = OPENSSL_zalloc(sizeof(*c));
    (void)provctx;
    if (c != NULL) {
        c->pad = SW_PAD_PKCS1;
        c->oaep_md = NID_sha1;
        c->mgf1_md = 0;
    }
    return c;
}

static void asym_freectx(void *vc)
{
    SW_ASYM *c = vc;
    if (c == NULL)
        return;
    scomm_sw_key_release(c->key);
    OPENSSL_free(c->label);
    OPENSSL_free(c);
}

static void *asym_dupctx(void *vc)
{
    SW_ASYM *c = vc, *d = OPENSSL_memdup(c, sizeof(*c));
    if (d == NULL)
        return NULL;
    sw_key_up(d->key);
    d->label = c->label != NULL ? OPENSSL_memdup(c->label, c->labellen) : NULL;
    return d;
}

static int sw_md_nid(const char *name)
{
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
    int nid = md != NULL ? EVP_MD_get_type(md) : 0;
    EVP_MD_free(md);
    return nid;
}

static int asym_set_ctx_params(void *vc, const OSSL_PARAM params[])
{
    SW_ASYM *c = vc;
    const OSSL_PARAM *p;
    if (c == NULL)
        return 0;
    if (params == NULL)
        return 1;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_PAD_MODE)) != NULL) {
        int mode = 0;
        const char *s = NULL;
        if (p->data_type == OSSL_PARAM_UTF8_STRING && OSSL_PARAM_get_utf8_string_ptr(p, &s))
            mode = strcmp(s, OSSL_PKEY_RSA_PAD_MODE_OAEP) == 0 ? RSA_PKCS1_OAEP_PADDING
                : strcmp(s, OSSL_PKEY_RSA_PAD_MODE_PKCSV15) == 0 ? RSA_PKCS1_PADDING : -1;
        else if (!OSSL_PARAM_get_int(p, &mode))
            return 0;
        if (mode == RSA_PKCS1_OAEP_PADDING)
            c->pad = SW_PAD_OAEP;
        else if (mode == RSA_PKCS1_PADDING)
            c->pad = SW_PAD_PKCS1;
        else
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST)) != NULL) {
        const char *name = NULL;
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &name) || (c->oaep_md = sw_md_nid(name)) == 0)
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST)) != NULL) {
        const char *name = NULL;
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &name) || (c->mgf1_md = sw_md_nid(name)) == 0)
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL)) != NULL) {
        const void *v = NULL;
        size_t len = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &v, &len))
            return 0;
        OPENSSL_free(c->label);
        c->label = len > 0 ? OPENSSL_memdup(v, len) : NULL;
        c->labellen = c->label != NULL ? len : 0;
    }
    /* Implicit rejection and TLS parameters do not apply; ignored. */
    return 1;
}

static const OSSL_PARAM asym_settable[] = {
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, NULL, 0),
    OSSL_PARAM_int(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, NULL),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL, NULL, 0),
    OSSL_PARAM_uint(OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION, NULL),
    OSSL_PARAM_END,
};

static const OSSL_PARAM *asym_settable_ctx_params(void *vc, void *provctx)
{
    (void)vc;
    (void)provctx;
    return asym_settable;
}

static int asym_get_ctx_params(void *vc, OSSL_PARAM params[])
{
    SW_ASYM *c = vc;
    OSSL_PARAM *p;
    if (c == NULL)
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_ASYM_CIPHER_PARAM_PAD_MODE)) != NULL) {
        int mode = c->pad == SW_PAD_OAEP ? RSA_PKCS1_OAEP_PADDING : RSA_PKCS1_PADDING;
        if (p->data_type == OSSL_PARAM_UTF8_STRING) {
            if (!OSSL_PARAM_set_utf8_string(p, c->pad == SW_PAD_OAEP
                        ? OSSL_PKEY_RSA_PAD_MODE_OAEP
                        : OSSL_PKEY_RSA_PAD_MODE_PKCSV15))
                return 0;
        } else if (!OSSL_PARAM_set_int(p, mode)) {
            return 0;
        }
    }
    if ((p = OSSL_PARAM_locate(params, OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST)) != NULL
        && !OSSL_PARAM_set_utf8_string(p, OBJ_nid2sn(c->oaep_md)))
        return 0;
    return 1;
}

static const OSSL_PARAM asym_gettable[] = {
    OSSL_PARAM_int(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, NULL),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, NULL, 0),
    OSSL_PARAM_END,
};

static const OSSL_PARAM *asym_gettable_ctx_params(void *vc, void *provctx)
{
    (void)vc;
    (void)provctx;
    return asym_gettable;
}

static int asym_decrypt_init(void *vc, void *provkey, const OSSL_PARAM params[])
{
    SW_ASYM *c = vc;
    SW_KEY *k = provkey;
    if (c == NULL || k == NULL || !k->has_private || k->type != SW_RSA)
        return 0;
    sw_key_up(k);
    scomm_sw_key_release(c->key);
    c->key = k;
    return asym_set_ctx_params(c, params);
}

static int asym_decrypt(void *vc, unsigned char *out, size_t *outlen, size_t outsize,
    const unsigned char *in, size_t inlen)
{
    SW_ASYM *c = vc;
    size_t max;
    if (c == NULL || c->key == NULL)
        return 0;
    max = (size_t)(c->key->bits + 7) / 8;
    if (out == NULL) {
        *outlen = max;
        return 1;
    }
    if (c->pad == SW_PAD_OAEP && c->mgf1_md != 0 && c->mgf1_md != c->oaep_md)
        return sw_fail(SW_UNSUPPORTED, 0); /* CNG uses one digest for both */
    *outlen = outsize;
    return sw_rsa_decrypt(c->key, c->pad, c->oaep_md, c->label, c->labellen, in, inlen, out,
        outlen);
}

static const OSSL_DISPATCH sw_asym_cipher[] = {
    { OSSL_FUNC_ASYM_CIPHER_NEWCTX, (void (*)(void))asym_newctx },
    { OSSL_FUNC_ASYM_CIPHER_FREECTX, (void (*)(void))asym_freectx },
    { OSSL_FUNC_ASYM_CIPHER_DUPCTX, (void (*)(void))asym_dupctx },
    { OSSL_FUNC_ASYM_CIPHER_DECRYPT_INIT, (void (*)(void))asym_decrypt_init },
    { OSSL_FUNC_ASYM_CIPHER_DECRYPT, (void (*)(void))asym_decrypt },
    { OSSL_FUNC_ASYM_CIPHER_SET_CTX_PARAMS, (void (*)(void))asym_set_ctx_params },
    { OSSL_FUNC_ASYM_CIPHER_SETTABLE_CTX_PARAMS, (void (*)(void))asym_settable_ctx_params },
    { OSSL_FUNC_ASYM_CIPHER_GET_CTX_PARAMS, (void (*)(void))asym_get_ctx_params },
    { OSSL_FUNC_ASYM_CIPHER_GETTABLE_CTX_PARAMS, (void (*)(void))asym_gettable_ctx_params },
    OSSL_DISPATCH_END,
};

/* ------------------------------------------------------------------ */
/* Provider: ECDH                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    SW_KEY *key;
    SW_KEY *peer;
    int x963;
    char kdf_md[32];
    size_t kdf_outlen;
    unsigned char *ukm;
    size_t ukmlen;
} SW_KEX;

static void *kex_newctx(void *provctx)
{
    (void)provctx;
    return OPENSSL_zalloc(sizeof(SW_KEX));
}

static void kex_freectx(void *vc)
{
    SW_KEX *c = vc;
    if (c == NULL)
        return;
    scomm_sw_key_release(c->key);
    scomm_sw_key_release(c->peer);
    OPENSSL_free(c->ukm);
    OPENSSL_free(c);
}

static void *kex_dupctx(void *vc)
{
    SW_KEX *c = vc, *d = OPENSSL_memdup(c, sizeof(*c));
    if (d == NULL)
        return NULL;
    sw_key_up(d->key);
    sw_key_up(d->peer);
    d->ukm = c->ukm != NULL ? OPENSSL_memdup(c->ukm, c->ukmlen) : NULL;
    return d;
}

static int kex_set_ctx_params(void *vc, const OSSL_PARAM params[])
{
    SW_KEX *c = vc;
    const OSSL_PARAM *p;
    if (c == NULL)
        return 0;
    if (params == NULL)
        return 1;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_EXCHANGE_PARAM_KDF_TYPE)) != NULL) {
        const char *s = NULL;
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &s))
            return 0;
        if (s[0] == '\0')
            c->x963 = 0;
        else if (OPENSSL_strcasecmp(s, OSSL_KDF_NAME_X963KDF) == 0)
            c->x963 = 1;
        else
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_EXCHANGE_PARAM_KDF_DIGEST)) != NULL) {
        const char *s = NULL;
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &s) || strlen(s) >= sizeof(c->kdf_md))
            return 0;
        memcpy(c->kdf_md, s, strlen(s) + 1);
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_EXCHANGE_PARAM_KDF_OUTLEN)) != NULL
        && !OSSL_PARAM_get_size_t(p, &c->kdf_outlen))
        return 0;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_EXCHANGE_PARAM_KDF_UKM)) != NULL) {
        const void *v = NULL;
        size_t len = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &v, &len))
            return 0;
        OPENSSL_free(c->ukm);
        c->ukm = len > 0 ? OPENSSL_memdup(v, len) : NULL;
        c->ukmlen = c->ukm != NULL ? len : 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE)) != NULL) {
        int mode = 0;
        /* NIST curves have cofactor 1: both modes give the same secret. */
        if (!OSSL_PARAM_get_int(p, &mode))
            return 0;
    }
    return 1;
}

static const OSSL_PARAM kex_settable[] = {
    OSSL_PARAM_int(OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE, NULL),
    OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_TYPE, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_DIGEST, NULL, 0),
    OSSL_PARAM_size_t(OSSL_EXCHANGE_PARAM_KDF_OUTLEN, NULL),
    OSSL_PARAM_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM, NULL, 0),
    OSSL_PARAM_END,
};

static const OSSL_PARAM *kex_settable_ctx_params(void *vc, void *provctx)
{
    (void)vc;
    (void)provctx;
    return kex_settable;
}

static int kex_get_ctx_params(void *vc, OSSL_PARAM params[])
{
    SW_KEX *c = vc;
    OSSL_PARAM *p;
    if (c == NULL)
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_EXCHANGE_PARAM_KDF_TYPE)) != NULL
        && !OSSL_PARAM_set_utf8_string(p, c->x963 ? OSSL_KDF_NAME_X963KDF : ""))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_EXCHANGE_PARAM_KDF_DIGEST)) != NULL
        && !OSSL_PARAM_set_utf8_string(p, c->kdf_md))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_EXCHANGE_PARAM_KDF_OUTLEN)) != NULL
        && !OSSL_PARAM_set_size_t(p, c->kdf_outlen))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE)) != NULL
        && !OSSL_PARAM_set_int(p, 0))
        return 0;
    return 1;
}

static const OSSL_PARAM kex_gettable[] = {
    OSSL_PARAM_int(OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE, NULL),
    OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_TYPE, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_DIGEST, NULL, 0),
    OSSL_PARAM_size_t(OSSL_EXCHANGE_PARAM_KDF_OUTLEN, NULL),
    OSSL_PARAM_END,
};

static const OSSL_PARAM *kex_gettable_ctx_params(void *vc, void *provctx)
{
    (void)vc;
    (void)provctx;
    return kex_gettable;
}

static int kex_init(void *vc, void *provkey, const OSSL_PARAM params[])
{
    SW_KEX *c = vc;
    SW_KEY *k = provkey;
    if (c == NULL || k == NULL || !k->has_private || k->type != SW_EC)
        return 0;
    sw_key_up(k);
    scomm_sw_key_release(c->key);
    c->key = k;
    return kex_set_ctx_params(c, params);
}

static int kex_set_peer(void *vc, void *provkey)
{
    SW_KEX *c = vc;
    SW_KEY *k = provkey;
    if (c == NULL || k == NULL || k->type != SW_EC || k->pub == NULL)
        return 0;
    sw_key_up(k);
    scomm_sw_key_release(c->peer);
    c->peer = k;
    return 1;
}

static int kex_derive(void *vc, unsigned char *secret, size_t *secretlen, size_t outlen)
{
    SW_KEX *c = vc;
    unsigned char z[66];
    int fl;
    int ok = 0;
    if (c == NULL || c->key == NULL || c->peer == NULL)
        return 0;
    fl = sw_field_len(c->key->curve_nid);
    if (secret == NULL) {
        *secretlen = c->x963 ? c->kdf_outlen : (size_t)fl;
        return 1;
    }
    if (!sw_ecdh_raw(c->key, c->peer, z, sizeof(z)))
        return 0;
    if (!c->x963) {
        if (outlen < (size_t)fl)
            goto end;
        memcpy(secret, z, fl);
        *secretlen = (size_t)fl;
        ok = 1;
    } else {
        EVP_KDF *kdf = EVP_KDF_fetch(NULL, OSSL_KDF_NAME_X963KDF, NULL);
        EVP_KDF_CTX *kctx = kdf != NULL ? EVP_KDF_CTX_new(kdf) : NULL;
        OSSL_PARAM kp[4], *q = kp;
        EVP_KDF_free(kdf);
        if (kctx == NULL || outlen < c->kdf_outlen)
            goto kdf_end;
        *q++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, c->kdf_md, 0);
        *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, z, (size_t)fl);
        if (c->ukm != NULL)
            *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, c->ukm, c->ukmlen);
        *q = OSSL_PARAM_construct_end();
        if (EVP_KDF_derive(kctx, secret, c->kdf_outlen, kp) > 0) {
            *secretlen = c->kdf_outlen;
            ok = 1;
        }
    kdf_end:
        EVP_KDF_CTX_free(kctx);
    }
end:
    OPENSSL_cleanse(z, sizeof(z));
    return ok;
}

static const OSSL_DISPATCH sw_keyexch[] = {
    { OSSL_FUNC_KEYEXCH_NEWCTX, (void (*)(void))kex_newctx },
    { OSSL_FUNC_KEYEXCH_FREECTX, (void (*)(void))kex_freectx },
    { OSSL_FUNC_KEYEXCH_DUPCTX, (void (*)(void))kex_dupctx },
    { OSSL_FUNC_KEYEXCH_INIT, (void (*)(void))kex_init },
    { OSSL_FUNC_KEYEXCH_SET_PEER, (void (*)(void))kex_set_peer },
    { OSSL_FUNC_KEYEXCH_DERIVE, (void (*)(void))kex_derive },
    { OSSL_FUNC_KEYEXCH_SET_CTX_PARAMS, (void (*)(void))kex_set_ctx_params },
    { OSSL_FUNC_KEYEXCH_SETTABLE_CTX_PARAMS, (void (*)(void))kex_settable_ctx_params },
    { OSSL_FUNC_KEYEXCH_GET_CTX_PARAMS, (void (*)(void))kex_get_ctx_params },
    { OSSL_FUNC_KEYEXCH_GETTABLE_CTX_PARAMS, (void (*)(void))kex_gettable_ctx_params },
    OSSL_DISPATCH_END,
};

/* ------------------------------------------------------------------ */
/* Provider entry                                                      */
/* ------------------------------------------------------------------ */

#define SW_PROPS "provider=scommwin"

static const OSSL_ALGORITHM sw_keymgmts[] = {
    { "RSA:rsaEncryption:1.2.840.113549.1.1.1", SW_PROPS, sw_rsa_keymgmt, NULL },
    { "EC:id-ecPublicKey:1.2.840.10045.2.1", SW_PROPS, sw_ec_keymgmt, NULL },
    { NULL, NULL, NULL, NULL },
};

static const OSSL_ALGORITHM sw_signatures[] = {
    { "RSA:rsaEncryption:1.2.840.113549.1.1.1", SW_PROPS, sw_signature, NULL },
    { "ECDSA", SW_PROPS, sw_signature, NULL },
    { NULL, NULL, NULL, NULL },
};

static const OSSL_ALGORITHM sw_asym_ciphers[] = {
    { "RSA:rsaEncryption:1.2.840.113549.1.1.1", SW_PROPS, sw_asym_cipher, NULL },
    { NULL, NULL, NULL, NULL },
};

static const OSSL_ALGORITHM sw_keyexchs[] = {
    { "ECDH", SW_PROPS, sw_keyexch, NULL },
    { NULL, NULL, NULL, NULL },
};

static const OSSL_ALGORITHM *sw_query(void *provctx, int op, int *no_cache)
{
    (void)provctx;
    *no_cache = 0;
    switch (op) {
    case OSSL_OP_KEYMGMT:
        return sw_keymgmts;
    case OSSL_OP_SIGNATURE:
        return sw_signatures;
    case OSSL_OP_ASYM_CIPHER:
        return sw_asym_ciphers;
    case OSSL_OP_KEYEXCH:
        return sw_keyexchs;
    default:
        return NULL;
    }
}

static void sw_teardown(void *provctx)
{
    (void)provctx;
}

static const OSSL_DISPATCH sw_provider_dispatch[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))sw_query },
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))sw_teardown },
    OSSL_DISPATCH_END,
};

static int sw_provider_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
    const OSSL_DISPATCH **out, void **provctx)
{
    (void)handle;
    (void)in;
    *out = sw_provider_dispatch;
    *provctx = (void *)1;
    return 1;
}

static INIT_ONCE sw_prov_once = INIT_ONCE_STATIC_INIT;
static int sw_prov_ready;

static BOOL CALLBACK sw_prov_load(PINIT_ONCE o, PVOID p, PVOID *c)
{
    (void)o;
    (void)p;
    (void)c;
    /*
     * The default provider stays loaded and preferred for every implicit
     * fetch, so other keys never land on this provider: only keys created
     * with "provider=scommwin" use it.
     */
    /*
     * The preference is set before the provider is loaded, so a fetch on
     * another thread never sees it without the preference.
     */
    if (EVP_set_default_properties(NULL, "?provider=default")
        && OSSL_PROVIDER_try_load(NULL, "default", 1) != NULL
        && OSSL_PROVIDER_add_builtin(NULL, "scommwin", sw_provider_init)
        && OSSL_PROVIDER_try_load(NULL, "scommwin", 1) != NULL)
        sw_prov_ready = 1;
    return TRUE;
}

int scomm_sw_provider_ready(void)
{
    InitOnceExecuteOnce(&sw_prov_once, sw_prov_load, NULL, NULL);
    return sw_prov_ready;
}

/* An EVP_PKEY backed by `k` (one more reference is taken). */
EVP_PKEY *scomm_sw_key_to_evp(SW_KEY *k)
{
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];

    if (k == NULL || !scomm_sw_provider_ready())
        return NULL;
    ctx = EVP_PKEY_CTX_new_from_name(NULL, k->type == SW_RSA ? "RSA" : "EC", SW_PROPS);
    if (ctx == NULL)
        return NULL;
    params[0] = OSSL_PARAM_construct_octet_string(SW_KEYOBJ_PARAM, &k, sizeof(k));
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata_init(ctx) <= 0
        || EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

#endif /* _WIN32 */
