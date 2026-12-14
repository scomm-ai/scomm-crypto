/*
 * Windows backend for operating-system keys (secMail0 openspec
 * `add-windows-certificate-store-keys`, design D1, D4, D5).
 *
 * - Read-only listing of a CurrentUser certificate store.
 * - Acquiring a certificate's private key (CNG first, CryptoAPI fallback),
 *   silently or with a prompt owned by the app window.
 * - The private-key operations behind the "scommwin" OpenSSL provider
 *   (oskeys_core.c): NCrypt, or CryptoAPI for legacy CSP keys.
 *
 * Never: key export, serialization of private keys, writes to any store.
 * Native handles stay in this file.
 */
#ifdef _WIN32

#include "oskeys.h"

#include <wincrypt.h>
#include <ncrypt.h>
#include <bcrypt.h>
#include <winerror.h>
#include <winscard.h>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "user32.lib")

/* The Windows key behind an SW_KEY. */
typedef struct {
    /* CNG key, or a CryptoAPI provider with its key spec. */
    NCRYPT_KEY_HANDLE nkey;
    HCRYPTPROV csp;
    DWORD keyspec;
    int caller_free;
    PCCERT_CONTEXT owner; /* kept when the handle belongs to the context */
} SW_WINKEY;

#define W(k) ((SW_WINKEY *)(k)->native)

void sw_backend_key_free(void *native)
{
    SW_WINKEY *w = native;
    if (w->caller_free) {
        if (w->nkey != 0)
            NCryptFreeObject(w->nkey);
        if (w->csp != 0)
            CryptReleaseContext(w->csp, 0);
    }
    if (w->owner != NULL)
        CertFreeCertificateContext(w->owner);
    OPENSSL_free(w);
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


static HCERTSTORE sw_open_store(const wchar_t *name)
{
    return CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG
            | CERT_STORE_OPEN_EXISTING_FLAG,
        name);
}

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

/*
 * Calls cb for every certificate in CurrentUser\<name>, with or without a
 * key (recipient certificates: AddressBook, My). Reads certificates only.
 * Being in a store says nothing about trust: the caller checks each one
 * (refactor-device-key-stores R8).
 */
int scomm_sw_list_public(const wchar_t *name, sw_list_cb cb, void *user)
{
    HCERTSTORE store;
    PCCERT_CONTEXT ctx = NULL;

    if (name == NULL || cb == NULL)
        return sw_fail(SW_BAD_ARGUMENT, 0);
    store = sw_open_store(name);
    if (store == NULL)
        return sw_fail(SW_STORE_UNAVAILABLE, (long)GetLastError());
    while ((ctx = CertEnumCertificatesInStore(store, ctx)) != NULL)
        cb(user, ctx->pbCertEncoded, ctx->cbCertEncoded, "", 0, 0);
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
    k->native = OPENSSL_zalloc(sizeof(SW_WINKEY));
    if (k->native == NULL) {
        sw_fail(SW_FAILED, 0);
        goto fail;
    }
    k->owns_native = 1;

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
    W(k)->caller_free = caller_free ? 1 : 0;
    if (!caller_free)
        W(k)->owner = CertDuplicateCertificateContext(ctx);
    if (spec == CERT_NCRYPT_KEY_SPEC) {
        W(k)->nkey = (NCRYPT_KEY_HANDLE)handle;
        if (!silent && hwnd != NULL)
            NCryptSetProperty(W(k)->nkey, NCRYPT_WINDOW_HANDLE_PROPERTY, (PBYTE)&hwnd,
                sizeof(hwnd), 0);
    } else {
        W(k)->csp = (HCRYPTPROV)handle;
        W(k)->keyspec = spec;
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

/* RSA signature over a digest. */
int sw_backend_rsa_sign(SW_KEY *k, int mdnid, int pad, int saltlen, const unsigned char *tbs,
    size_t tbslen, unsigned char *sig, size_t *siglen)
{
    DWORD n = 0;
    if (W(k)->nkey != 0) {
        SECURITY_STATUS st;
        LPCWSTR alg = sw_cng_hash(mdnid);
        if (alg == NULL)
            return sw_fail(SW_UNSUPPORTED, 0);
        if (pad == SW_PAD_PSS) {
            BCRYPT_PSS_PADDING_INFO pi = { alg, (ULONG)saltlen };
            st = NCryptSignHash(W(k)->nkey, &pi, (PBYTE)tbs, (DWORD)tbslen, sig, (DWORD)*siglen, &n,
                BCRYPT_PAD_PSS | sw_ncrypt_flags(k));
        } else {
            BCRYPT_PKCS1_PADDING_INFO pi = { alg };
            st = NCryptSignHash(W(k)->nkey, &pi, (PBYTE)tbs, (DWORD)tbslen, sig, (DWORD)*siglen, &n,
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
        if (!CryptCreateHash(W(k)->csp, calg, 0, 0, &h))
            return sw_fail_win(GetLastError());
        n = (DWORD)*siglen;
        ok = CryptSetHashParam(h, HP_HASHVAL, tbs, 0)
            && CryptSignHashW(h, W(k)->keyspec, NULL, 0, sig, &n);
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

int sw_backend_rsa_decrypt(SW_KEY *k, int pad, int oaep_md, const unsigned char *label,
    size_t labellen, const unsigned char *in, size_t inlen, unsigned char *out, size_t *outlen)
{
    if (W(k)->nkey != 0) {
        SECURITY_STATUS st;
        DWORD n = 0;
        if (pad == SW_PAD_OAEP) {
            BCRYPT_OAEP_PADDING_INFO pi;
            pi.pszAlgId = sw_cng_hash(oaep_md);
            pi.pbLabel = (PUCHAR)label;
            pi.cbLabel = (ULONG)labellen;
            if (pi.pszAlgId == NULL)
                return sw_fail(SW_UNSUPPORTED, 0);
            st = NCryptDecrypt(W(k)->nkey, (PBYTE)in, (DWORD)inlen, &pi, out, (DWORD)*outlen, &n,
                NCRYPT_PAD_OAEP_FLAG | sw_ncrypt_flags(k));
        } else {
            st = NCryptDecrypt(W(k)->nkey, (PBYTE)in, (DWORD)inlen, NULL, out, (DWORD)*outlen, &n,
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
        if (!CryptGetUserKey(W(k)->csp, W(k)->keyspec, &hk))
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

int sw_backend_ecdsa_sign(SW_KEY *k, const unsigned char *tbs, size_t tbslen, unsigned char *sig,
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

    if (W(k)->nkey == 0 || fl == 0)
        return sw_fail(SW_UNSUPPORTED, 0);
    st = NCryptSignHash(W(k)->nkey, NULL, (PBYTE)tbs, (DWORD)tbslen, raw, sizeof(raw), &n,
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

int sw_backend_ecdh_raw(SW_KEY *k, const SW_KEY *peer, unsigned char *z, size_t zlen)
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

    if (W(k)->nkey == 0 || fl == 0 || peer->curve_nid != k->curve_nid
        || peer->publen != (size_t)(1 + 2 * fl) || peer->pub[0] != 0x04 || zlen < (size_t)fl)
        return sw_fail(SW_UNSUPPORTED, 0);
    if (NCryptGetProperty(W(k)->nkey, NCRYPT_ALGORITHM_PROPERTY, (PBYTE)alg, sizeof(alg) - 2, &cb, 0)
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
    if (NCryptGetProperty(W(k)->nkey, NCRYPT_PROVIDER_HANDLE_PROPERTY, (PBYTE)&prov, sizeof(prov),
            &cb, 0)
        != ERROR_SUCCESS)
        return sw_fail(SW_FAILED, 0);
    st = NCryptImportKey(prov, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, &pk, blob,
        (DWORD)(sizeof(*hdr) + 2 * fl), 0);
    if (st != ERROR_SUCCESS) {
        sw_fail_win((DWORD)st);
        goto end;
    }
    st = NCryptSecretAgreement(W(k)->nkey, pk, &sec, sw_ncrypt_flags(k));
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

#endif /* _WIN32 */
