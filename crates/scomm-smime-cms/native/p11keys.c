/*
 * Linux backend for operating-system keys: PKCS #11 tokens (secMail0
 * openspec `add-linux-pkcs11-keys`, design L1 to L6).
 *
 * - Modules are loaded with dlopen: p11-kit's proxy (every smart card and
 *   security key the system configured) and, outside the Flatpak, NSS's
 *   softoken over ~/.pki/nssdb opened read-only. Tests name one module or
 *   one NSS database through the store argument.
 * - Listing reads certificates and object identifiers only; it never logs
 *   in and never uses a key.
 * - A silent call uses a key only when its token needs no login or is
 *   already logged in for this process, and the key does not ask for the
 *   PIN on every use (CKA_ALWAYS_AUTHENTICATE). Otherwise it fails with
 *   SW_AUTH_REQUIRED without calling C_Login (design L4).
 * - The token PIN is passed to C_Login and never copied. A key that asks
 *   for the PIN on every use gets it with the one operation it is for, in
 *   that operation's key object, wiped on use and on free; no PIN is kept
 *   between operations (refactor-device-key-stores N2).
 *
 * Never: key export, reading a private key's value, creating or changing
 * token objects (the one session object ECDH derives is destroyed at once),
 * PIN or token initialization. Handles, slot ids and PINs stay in this file.
 */
#include "oskeys.h"

#ifdef SCOMM_OSKEYS_PKCS11

#include <dlfcn.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/stat.h>

#include <openssl/ecdsa.h>

#include "pkcs11_min.h"

_Static_assert(offsetof(CK_FUNCTION_LIST, C_WaitForSlotEvent)
        == offsetof(CK_FUNCTION_LIST, C_Initialize) + 67 * sizeof(void *),
    "PKCS #11 function list layout");

#define P11_MAX_MODULES 8
#define P11_MAX_TOKENS 32

/* Descriptor flags passed to the list callback's keyspec (winstore.rs). */
#define P11_HARDWARE 0x1UL
#define P11_LOGIN_REQUIRED 0x2UL
#define P11_PIN_PAD 0x4UL
#define P11_AFTER_LOGIN 0x8UL
/* The key asks for the PIN on every use (CKA_ALWAYS_AUTHENTICATE). */
#define P11_PIN_EACH_USE 0x10UL

typedef struct {
    char name[512]; /* the dlopen name or path, or "nssdb:<dir>" */
    void *dl;
    CK_FUNCTION_LIST *fl;
    int initialized;
} P11_MODULE;

typedef struct {
    int module;
    CK_SLOT_ID slot;
    CK_CHAR serial[16];
    /* Held open after a login: closing the last session logs a token out. */
    CK_SESSION_HANDLE login_session;
} P11_TOKEN;

typedef struct {
    int module;
    CK_SLOT_ID slot;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE key;
    int always_authenticate;
    int silent;
    /*
     * The PIN for this operation's context-specific login, when the key
     * asks for it on every use (refactor-device-key-stores N2). Given with
     * the operation, used once, wiped on use and when the key is freed. No
     * PIN is ever kept between operations.
     */
    unsigned char ctx_pin[256];
    size_t ctx_pin_len;
    int ctx_pin_set;
    int ctx_pin_pad;
} P11_KEY;

static pthread_mutex_t p11_lock = PTHREAD_MUTEX_INITIALIZER;
static P11_MODULE p11_modules[P11_MAX_MODULES];
static int p11_module_count;
static P11_TOKEN p11_tokens[P11_MAX_TOKENS];
static int p11_token_count;


#define P(k) ((P11_KEY *)(k)->native)

static int p11_map(CK_RV rv)
{
    switch (rv) {
    case CKR_USER_NOT_LOGGED_IN:
        return SW_AUTH_REQUIRED;
    case CKR_CANCEL:
    case CKR_FUNCTION_CANCELED:
        return SW_CANCELLED;
    case CKR_PIN_INCORRECT:
    case CKR_PIN_INVALID:
    case CKR_PIN_LEN_RANGE:
    case CKR_PIN_EXPIRED:
    case CKR_PIN_LOCKED:
    case CKR_KEY_FUNCTION_NOT_PERMITTED:
        return SW_DENIED;
    case CKR_DEVICE_REMOVED:
    case CKR_TOKEN_NOT_PRESENT:
    case CKR_TOKEN_NOT_RECOGNIZED:
    case CKR_SESSION_CLOSED:
    case CKR_SESSION_HANDLE_INVALID:
        return SW_UNAVAILABLE;
    case CKR_MECHANISM_INVALID:
    case CKR_MECHANISM_PARAM_INVALID:
    case CKR_FUNCTION_NOT_SUPPORTED:
        return SW_UNSUPPORTED;
    default:
        return SW_FAILED;
    }
}

static int p11_fail(CK_RV rv)
{
    return sw_fail(p11_map(rv), (long)rv);
}

/* ------------------------------------------------------------------ */
/* Modules                                                             */
/* ------------------------------------------------------------------ */

/* Index of a loaded and initialized module, loading it on first use. */
static int p11_module_locked(const char *name, const char *nssdb)
{
    int i;
    P11_MODULE *m;
    CK_C_GetFunctionList get;
    CK_C_INITIALIZE_ARGS args;
    char reserved[600];
    CK_RV rv;
    /* Where distributions put NSS's softoken. */
    static const char *const softokn[] = { "libsoftokn3.so",
        "/usr/lib/x86_64-linux-gnu/nss/libsoftokn3.so",
        "/usr/lib/aarch64-linux-gnu/nss/libsoftokn3.so", "/usr/lib64/libsoftokn3.so",
        "/usr/lib/libsoftokn3.so", NULL };
    const char *const *lib;
    const char *one[2] = { name, NULL };

    for (i = 0; i < p11_module_count; i++) {
        if (strcmp(p11_modules[i].name, name) == 0)
            return p11_modules[i].initialized ? i : -1;
    }
    if (p11_module_count == P11_MAX_MODULES)
        return -1;
    m = &p11_modules[p11_module_count];
    memset(m, 0, sizeof(*m));
    snprintf(m->name, sizeof(m->name), "%s", name);
    p11_module_count++;
    for (lib = nssdb != NULL ? softokn : one; *lib != NULL && m->dl == NULL; lib++)
        m->dl = dlopen(*lib, RTLD_NOW | RTLD_LOCAL);
    if (m->dl == NULL)
        return -1;
    get = (CK_C_GetFunctionList)dlsym(m->dl, "C_GetFunctionList");
    if (get == NULL || get(&m->fl) != CKR_OK || m->fl == NULL || m->fl->version.major < 2)
        return -1;
    memset(&args, 0, sizeof(args));
    args.flags = CKF_OS_LOCKING_OK;
    if (nssdb != NULL) {
        /* Read-only: Scomm never changes the database (design L6). */
        snprintf(reserved, sizeof(reserved),
            "configdir='sql:%s' certPrefix='' keyPrefix='' secmod='secmod.db' "
            "flags=readOnly,noModDB",
            nssdb);
        args.pReserved = reserved;
    }
    rv = m->fl->C_Initialize(&args);
    if (rv != CKR_OK && rv != CKR_CRYPTOKI_ALREADY_INITIALIZED)
        return -1;
    m->initialized = 1;
    return p11_module_count - 1;
}

/* The user's NSS database, outside the Flatpak only (owner decision 2). */
static int p11_user_nssdb(char *dir, size_t len)
{
    const char *home = getenv("HOME");
    char path[600];
    struct stat st;

    if (getenv("FLATPAK_ID") != NULL || home == NULL || home[0] == '\0')
        return 0;
    snprintf(dir, len, "%s/.pki/nssdb", home);
    snprintf(path, sizeof(path), "%s/cert9.db", dir);
    return stat(path, &st) == 0;
}

/*
 * The modules `store` names: empty for p11-kit's proxy and the user's NSS
 * database; "module:<path>" or "nssdb:<dir>" for one (tests). Returns the
 * count written to `out`, or -1 for a store this backend cannot read.
 */
static int p11_modules_for(const char *store, int out[2])
{
    int n = 0, i;
    char dir[520], name[530];

    pthread_mutex_lock(&p11_lock);
    if (store != NULL && strncmp(store, "module:", 7) == 0) {
        i = p11_module_locked(store + 7, NULL);
        if (i >= 0)
            out[n++] = i;
    } else if (store != NULL && strncmp(store, "nssdb:", 6) == 0) {
        i = p11_module_locked(store, store + 6);
        if (i >= 0)
            out[n++] = i;
    } else if (store == NULL || store[0] == '\0') {
        i = p11_module_locked("p11-kit-proxy.so.1", NULL);
        if (i < 0)
            i = p11_module_locked("p11-kit-proxy.so", NULL);
        if (i >= 0)
            out[n++] = i;
        if (p11_user_nssdb(dir, sizeof(dir))) {
            snprintf(name, sizeof(name), "nssdb:%s", dir);
            i = p11_module_locked(name, dir);
            if (i >= 0)
                out[n++] = i;
        }
    } else {
        pthread_mutex_unlock(&p11_lock);
        return -1;
    }
    pthread_mutex_unlock(&p11_lock);
    return n;
}

static CK_FUNCTION_LIST *p11_fl(int module)
{
    return p11_modules[module].fl;
}

/* ------------------------------------------------------------------ */
/* Tokens and login state                                              */
/* ------------------------------------------------------------------ */

/* The login entry of a token, created when `create`. Caller holds the lock. */
static P11_TOKEN *p11_token_locked(int module, CK_SLOT_ID slot, const CK_CHAR serial[16],
    int create)
{
    int i;
    for (i = 0; i < p11_token_count; i++) {
        P11_TOKEN *t = &p11_tokens[i];
        if (t->module == module && t->slot == slot) {
            if (memcmp(t->serial, serial, 16) == 0)
                return t;
            /* Another card in the slot: the old login is gone. */
            if (t->login_session != CK_INVALID_HANDLE)
                p11_fl(module)->C_CloseSession(t->login_session);
            t->login_session = CK_INVALID_HANDLE;
            memcpy(t->serial, serial, 16);
            return t;
        }
    }
    if (!create || p11_token_count == P11_MAX_TOKENS)
        return NULL;
    memset(&p11_tokens[p11_token_count], 0, sizeof(P11_TOKEN));
    p11_tokens[p11_token_count].module = module;
    p11_tokens[p11_token_count].slot = slot;
    memcpy(p11_tokens[p11_token_count].serial, serial, 16);
    return &p11_tokens[p11_token_count++];
}

/* Whether this process is logged in to the token. */
static int p11_logged_in(int module, CK_SLOT_ID slot, const CK_TOKEN_INFO *ti)
{
    P11_TOKEN *t;
    CK_SESSION_INFO si;
    int in = 0;

    pthread_mutex_lock(&p11_lock);
    t = p11_token_locked(module, slot, ti->serialNumber, 0);
    if (t != NULL && t->login_session != CK_INVALID_HANDLE) {
        if (p11_fl(module)->C_GetSessionInfo(t->login_session, &si) == CKR_OK
            && (si.state == CKS_RO_USER_FUNCTIONS || si.state == CKS_RW_USER_FUNCTIONS)) {
            in = 1;
        } else {
            /* Removed card or logged out elsewhere. */
            p11_fl(module)->C_CloseSession(t->login_session);
            t->login_session = CK_INVALID_HANDLE;
        }
    }
    pthread_mutex_unlock(&p11_lock);
    return in;
}

/* p11-kit's trust module holds anchors, never keys. */
static int p11_skip_token(const CK_TOKEN_INFO *ti)
{
    return memcmp(ti->model, "p11-kit-trust", 13) == 0;
}

/* The token label without padding, as UTF-8. */
static void p11_label(const CK_TOKEN_INFO *ti, char out[33])
{
    int n = 32;
    memcpy(out, ti->label, 32);
    while (n > 0 && (out[n - 1] == ' ' || out[n - 1] == '\0'))
        n--;
    out[n] = '\0';
}

/* ------------------------------------------------------------------ */
/* Objects                                                             */
/* ------------------------------------------------------------------ */

/* One attribute's value, allocated; NULL when absent. */
static unsigned char *p11_attr(CK_FUNCTION_LIST *fl, CK_SESSION_HANDLE s, CK_OBJECT_HANDLE o,
    CK_ATTRIBUTE_TYPE type, CK_ULONG *len)
{
    CK_ATTRIBUTE a = { type, NULL, 0 };
    unsigned char *buf;

    if (fl->C_GetAttributeValue(s, o, &a, 1) != CKR_OK || a.ulValueLen == (CK_ULONG)-1
        || a.ulValueLen == 0)
        return NULL;
    buf = OPENSSL_malloc(a.ulValueLen);
    if (buf == NULL)
        return NULL;
    a.pValue = buf;
    if (fl->C_GetAttributeValue(s, o, &a, 1) != CKR_OK) {
        OPENSSL_free(buf);
        return NULL;
    }
    *len = a.ulValueLen;
    return buf;
}

/* The first private key with CKA_ID `id`, or CK_INVALID_HANDLE. */
static CK_OBJECT_HANDLE p11_private_key(CK_FUNCTION_LIST *fl, CK_SESSION_HANDLE s,
    const unsigned char *id, CK_ULONG idlen)
{
    CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE t[2] = { { CKA_CLASS, &cls, sizeof(cls) }, { CKA_ID, (void *)id, idlen } };
    CK_OBJECT_HANDLE h = CK_INVALID_HANDLE;
    CK_ULONG n = 0;

    if (fl->C_FindObjectsInit(s, t, 2) != CKR_OK)
        return CK_INVALID_HANDLE;
    if (fl->C_FindObjects(s, &h, 1, &n) != CKR_OK || n == 0)
        h = CK_INVALID_HANDLE;
    fl->C_FindObjectsFinal(s);
    return h;
}

/* Whether the private key with `id` asks for the PIN on every use; 0 when
 * it cannot be read (hidden before login). */
static int p11_always_authenticate(CK_FUNCTION_LIST *fl, CK_SESSION_HANDLE s,
    const unsigned char *id, CK_ULONG idlen)
{
    CK_BBOOL always = CK_FALSE;
    CK_ATTRIBUTE a = { CKA_ALWAYS_AUTHENTICATE, &always, sizeof(always) };
    CK_OBJECT_HANDLE key = p11_private_key(fl, s, id, idlen);
    return key != CK_INVALID_HANDLE && fl->C_GetAttributeValue(s, key, &a, 1) == CKR_OK
        && always == CK_TRUE;
}

typedef int (*p11_cert_cb)(void *user, int module, CK_SLOT_ID slot, const CK_TOKEN_INFO *ti,
    const CK_SLOT_INFO *si, CK_SESSION_HANDLE s, const unsigned char *der, CK_ULONG derlen,
    const unsigned char *id, CK_ULONG idlen);

/*
 * Calls cb for every X.509 certificate on every token of `store`, with a
 * read-only session (no login). cb returns 0 to stop. Returns 1, or 0 with
 * a status set when the store cannot be read.
 */
static int p11_each_certificate(const char *store, p11_cert_cb cb, void *user)
{
    int mods[2], nmods, mi;

    nmods = p11_modules_for(store, mods);
    if (nmods < 0)
        return sw_fail(SW_STORE_UNAVAILABLE, 0);
    if (nmods == 0 && store != NULL && store[0] != '\0')
        return sw_fail(SW_STORE_UNAVAILABLE, 0);
    for (mi = 0; mi < nmods; mi++) {
        CK_FUNCTION_LIST *fl = p11_fl(mods[mi]);
        CK_SLOT_ID slots[32];
        CK_ULONG nslots = 32, si;

        if (fl->C_GetSlotList(CK_TRUE, slots, &nslots) != CKR_OK)
            continue;
        for (si = 0; si < nslots; si++) {
            CK_TOKEN_INFO ti;
            CK_SLOT_INFO sinfo;
            CK_SESSION_HANDLE s;
            CK_OBJECT_CLASS cls = CKO_CERTIFICATE;
            CK_CERTIFICATE_TYPE ctype = CKC_X_509;
            CK_ATTRIBUTE t[2] = { { CKA_CLASS, &cls, sizeof(cls) },
                { CKA_CERTIFICATE_TYPE, &ctype, sizeof(ctype) } };
            CK_OBJECT_HANDLE certs[64];
            CK_ULONG ncerts = 0, ci;
            int go_on = 1;

            if (fl->C_GetTokenInfo(slots[si], &ti) != CKR_OK || p11_skip_token(&ti))
                continue;
            if (fl->C_GetSlotInfo(slots[si], &sinfo) != CKR_OK)
                memset(&sinfo, 0, sizeof(sinfo));
            if (fl->C_OpenSession(slots[si], CKF_SERIAL_SESSION, NULL, NULL, &s) != CKR_OK)
                continue;
            if (fl->C_FindObjectsInit(s, t, 2) == CKR_OK) {
                if (fl->C_FindObjects(s, certs, 64, &ncerts) != CKR_OK)
                    ncerts = 0;
                fl->C_FindObjectsFinal(s);
            }
            for (ci = 0; ci < ncerts && go_on; ci++) {
                CK_ULONG derlen = 0, idlen = 0;
                unsigned char *der = p11_attr(fl, s, certs[ci], CKA_VALUE, &derlen);
                unsigned char *id = p11_attr(fl, s, certs[ci], CKA_ID, &idlen);
                if (der != NULL)
                    go_on = cb(user, mods[mi], slots[si], &ti, &sinfo, s, der, derlen, id,
                        id != NULL ? idlen : 0);
                OPENSSL_free(der);
                OPENSSL_free(id);
            }
            fl->C_CloseSession(s);
            if (!go_on)
                return 1;
        }
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Listing and changes (design L2, L5)                                 */
/* ------------------------------------------------------------------ */

typedef struct {
    sw_list_cb cb;
    void *user;
} P11_LIST;

static int p11_list_one(void *user, int module, CK_SLOT_ID slot, const CK_TOKEN_INFO *ti,
    const CK_SLOT_INFO *si, CK_SESSION_HANDLE s, const unsigned char *der, CK_ULONG derlen,
    const unsigned char *id, CK_ULONG idlen)
{
    P11_LIST *l = user;
    unsigned long flags = 0;
    char label[33];
    int need_login = (ti->flags & CKF_LOGIN_REQUIRED) != 0;
    int in = need_login && p11_logged_in(module, slot, ti);

    if (id == NULL)
        return 1;
    if (p11_private_key(p11_fl(module), s, id, idlen) == CK_INVALID_HANDLE) {
        /* Private objects are hidden before login: list it for later. */
        if (!need_login || in)
            return 1;
        flags |= P11_AFTER_LOGIN;
    }
    if (si->flags & CKF_HW_SLOT)
        flags |= P11_HARDWARE;
    if (need_login && !in)
        flags |= P11_LOGIN_REQUIRED;
    if (ti->flags & CKF_PROTECTED_AUTHENTICATION_PATH)
        flags |= P11_PIN_PAD;
    if (p11_always_authenticate(p11_fl(module), s, id, idlen))
        flags |= P11_PIN_EACH_USE;
    p11_label(ti, label);
    l->cb(l->user, der, (size_t)derlen, label[0] != '\0' ? label : "Security token", 0, flags);
    return 1;
}

/*
 * Calls cb for every certificate on the tokens of `store` that has a key,
 * or may have one after login. Reads certificates only: never logs in and
 * never uses a key. keyspec carries P11_* flags.
 */
int scomm_pk_list(const char *store, sw_list_cb cb, void *user)
{
    P11_LIST l = { cb, user };
    if (cb == NULL)
        return sw_fail(SW_BAD_ARGUMENT, 0);
    return p11_each_certificate(store, p11_list_one, &l);
}

static pthread_mutex_t p11_watch_lock = PTHREAD_MUTEX_INITIALIZER;
static int p11_watch_primed;
static unsigned char p11_watch_digest[32];

static int p11_cmp32(const void *a, const void *b)
{
    return memcmp(a, b, 32);
}

typedef struct {
    unsigned char *buf;
    size_t n;
} P11_HASHES;

static void p11_fingerprint_cb(void *user, const unsigned char *der, size_t len,
    const char *provider, int cng, unsigned long keyspec)
{
    P11_HASHES *acc = user;
    unsigned char *grown;
    /* Certificate, token label and flags (login state, hidden key). */
    unsigned char item[32 + 33 + sizeof(unsigned long)];
    size_t plen = strlen(provider);
    (void)cng;
    if (plen > 33)
        plen = 33;
    memset(item, 0, sizeof(item));
    SHA256(der, len, item);
    memcpy(item + 32, provider, plen);
    memcpy(item + 32 + 33, &keyspec, sizeof(keyspec));
    grown = OPENSSL_realloc(acc->buf, (acc->n + 1) * 32);
    if (grown == NULL)
        return;
    acc->buf = grown;
    SHA256(item, sizeof(item), acc->buf + acc->n * 32);
    acc->n++;
}

/*
 * 1 when the listed certificates, their tokens or login states may have
 * changed since the last call (always 1 on the first call), else 0.
 */
int scomm_pk_store_changed(const char *store)
{
    P11_HASHES acc = { NULL, 0 };
    unsigned char digest[32];
    int changed;

    if (!scomm_pk_list(store, p11_fingerprint_cb, &acc)) {
        OPENSSL_free(acc.buf);
        return 1;
    }
    if (acc.n > 1)
        qsort(acc.buf, acc.n, 32, p11_cmp32);
    SHA256(acc.buf != NULL ? acc.buf : (const unsigned char *)"", acc.n * 32, digest);
    OPENSSL_free(acc.buf);
    pthread_mutex_lock(&p11_watch_lock);
    changed = !p11_watch_primed || memcmp(digest, p11_watch_digest, 32) != 0;
    memcpy(p11_watch_digest, digest, 32);
    p11_watch_primed = 1;
    pthread_mutex_unlock(&p11_watch_lock);
    return changed;
}

/* ------------------------------------------------------------------ */
/* Finding a certificate                                               */
/* ------------------------------------------------------------------ */

typedef struct {
    const unsigned char *sha256;
    int found;
    int module;
    CK_SLOT_ID slot;
    CK_TOKEN_INFO ti;
    unsigned char *der;
    CK_ULONG derlen;
    unsigned char *id;
    CK_ULONG idlen;
} P11_FIND;

static int p11_find_one(void *user, int module, CK_SLOT_ID slot, const CK_TOKEN_INFO *ti,
    const CK_SLOT_INFO *si, CK_SESSION_HANDLE s, const unsigned char *der, CK_ULONG derlen,
    const unsigned char *id, CK_ULONG idlen)
{
    P11_FIND *f = user;
    unsigned char md[32];
    (void)si;
    (void)s;
    SHA256(der, (size_t)derlen, md);
    if (memcmp(md, f->sha256, 32) != 0)
        return 1;
    f->found = 1;
    f->module = module;
    f->slot = slot;
    f->ti = *ti;
    f->der = OPENSSL_memdup(der, derlen);
    f->derlen = derlen;
    f->id = id != NULL ? OPENSSL_memdup(id, idlen) : NULL;
    f->idlen = idlen;
    return 0;
}

static int p11_find(const char *store, const unsigned char sha256[32], P11_FIND *f)
{
    memset(f, 0, sizeof(*f));
    f->sha256 = sha256;
    if (!p11_each_certificate(store, p11_find_one, f))
        return 0;
    if (!f->found || f->der == NULL)
        return sw_fail(SW_CERT_NOT_FOUND, 0);
    if (f->id == NULL)
        return sw_fail(SW_NO_PRIVATE_KEY, 0);
    return 1;
}

static void p11_find_free(P11_FIND *f)
{
    OPENSSL_free(f->der);
    OPENSSL_free(f->id);
}

/* ------------------------------------------------------------------ */
/* Login (design L3)                                                   */
/* ------------------------------------------------------------------ */

/*
 * Logs in to the token holding the certificate `sha256` with `pin`
 * (NULL: the reader's PIN pad). The PIN is used for C_Login only and is
 * never copied: a key that asks for the PIN on every use gets it with each
 * operation instead (N2). `token_flags` receives the token's flags after
 * the attempt (attempts left). Returns 1, or 0 with a status: SW_DENIED and
 * the CKR code for a wrong or locked PIN.
 */
int scomm_pk_login(const char *store, const unsigned char sha256[32], const unsigned char *pin,
    size_t pinlen, unsigned long *token_flags)
{
    P11_FIND f;
    CK_FUNCTION_LIST *fl;
    P11_TOKEN *t;
    CK_SESSION_HANDLE s = CK_INVALID_HANDLE;
    CK_TOKEN_INFO after;
    CK_RV rv;

    if (token_flags != NULL)
        *token_flags = 0;
    if (sha256 == NULL || pinlen > 256)
        return sw_fail(SW_BAD_ARGUMENT, 0);
    if (!p11_find(store, sha256, &f))
        return 0;
    fl = p11_fl(f.module);
    if (fl->C_OpenSession(f.slot, CKF_SERIAL_SESSION, NULL, NULL, &s) != CKR_OK) {
        p11_find_free(&f);
        return sw_fail(SW_UNAVAILABLE, 0);
    }
    rv = fl->C_Login(s, CKU_USER, (CK_UTF8CHAR *)pin, pin != NULL ? (CK_ULONG)pinlen : 0);
    if (rv == CKR_USER_ALREADY_LOGGED_IN)
        rv = CKR_OK;
    if (fl->C_GetTokenInfo(f.slot, &after) == CKR_OK && token_flags != NULL)
        *token_flags = after.flags;
    if (rv != CKR_OK) {
        fl->C_CloseSession(s);
        p11_find_free(&f);
        return p11_fail(rv);
    }
    pthread_mutex_lock(&p11_lock);
    t = p11_token_locked(f.module, f.slot, f.ti.serialNumber, 1);
    if (t != NULL) {
        if (t->login_session != CK_INVALID_HANDLE)
            fl->C_CloseSession(t->login_session);
        t->login_session = s;
        s = CK_INVALID_HANDLE;
    }
    pthread_mutex_unlock(&p11_lock);
    if (s != CK_INVALID_HANDLE)
        fl->C_CloseSession(s);
    p11_find_free(&f);
    return 1;
}

/* Logs out of the token holding `sha256` ("Lock card"). Returns 1, or 0. */
int scomm_pk_logout(const char *store, const unsigned char sha256[32])
{
    P11_FIND f;
    P11_TOKEN *t;

    if (sha256 == NULL)
        return sw_fail(SW_BAD_ARGUMENT, 0);
    if (!p11_find(store, sha256, &f))
        return 0;
    pthread_mutex_lock(&p11_lock);
    t = p11_token_locked(f.module, f.slot, f.ti.serialNumber, 0);
    if (t != NULL && t->login_session != CK_INVALID_HANDLE) {
        p11_fl(f.module)->C_Logout(t->login_session);
        p11_fl(f.module)->C_CloseSession(t->login_session);
        t->login_session = CK_INVALID_HANDLE;
    }
    pthread_mutex_unlock(&p11_lock);
    p11_find_free(&f);
    return 1;
}

/* ------------------------------------------------------------------ */
/* Opening a key                                                       */
/* ------------------------------------------------------------------ */

void sw_backend_key_free(void *native)
{
    P11_KEY *pk = native;
    if (pk == NULL)
        return;
    if (pk->session != CK_INVALID_HANDLE)
        p11_fl(pk->module)->C_CloseSession(pk->session);
    OPENSSL_clear_free(pk, sizeof(*pk));
}

/*
 * The private key of the certificate whose DER SHA-256 is `sha256`, with
 * a session open for one operation. A token that needs a login this
 * process has not done fails with SW_AUTH_REQUIRED, silent or not: the
 * app asks for the PIN and calls scomm_pk_login. Silent calls also refuse
 * keys that ask for the PIN on every use (design L4). `pin` (or `pin_pad`)
 * is that operation's PIN for such a key: copied into the key, used once,
 * wiped (N2).
 */
SW_KEY *scomm_pk_open_key_ctx(const char *store, const unsigned char sha256[32], int silent,
    const unsigned char *pin, size_t pinlen, int pin_pad)
{
    P11_FIND f;
    CK_FUNCTION_LIST *fl;
    P11_KEY *pk;
    SW_KEY *k = NULL;
    CK_BBOOL always = CK_FALSE;
    CK_ATTRIBUTE a = { CKA_ALWAYS_AUTHENTICATE, &always, sizeof(always) };

    if (sha256 == NULL || pinlen > sizeof(((P11_KEY *)0)->ctx_pin) || (pin == NULL && pinlen != 0)) {
        sw_fail(SW_BAD_ARGUMENT, 0);
        return NULL;
    }
    if (!p11_find(store, sha256, &f))
        return NULL;
    fl = p11_fl(f.module);
    if ((f.ti.flags & CKF_LOGIN_REQUIRED) && !p11_logged_in(f.module, f.slot, &f.ti)) {
        p11_find_free(&f);
        sw_fail(SW_AUTH_REQUIRED, 0);
        return NULL;
    }
    if (!sw_key_public_from_cert(&k, f.der, (long)f.derlen)) {
        p11_find_free(&f);
        return NULL;
    }
    pk = OPENSSL_zalloc(sizeof(*pk));
    if (pk == NULL) {
        scomm_sw_key_release(k);
        p11_find_free(&f);
        sw_fail(SW_FAILED, 0);
        return NULL;
    }
    pk->module = f.module;
    pk->slot = f.slot;
    pk->silent = silent;
    if (fl->C_OpenSession(f.slot, CKF_SERIAL_SESSION, NULL, NULL, &pk->session) != CKR_OK) {
        OPENSSL_free(pk);
        scomm_sw_key_release(k);
        p11_find_free(&f);
        sw_fail(SW_UNAVAILABLE, 0);
        return NULL;
    }
    pk->key = p11_private_key(fl, pk->session, f.id, f.idlen);
    if (pk->key == CK_INVALID_HANDLE) {
        sw_backend_key_free(pk);
        scomm_sw_key_release(k);
        p11_find_free(&f);
        sw_fail(SW_NO_PRIVATE_KEY, 0);
        return NULL;
    }
    if (fl->C_GetAttributeValue(pk->session, pk->key, &a, 1) == CKR_OK && always == CK_TRUE)
        pk->always_authenticate = 1;
    p11_find_free(&f);
    if (pin != NULL) {
        memcpy(pk->ctx_pin, pin, pinlen);
        pk->ctx_pin_len = pinlen;
        pk->ctx_pin_set = 1;
    } else if (pin_pad) {
        pk->ctx_pin_pad = 1;
        pk->ctx_pin_set = 1;
    }
    /* A key that asks for the PIN on every use needs one with this very
     * operation; a silent call never gets to ask (design L4). */
    if (pk->always_authenticate && (silent || !pk->ctx_pin_set)) {
        sw_backend_key_free(pk);
        scomm_sw_key_release(k);
        sw_fail(SW_AUTH_REQUIRED, 0);
        return NULL;
    }
    k->native = pk;
    k->owns_native = 1;
    k->has_private = 1;
    k->silent = silent;
    return k;
}

/* Without a per-operation PIN (ABI 21 callers). */
SW_KEY *scomm_pk_open_key(const char *store, const unsigned char sha256[32], int silent)
{
    return scomm_pk_open_key_ctx(store, sha256, silent, NULL, 0, 0);
}

/* After an operation's Init: the one-time PIN of an always-authenticate
 * key, given with this operation and wiped once used (N2). */
static int p11_context_login(P11_KEY *pk)
{
    CK_RV rv;
    if (!pk->always_authenticate)
        return 1;
    if (!pk->ctx_pin_set)
        return sw_fail(SW_AUTH_REQUIRED, 0);
    rv = p11_fl(pk->module)->C_Login(pk->session, CKU_CONTEXT_SPECIFIC,
        pk->ctx_pin_pad ? NULL : (CK_UTF8CHAR *)pk->ctx_pin,
        pk->ctx_pin_pad ? 0 : (CK_ULONG)pk->ctx_pin_len);
    OPENSSL_cleanse(pk->ctx_pin, sizeof(pk->ctx_pin));
    pk->ctx_pin_len = 0;
    pk->ctx_pin_set = 0;
    pk->ctx_pin_pad = 0;
    return rv == CKR_OK ? 1 : p11_fail(rv);
}

/* ------------------------------------------------------------------ */
/* Native operations                                                   */
/* ------------------------------------------------------------------ */

static int p11_sign(P11_KEY *pk, CK_MECHANISM *mech, const unsigned char *in, size_t inlen,
    unsigned char *out, size_t *outlen)
{
    CK_FUNCTION_LIST *fl = p11_fl(pk->module);
    CK_ULONG n = (CK_ULONG)*outlen;
    CK_RV rv = fl->C_SignInit(pk->session, mech, pk->key);
    if (rv != CKR_OK)
        return p11_fail(rv);
    if (!p11_context_login(pk))
        return 0;
    rv = fl->C_Sign(pk->session, (CK_BYTE *)in, (CK_ULONG)inlen, out, &n);
    if (rv != CKR_OK)
        return p11_fail(rv);
    *outlen = (size_t)n;
    return 1;
}

static int p11_decrypt(P11_KEY *pk, CK_MECHANISM *mech, const unsigned char *in, size_t inlen,
    unsigned char *out, size_t *outlen)
{
    CK_FUNCTION_LIST *fl = p11_fl(pk->module);
    CK_ULONG n = (CK_ULONG)*outlen;
    CK_RV rv = fl->C_DecryptInit(pk->session, mech, pk->key);
    if (rv != CKR_OK)
        return p11_fail(rv);
    if (!p11_context_login(pk))
        return 0;
    rv = fl->C_Decrypt(pk->session, (CK_BYTE *)in, (CK_ULONG)inlen, out, &n);
    if (rv != CKR_OK)
        return p11_fail(rv);
    *outlen = (size_t)n;
    return 1;
}

static int p11_hash(int mdnid, CK_MECHANISM_TYPE *hash, CK_RSA_PKCS_MGF_TYPE *mgf)
{
    switch (mdnid) {
    case NID_sha1:
        *hash = CKM_SHA_1;
        *mgf = CKG_MGF1_SHA1;
        return 20;
    case NID_sha256:
        *hash = CKM_SHA256;
        *mgf = CKG_MGF1_SHA256;
        return 32;
    case NID_sha384:
        *hash = CKM_SHA384;
        *mgf = CKG_MGF1_SHA384;
        return 48;
    case NID_sha512:
        *hash = CKM_SHA512;
        *mgf = CKG_MGF1_SHA512;
        return 64;
    default:
        return 0;
    }
}

int sw_backend_rsa_sign(SW_KEY *k, int mdnid, int pad, int saltlen,
    const unsigned char *tbs, size_t tbslen, unsigned char *sig, size_t *siglen)
{
    CK_MECHANISM_TYPE hash;
    CK_RSA_PKCS_MGF_TYPE mgf;
    int dl = p11_hash(mdnid, &hash, &mgf);

    if (dl == 0 || mdnid == NID_sha1 || (size_t)dl != tbslen)
        return sw_fail(SW_UNSUPPORTED, 0);
    if (pad == SW_PAD_PSS) {
        CK_RSA_PKCS_PSS_PARAMS p = { hash, mgf, (CK_ULONG)saltlen };
        CK_MECHANISM m = { CKM_RSA_PKCS_PSS, &p, sizeof(p) };
        if (saltlen < 0)
            return sw_fail(SW_UNSUPPORTED, 0);
        return p11_sign(P(k), &m, tbs, tbslen, sig, siglen);
    }
    if (pad == SW_PAD_PKCS1) {
        /* CKM_RSA_PKCS signs a DigestInfo the caller builds. */
        X509_SIG *di = X509_SIG_new();
        X509_ALGOR *alg = NULL;
        ASN1_OCTET_STRING *dig = NULL;
        unsigned char *der = NULL;
        int len, ok = 0;
        CK_MECHANISM m = { CKM_RSA_PKCS, NULL, 0 };
        if (di == NULL)
            return sw_fail(SW_FAILED, 0);
        X509_SIG_getm(di, &alg, &dig);
        if (!X509_ALGOR_set0(alg, OBJ_nid2obj(mdnid), V_ASN1_NULL, NULL)
            || !ASN1_OCTET_STRING_set(dig, tbs, (int)tbslen)
            || (len = i2d_X509_SIG(di, &der)) <= 0) {
            X509_SIG_free(di);
            return sw_fail(SW_FAILED, 0);
        }
        ok = p11_sign(P(k), &m, der, (size_t)len, sig, siglen);
        OPENSSL_free(der);
        X509_SIG_free(di);
        return ok;
    }
    return sw_fail(SW_UNSUPPORTED, 0);
}

int sw_backend_rsa_decrypt(SW_KEY *k, int pad, int oaep_md, const unsigned char *label,
    size_t labellen, const unsigned char *in, size_t inlen, unsigned char *out,
    size_t *outlen)
{
    if (pad == SW_PAD_OAEP) {
        CK_MECHANISM_TYPE hash;
        CK_RSA_PKCS_MGF_TYPE mgf;
        CK_RSA_PKCS_OAEP_PARAMS p;
        CK_MECHANISM m = { CKM_RSA_PKCS_OAEP, &p, sizeof(p) };
        if (p11_hash(oaep_md, &hash, &mgf) == 0)
            return sw_fail(SW_UNSUPPORTED, 0);
        p.hashAlg = hash;
        p.mgf = mgf;
        p.source = CKZ_DATA_SPECIFIED;
        p.pSourceData = labellen != 0 ? (void *)label : NULL;
        p.ulSourceDataLen = (CK_ULONG)labellen;
        return p11_decrypt(P(k), &m, in, inlen, out, outlen);
    }
    if (pad == SW_PAD_PKCS1) {
        CK_MECHANISM m = { CKM_RSA_PKCS, NULL, 0 };
        return p11_decrypt(P(k), &m, in, inlen, out, outlen);
    }
    return sw_fail(SW_UNSUPPORTED, 0);
}

int sw_backend_ecdsa_sign(SW_KEY *k, const unsigned char *tbs, size_t tbslen,
    unsigned char *sig, size_t *siglen)
{
    int fl = sw_field_len(k->curve_nid);
    unsigned char raw[132];
    size_t rawlen = sizeof(raw);
    ECDSA_SIG *es;
    BIGNUM *r, *s;
    unsigned char *p = sig;
    int len;
    CK_MECHANISM m = { CKM_ECDSA, NULL, 0 };

    if (fl == 0 || (size_t)(2 * fl) > sizeof(raw))
        return sw_fail(SW_UNSUPPORTED, 0);
    if (!p11_sign(P(k), &m, tbs, tbslen, raw, &rawlen))
        return 0;
    if (rawlen != (size_t)(2 * fl))
        return sw_fail(SW_FAILED, 0);
    /* PKCS #11 returns r || s; CMS wants an ECDSA-Sig-Value. */
    es = ECDSA_SIG_new();
    r = BN_bin2bn(raw, fl, NULL);
    s = BN_bin2bn(raw + fl, fl, NULL);
    if (es == NULL || r == NULL || s == NULL || !ECDSA_SIG_set0(es, r, s)) {
        ECDSA_SIG_free(es);
        BN_free(r);
        BN_free(s);
        return sw_fail(SW_FAILED, 0);
    }
    len = i2d_ECDSA_SIG(es, NULL);
    if (len <= 0 || (size_t)len > *siglen) {
        ECDSA_SIG_free(es);
        return sw_fail(SW_FAILED, 0);
    }
    len = i2d_ECDSA_SIG(es, &p);
    ECDSA_SIG_free(es);
    *siglen = (size_t)len;
    return 1;
}

int sw_backend_ecdh_raw(SW_KEY *k, const SW_KEY *peer, unsigned char *z, size_t zlen)
{
    P11_KEY *pk = P(k);
    CK_FUNCTION_LIST *fl = p11_fl(pk->module);
    int flen = sw_field_len(k->curve_nid);
    CK_ECDH1_DERIVE_PARAMS p;
    CK_MECHANISM m = { CKM_ECDH1_DERIVE, &p, sizeof(p) };
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
    CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
    CK_ULONG vlen;
    CK_ATTRIBUTE t[6];
    CK_ATTRIBUTE v;
    CK_OBJECT_HANDLE secret = CK_INVALID_HANDLE;
    CK_RV rv;
    int ok = 0;

    if (flen == 0 || peer->curve_nid != k->curve_nid || peer->publen != (size_t)(1 + 2 * flen)
        || peer->pub[0] != 0x04 || zlen < (size_t)flen)
        return sw_fail(SW_UNSUPPORTED, 0);
    vlen = (CK_ULONG)flen;
    p.kdf = CKD_NULL;
    p.ulSharedDataLen = 0;
    p.pSharedData = NULL;
    p.ulPublicDataLen = (CK_ULONG)peer->publen;
    p.pPublicData = peer->pub;
    /* A session object only, never stored on the token. */
    t[0] = (CK_ATTRIBUTE) { CKA_CLASS, &cls, sizeof(cls) };
    t[1] = (CK_ATTRIBUTE) { CKA_KEY_TYPE, &kt, sizeof(kt) };
    t[2] = (CK_ATTRIBUTE) { CKA_TOKEN, &no, sizeof(no) };
    t[3] = (CK_ATTRIBUTE) { CKA_SENSITIVE, &no, sizeof(no) };
    t[4] = (CK_ATTRIBUTE) { CKA_EXTRACTABLE, &yes, sizeof(yes) };
    t[5] = (CK_ATTRIBUTE) { CKA_VALUE_LEN, &vlen, sizeof(vlen) };
    /* Derivation has no Init step: the one-time PIN goes first. */
    if (!p11_context_login(pk))
        return 0;
    rv = fl->C_DeriveKey(pk->session, &m, pk->key, t, 6, &secret);
    if (rv != CKR_OK)
        return p11_fail(rv);
    v = (CK_ATTRIBUTE) { CKA_VALUE, z, (CK_ULONG)flen };
    rv = fl->C_GetAttributeValue(pk->session, secret, &v, 1);
    if (rv == CKR_OK && v.ulValueLen == (CK_ULONG)flen)
        ok = 1;
    else
        OPENSSL_cleanse(z, zlen);
    /* The derived session object, never a token object. */
    fl->C_DestroyObject(pk->session, secret);
    return ok ? 1 : (rv != CKR_OK ? p11_fail(rv) : sw_fail(SW_FAILED, 0));
}

#endif /* SCOMM_OSKEYS_PKCS11 */
