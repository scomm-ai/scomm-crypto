/*
 * External keys for the CMS engine (secMail0 openspec
 * `add-android-keychain-keys` K1): a key whose private operations the app
 * performs elsewhere (Android KeyChain through Java crypto). The engine
 * runs a CMS operation; each private-key operation it meets is looked up
 * in the answers the caller gave. A missing answer is recorded as a
 * request and the operation fails with SW_NEEDS_EXTERNAL; the caller has
 * the key perform the requests and runs the operation again with the
 * answers.
 *
 * Requests: SCOMM_EXT_SIGN_RSA_PKCS1 (input: DigestInfo DER, answer: the
 * signature), SCOMM_EXT_SIGN_ECDSA (digest; DER ECDSA-Sig-Value),
 * SCOMM_EXT_DECRYPT_RSA_PKCS1 and SCOMM_EXT_DECRYPT_RSA_OAEP_SHA256
 * (ciphertext; plaintext), SCOMM_EXT_ECDH (the peer's uncompressed point;
 * the shared secret Z). Nothing here holds or reads a private key.
 */
#include "oskeys.h"

#ifdef SCOMM_OSKEYS

#define SCOMM_EXT_SIGN_RSA_PKCS1 1
#define SCOMM_EXT_SIGN_ECDSA 2
#define SCOMM_EXT_DECRYPT_RSA_PKCS1 3
#define SCOMM_EXT_DECRYPT_RSA_OAEP_SHA256 4
#define SCOMM_EXT_ECDH 5

#define EXT_MAX 16

typedef struct {
    int op;
    unsigned char *in;
    size_t inlen;
    unsigned char *out; /* NULL for a request */
    size_t outlen;
} EXT_ITEM;

typedef struct {
    EXT_ITEM answers[EXT_MAX];
    size_t nanswers;
    EXT_ITEM requests[EXT_MAX];
    size_t nrequests;
} EXT_KEY;

#define X(k) ((EXT_KEY *)(k)->native)

static void ext_item_free(EXT_ITEM *it)
{
    OPENSSL_clear_free(it->in, it->inlen);
    OPENSSL_clear_free(it->out, it->outlen);
    memset(it, 0, sizeof(*it));
}

void sw_ext_key_free(void *native)
{
    EXT_KEY *x = native;
    size_t i;
    if (x == NULL)
        return;
    for (i = 0; i < x->nanswers; i++)
        ext_item_free(&x->answers[i]);
    for (i = 0; i < x->nrequests; i++)
        ext_item_free(&x->requests[i]);
    OPENSSL_free(x);
}

/* The answer for (op, in) into out[*outlen], or record the request. */
static int ext_answer(SW_KEY *k, int op, const unsigned char *in, size_t inlen,
    unsigned char *out, size_t *outlen)
{
    EXT_KEY *x = X(k);
    size_t i;
    if (x == NULL)
        return sw_fail(SW_FAILED, 0);
    for (i = 0; i < x->nanswers; i++) {
        EXT_ITEM *a = &x->answers[i];
        if (a->op != op || a->inlen != inlen || memcmp(a->in, in, inlen) != 0)
            continue;
        /* An empty RSA PKCS #1 v1.5 answer: the key reported bad padding.
         * A data error, so the core answers with implicit rejection (N1). */
        if (a->outlen == 0)
            return sw_fail(SW_FAILED, 0);
        if (a->outlen > *outlen)
            return sw_fail(SW_FAILED, 0);
        memcpy(out, a->out, a->outlen);
        *outlen = a->outlen;
        return 1;
    }
    for (i = 0; i < x->nrequests; i++) {
        EXT_ITEM *r = &x->requests[i];
        if (r->op == op && r->inlen == inlen && memcmp(r->in, in, inlen) == 0)
            return sw_fail(SW_NEEDS_EXTERNAL, 0);
    }
    if (x->nrequests == EXT_MAX)
        return sw_fail(SW_FAILED, 0);
    x->requests[x->nrequests].in = OPENSSL_memdup(in, inlen);
    if (x->requests[x->nrequests].in == NULL)
        return sw_fail(SW_FAILED, 0);
    x->requests[x->nrequests].op = op;
    x->requests[x->nrequests].inlen = inlen;
    x->nrequests++;
    return sw_fail(SW_NEEDS_EXTERNAL, 0);
}

int sw_ext_rsa_sign(SW_KEY *k, int mdnid, int pad, int saltlen,
    const unsigned char *tbs, size_t tbslen, unsigned char *sig, size_t *siglen)
{
    unsigned char *der = NULL;
    int len, ok;
    (void)saltlen;
    /* Android's Signature signs a DigestInfo only with PKCS #1 v1.5. */
    if (pad != SW_PAD_PKCS1 || mdnid == NID_sha1)
        return sw_fail(SW_UNSUPPORTED, 0);
    if ((len = sw_digest_info(mdnid, tbs, tbslen, &der)) <= 0)
        return sw_fail(SW_FAILED, 0);
    ok = ext_answer(k, SCOMM_EXT_SIGN_RSA_PKCS1, der, (size_t)len, sig, siglen);
    OPENSSL_free(der);
    return ok;
}

int sw_ext_ecdsa_sign(SW_KEY *k, const unsigned char *tbs, size_t tbslen,
    unsigned char *sig, size_t *siglen)
{
    return ext_answer(k, SCOMM_EXT_SIGN_ECDSA, tbs, tbslen, sig, siglen);
}

int sw_ext_rsa_decrypt(SW_KEY *k, int pad, int oaep_md, const unsigned char *label,
    size_t labellen, const unsigned char *in, size_t inlen, unsigned char *out,
    size_t *outlen)
{
    (void)label;
    if (pad == SW_PAD_PKCS1)
        return ext_answer(k, SCOMM_EXT_DECRYPT_RSA_PKCS1, in, inlen, out, outlen);
    if (pad == SW_PAD_OAEP && oaep_md == NID_sha256 && labellen == 0)
        return ext_answer(k, SCOMM_EXT_DECRYPT_RSA_OAEP_SHA256, in, inlen, out, outlen);
    return sw_fail(SW_UNSUPPORTED, 0);
}

int sw_ext_ecdh_raw(SW_KEY *k, const SW_KEY *peer, unsigned char *z, size_t zlen)
{
    size_t fl = (size_t)sw_field_len(k->curve_nid);
    size_t n = zlen;
    if (fl == 0 || peer->pub == NULL || peer->curve_nid != k->curve_nid)
        return sw_fail(SW_UNSUPPORTED, 0);
    if (!ext_answer(k, SCOMM_EXT_ECDH, peer->pub, peer->publen, z, &n))
        return 0;
    if (n != fl)
        return sw_fail(SW_FAILED, 0);
    return 1;
}

/* ------------------------------------------------------------------ */
/* For the Rust side                                                   */
/* ------------------------------------------------------------------ */

/* A key for the certificate `der` whose private operations are answered
 * from outside. Released with scomm_sw_key_release. */
SW_KEY *scomm_ext_key_new(const unsigned char *der, size_t len)
{
    SW_KEY *k = NULL;
    EXT_KEY *x;
    if (der == NULL || len == 0 || len > 0x7fffffff) {
        sw_fail(SW_BAD_ARGUMENT, 0);
        return NULL;
    }
    if (!sw_key_public_from_cert(&k, der, (long)len))
        return NULL;
    x = OPENSSL_zalloc(sizeof(*x));
    if (x == NULL) {
        scomm_sw_key_release(k);
        sw_fail(SW_FAILED, 0);
        return NULL;
    }
    k->native = x;
    k->owns_native = 1;
    k->external = 1;
    k->has_private = 1;
    return k;
}

/* Adds the answer `out` to request (op, in). 1 on success. */
int scomm_ext_key_answer(SW_KEY *k, int op, const unsigned char *in, size_t inlen,
    const unsigned char *out, size_t outlen)
{
    EXT_KEY *x;
    EXT_ITEM *a;
    if (k == NULL || !k->external || (x = X(k)) == NULL || x->nanswers == EXT_MAX
        || op < SCOMM_EXT_SIGN_RSA_PKCS1 || op > SCOMM_EXT_ECDH || in == NULL || inlen == 0)
        return 0;
    /* Only an RSA PKCS #1 v1.5 decryption may answer "bad padding" (empty). */
    if ((out == NULL || outlen == 0) && op != SCOMM_EXT_DECRYPT_RSA_PKCS1)
        return 0;
    a = &x->answers[x->nanswers];
    a->in = OPENSSL_memdup(in, inlen);
    a->out = outlen != 0 ? OPENSSL_memdup(out, outlen) : NULL;
    if (a->in == NULL || (outlen != 0 && a->out == NULL)) {
        ext_item_free(a);
        return 0;
    }
    a->op = op;
    a->inlen = inlen;
    a->outlen = outlen;
    x->nanswers++;
    return 1;
}

/* The `i`th request recorded so far; 0 past the end. */
int scomm_ext_key_request(SW_KEY *k, size_t i, int *op, const unsigned char **in,
    size_t *inlen)
{
    EXT_KEY *x;
    if (k == NULL || !k->external || (x = X(k)) == NULL || i >= x->nrequests)
        return 0;
    *op = x->requests[i].op;
    *in = x->requests[i].in;
    *inlen = x->requests[i].inlen;
    return 1;
}

#ifdef SCOMM_OSKEYS_EXT_ONLY
/* Android has no platform store: every key is external. */
void sw_backend_key_free(void *native)
{
    (void)native;
}

int sw_backend_rsa_sign(SW_KEY *k, int mdnid, int pad, int saltlen,
    const unsigned char *tbs, size_t tbslen, unsigned char *sig, size_t *siglen)
{
    (void)k, (void)mdnid, (void)pad, (void)saltlen, (void)tbs, (void)tbslen, (void)sig,
        (void)siglen;
    return sw_fail(SW_UNSUPPORTED, 0);
}

int sw_backend_rsa_decrypt(SW_KEY *k, int pad, int oaep_md, const unsigned char *label,
    size_t labellen, const unsigned char *in, size_t inlen, unsigned char *out,
    size_t *outlen)
{
    (void)k, (void)pad, (void)oaep_md, (void)label, (void)labellen, (void)in, (void)inlen,
        (void)out, (void)outlen;
    return sw_fail(SW_UNSUPPORTED, 0);
}

int sw_backend_ecdsa_sign(SW_KEY *k, const unsigned char *tbs, size_t tbslen,
    unsigned char *sig, size_t *siglen)
{
    (void)k, (void)tbs, (void)tbslen, (void)sig, (void)siglen;
    return sw_fail(SW_UNSUPPORTED, 0);
}

int sw_backend_ecdh_raw(SW_KEY *k, const SW_KEY *peer, unsigned char *z, size_t zlen)
{
    (void)k, (void)peer, (void)z, (void)zlen;
    return sw_fail(SW_UNSUPPORTED, 0);
}
#endif /* SCOMM_OSKEYS_EXT_ONLY */

#endif /* SCOMM_OSKEYS */
