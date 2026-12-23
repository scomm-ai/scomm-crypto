/* What the operating system says about a certificate chain. */
#ifndef SCOMM_OSTRUST_H
#define SCOMM_OSTRUST_H

#include <stddef.h>
#include <stdint.h>

enum {
    SCOMM_TRUST_UNKNOWN = 0,       /* the system does not know the CA */
    SCOMM_TRUST_TRUSTED = 1,
    SCOMM_TRUST_REFUSED = 2,       /* distrusted, revoked CA, bad signature */
    SCOMM_TRUST_EXPIRED = 3,       /* a certificate of the chain is */
    SCOMM_TRUST_WRONG_PURPOSE = 4  /* not for e-mail */
};

typedef struct {
    const uint8_t *data;
    size_t len;
} scomm_der;

typedef struct {
    int added_by_user;  /* the CA was added on this device */
    int leaf_revoked;   /* the system knows the certificate is revoked */
    int not_revoked;    /* the system has current data for the whole chain,
                           and none of it is revoked */
    uint8_t *issuer;    /* DER, malloc; the caller frees it */
    size_t issuer_len;
} scomm_trust_info;

/* certs[0] is the certificate, the rest help to build the chain. `at` is
 * Unix time, 0 for now. Never contacts a server. */
int scomm_os_trust(const scomm_der *certs, size_t count, int64_t at,
                   scomm_trust_info *info);
void scomm_os_trust_free(uint8_t *p);

#endif
