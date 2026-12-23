/* Certificate chains as Windows judges them (crypt32), offline. */
#include <windows.h>
#include <wincrypt.h>

#include <stdlib.h>
#include <string.h>

#include "ostrust.h"

#ifndef CERT_CHAIN_POLICY_MICROSOFT_ROOT
#define CERT_CHAIN_POLICY_MICROSOFT_ROOT ((LPCSTR)7)
#endif

void scomm_os_trust_free(uint8_t *p) { free(p); }

static int in_store(const wchar_t *name, PCCERT_CONTEXT cert) {
    HCERTSTORE store = CertOpenStore(
        CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG |
            CERT_STORE_OPEN_EXISTING_FLAG,
        name);
    PCCERT_CONTEXT found;
    if (store == NULL) return 0;
    found = CertFindCertificateInStore(store, X509_ASN_ENCODING, 0,
                                       CERT_FIND_EXISTING, cert, NULL);
    if (found != NULL) CertFreeCertificateContext(found);
    CertCloseStore(store, 0);
    return found != NULL;
}

/* Windows ships its CAs as Microsoft roots and as the AuthRoot list. Any
 * other trusted root was added by the user or an administrator. */
static int added_by_user(PCCERT_CHAIN_CONTEXT chain) {
    CERT_CHAIN_POLICY_PARA para;
    CERT_CHAIN_POLICY_STATUS status;
    PCERT_SIMPLE_CHAIN simple = chain->rgpChain[chain->cChain - 1];
    PCCERT_CONTEXT root = simple->rgpElement[simple->cElement - 1]->pCertContext;
    memset(&para, 0, sizeof para);
    memset(&status, 0, sizeof status);
    para.cbSize = sizeof para;
    status.cbSize = sizeof status;
    if (CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT,
                                         chain, &para, &status) &&
        status.dwError == 0)
        return 0;
    return !in_store(L"AuthRoot", root);
}

static int judge(PCCERT_CHAIN_CONTEXT chain, scomm_trust_info *info) {
    PCERT_SIMPLE_CHAIN first = chain->rgpChain[0];
    DWORD error = chain->TrustStatus.dwErrorStatus;
    DWORD leaf = first->rgpElement[0]->TrustStatus.dwErrorStatus;
    DWORD i;
    /* Not having revocation data says nothing about the certificate. */
    error &= ~(DWORD)(CERT_TRUST_REVOCATION_STATUS_UNKNOWN |
                      CERT_TRUST_IS_OFFLINE_REVOCATION);
    if (error & CERT_TRUST_IS_EXPLICIT_DISTRUST) return SCOMM_TRUST_REFUSED;
    if (error & (CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_IS_PARTIAL_CHAIN))
        return SCOMM_TRUST_UNKNOWN;
    if (error & CERT_TRUST_IS_REVOKED) {
        for (i = 1; i < first->cElement; i++)
            if (first->rgpElement[i]->TrustStatus.dwErrorStatus &
                CERT_TRUST_IS_REVOKED)
                return SCOMM_TRUST_REFUSED;
        info->leaf_revoked = (leaf & CERT_TRUST_IS_REVOKED) != 0;
        error &= ~(DWORD)CERT_TRUST_IS_REVOKED;
    }
    if (error & CERT_TRUST_IS_NOT_TIME_VALID) return SCOMM_TRUST_EXPIRED;
    if (error & CERT_TRUST_IS_NOT_VALID_FOR_USAGE)
        return SCOMM_TRUST_WRONG_PURPOSE;
    return error ? SCOMM_TRUST_REFUSED : SCOMM_TRUST_TRUSTED;
}

/* Whether current revocation data of this computer covers every certificate
 * below the root. A certificate without a CRL or OCSP address has none. */
static int known_good(PCCERT_CHAIN_CONTEXT chain) {
    PCERT_SIMPLE_CHAIN first = chain->rgpChain[0];
    DWORD i;
    if (first->cElement < 2 ||
        chain->TrustStatus.dwErrorStatus &
            (CERT_TRUST_REVOCATION_STATUS_UNKNOWN |
             CERT_TRUST_IS_OFFLINE_REVOCATION | CERT_TRUST_IS_REVOKED))
        return 0;
    for (i = 0; i + 1 < first->cElement; i++) {
        PCERT_REVOCATION_INFO info = first->rgpElement[i]->pRevocationInfo;
        if (info == NULL || info->dwRevocationResult != 0) return 0;
    }
    return 1;
}

int scomm_os_trust(const scomm_der *certs, size_t count, int64_t at,
                   scomm_trust_info *info) {
    LPSTR usage = szOID_PKIX_KP_EMAIL_PROTECTION;
    CERT_CHAIN_PARA para;
    FILETIME time, *when = NULL;
    PCCERT_CONTEXT leaf = NULL;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    HCERTSTORE helpers = NULL;
    int result = SCOMM_TRUST_UNKNOWN;
    size_t i;

    memset(info, 0, sizeof *info);
    if (count == 0) return result;
    leaf = CertCreateCertificateContext(X509_ASN_ENCODING, certs[0].data,
                                        (DWORD)certs[0].len);
    helpers = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    if (leaf == NULL || helpers == NULL) goto done;
    for (i = 1; i < count; i++)
        CertAddEncodedCertificateToStore(helpers, X509_ASN_ENCODING,
                                         certs[i].data, (DWORD)certs[i].len,
                                         CERT_STORE_ADD_USE_EXISTING, NULL);
    if (at != 0) {
        /* 100 ns since 1601. */
        ULARGE_INTEGER t;
        t.QuadPart = (ULONGLONG)(at + 11644473600LL) * 10000000ULL;
        time.dwLowDateTime = t.LowPart;
        time.dwHighDateTime = t.HighPart;
        when = &time;
    }
    memset(&para, 0, sizeof para);
    para.cbSize = sizeof para;
    para.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    para.RequestedUsage.Usage.cUsageIdentifier = 1;
    para.RequestedUsage.Usage.rgpszUsageIdentifier = &usage;
    if (!CertGetCertificateChain(
            NULL, leaf, when, helpers, &para,
            CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL |
                CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE |
                CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT |
                CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY,
            NULL, &chain))
        goto done;
    if (chain->cChain == 0 || chain->rgpChain[0]->cElement == 0) goto done;
    result = judge(chain, info);
    if (result == SCOMM_TRUST_TRUSTED) {
        PCERT_SIMPLE_CHAIN first = chain->rgpChain[0];
        info->added_by_user = added_by_user(chain);
        info->not_revoked = known_good(chain);
        if (first->cElement > 1) {
            PCCERT_CONTEXT issuer = first->rgpElement[1]->pCertContext;
            info->issuer = malloc(issuer->cbCertEncoded);
            if (info->issuer != NULL) {
                memcpy(info->issuer, issuer->pbCertEncoded,
                       issuer->cbCertEncoded);
                info->issuer_len = issuer->cbCertEncoded;
            }
        }
    }
done:
    if (chain != NULL) CertFreeCertificateChain(chain);
    if (helpers != NULL) CertCloseStore(helpers, 0);
    if (leaf != NULL) CertFreeCertificateContext(leaf);
    return result;
}
