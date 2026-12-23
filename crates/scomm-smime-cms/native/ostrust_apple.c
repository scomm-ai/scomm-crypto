/* Certificate chains as macOS and iOS judge them (SecTrust), offline. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include <stdlib.h>
#include <string.h>

#include "ostrust.h"

/* From Security/SecBase.h of macOS; iOS returns the same numbers. */
enum {
    kExpired = -67818,
    kNotValidYet = -67819,
    kInvalidExtendedKeyUsage = -67609,
    kInvalidKeyUsageForPolicy = -67608,
    kSmimeBadExtendedKeyUsage = -67624,
    kSmimeBadKeyUsage = -67625
};

void scomm_os_trust_free(uint8_t *p) { free(p); }

static CFMutableArrayRef certificates(const scomm_der *certs, size_t count) {
    CFMutableArrayRef out =
        CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    size_t i;
    for (i = 0; out != NULL && i < count; i++) {
        CFDataRef der = CFDataCreate(NULL, certs[i].data, (CFIndex)certs[i].len);
        SecCertificateRef cert =
            der != NULL ? SecCertificateCreateWithData(NULL, der) : NULL;
        if (cert != NULL) CFArrayAppendValue(out, cert);
        if (cert == NULL && i == 0) {
            CFRelease(out);
            out = NULL;
        }
        if (cert != NULL) CFRelease(cert);
        if (der != NULL) CFRelease(der);
    }
    return out;
}

/* The certificate at `index` of the chain that was built. */
static SecCertificateRef chain_certificate(SecTrustRef trust, CFIndex index) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    /* SecTrustCopyCertificateChain needs macOS 12 and iOS 15. */
    if (index < 0) index += SecTrustGetCertificateCount(trust);
    return index >= 0 && index < SecTrustGetCertificateCount(trust)
               ? SecTrustGetCertificateAtIndex(trust, index)
               : NULL;
#pragma clang diagnostic pop
}

/* Whether the system trusts the last certificate of the chain on its own. An
 * error about the chain of a CA the system does not know is not its word. */
static bool knows_ca(SecTrustRef trust) {
    SecCertificateRef last = chain_certificate(trust, -1);
    SecPolicyRef policy = SecPolicyCreateBasicX509();
    CFDateRef date = CFDateCreate(NULL, SecTrustGetVerifyTime(trust));
    SecTrustRef alone = NULL;
    bool known = last != NULL && policy != NULL && date != NULL &&
                 SecTrustCreateWithCertificates(last, policy, &alone) ==
                     errSecSuccess &&
                 SecTrustSetNetworkFetchAllowed(alone, false) ==
                     errSecSuccess &&
                 SecTrustSetVerifyDate(alone, date) == errSecSuccess &&
                 SecTrustEvaluateWithError(alone, NULL);
    if (alone != NULL) CFRelease(alone);
    if (date != NULL) CFRelease(date);
    if (policy != NULL) CFRelease(policy);
    return known;
}

static int judge(SecTrustRef trust, scomm_trust_info *info) {
    CFErrorRef error = NULL;
    SecTrustResultType type = kSecTrustResultInvalid;
    bool ok = SecTrustEvaluateWithError(trust, &error);
    long code = error != NULL ? (long)CFErrorGetCode(error) : 0;
    if (error != NULL) CFRelease(error);
    if (SecTrustGetTrustResult(trust, &type) != errSecSuccess)
        type = kSecTrustResultInvalid;
    if (ok) {
        /* Proceed: somebody set this CA to trusted on this device. */
        info->added_by_user = type == kSecTrustResultProceed;
        return SCOMM_TRUST_TRUSTED;
    }
    if (type == kSecTrustResultDeny) return SCOMM_TRUST_REFUSED;
    if (!knows_ca(trust)) return SCOMM_TRUST_UNKNOWN;
    switch (code) {
        case kExpired:
        case kNotValidYet:
            return SCOMM_TRUST_EXPIRED;
        case kInvalidExtendedKeyUsage:
        case kInvalidKeyUsageForPolicy:
        case kSmimeBadExtendedKeyUsage:
        case kSmimeBadKeyUsage:
            return SCOMM_TRUST_WRONG_PURPOSE;
        default:
            /* A revoked or blocked CA below a known one, a wrong signature. */
            return SCOMM_TRUST_REFUSED;
    }
}

static void copy_issuer(SecTrustRef trust, scomm_trust_info *info) {
    SecCertificateRef issuer = chain_certificate(trust, 1);
    CFDataRef der = issuer != NULL ? SecCertificateCopyData(issuer) : NULL;
    if (der == NULL) return;
    info->issuer = malloc((size_t)CFDataGetLength(der));
    if (info->issuer != NULL) {
        info->issuer_len = (size_t)CFDataGetLength(der);
        memcpy(info->issuer, CFDataGetBytePtr(der), info->issuer_len);
    }
    CFRelease(der);
}

int scomm_os_trust(const scomm_der *certs, size_t count, int64_t at,
                   scomm_trust_info *info) {
    int result = SCOMM_TRUST_UNKNOWN;
    CFMutableArrayRef chain;
    SecPolicyRef policy;
    SecTrustRef trust = NULL;

    memset(info, 0, sizeof *info);
    if (count == 0) return result;
    chain = certificates(certs, count);
    policy = SecPolicyCreateWithProperties(kSecPolicyAppleSMIME, NULL);
    if (chain != NULL && policy != NULL &&
        SecTrustCreateWithCertificates(chain, policy, &trust) == errSecSuccess &&
        SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess) {
        if (at != 0) {
            CFDateRef date = CFDateCreate(
                NULL, (CFAbsoluteTime)at - kCFAbsoluteTimeIntervalSince1970);
            if (date != NULL) {
                SecTrustSetVerifyDate(trust, date);
                CFRelease(date);
            }
        }
        result = judge(trust, info);
        if (result == SCOMM_TRUST_TRUSTED) copy_issuer(trust, info);
    }
    if (trust != NULL) CFRelease(trust);
    if (policy != NULL) CFRelease(policy);
    if (chain != NULL) CFRelease(chain);
    return result;
}
