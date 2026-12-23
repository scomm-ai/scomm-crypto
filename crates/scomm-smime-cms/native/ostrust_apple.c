/* Certificate chains as macOS and iOS judge them (SecTrust), offline. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include <stdlib.h>
#include <string.h>

#include "ostrust.h"

/* From Security/SecBase.h of macOS; iOS returns the same numbers. */
enum {
    kCreateChainFailed = -25318,
    kNotTrusted = -67843,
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
    switch (code) {
        case kExpired:
        case kNotValidYet:
            return SCOMM_TRUST_EXPIRED;
        case kInvalidExtendedKeyUsage:
        case kInvalidKeyUsageForPolicy:
        case kSmimeBadExtendedKeyUsage:
        case kSmimeBadKeyUsage:
            return SCOMM_TRUST_WRONG_PURPOSE;
        case kNotTrusted:
        case kCreateChainFailed:
            return SCOMM_TRUST_UNKNOWN;
        default:
            /* Fatal: a revoked or blocked CA, a signature that is wrong. */
            return type == kSecTrustResultFatalTrustFailure
                       ? SCOMM_TRUST_REFUSED
                       : SCOMM_TRUST_UNKNOWN;
    }
}

static void copy_issuer(SecTrustRef trust, scomm_trust_info *info) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    /* SecTrustCopyCertificateChain needs macOS 12 and iOS 15. */
    SecCertificateRef issuer = SecTrustGetCertificateCount(trust) > 1
                                   ? SecTrustGetCertificateAtIndex(trust, 1)
                                   : NULL;
#pragma clang diagnostic pop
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
