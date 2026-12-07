# Resolve the cdylib for this machine from prebuilt/<rust-triple>/.
# CI commits those files, and the git ref an app pins includes them. There is no
# download fallback: fetching from a moving branch would link a binary the pin
# never named.

set(SCOMM_CRYPTO_PREBUILT
  "${SCOMM_CRYPTO_ROOT}/prebuilt/${SCOMM_CRYPTO_TRIPLE}/${SCOMM_CRYPTO_LIB_FILENAME}")
if(NOT EXISTS "${SCOMM_CRYPTO_PREBUILT}")
  message(FATAL_ERROR
    "scomm_crypto: no prebuilt library for ${SCOMM_CRYPTO_TRIPLE}. "
    "Pin a scomm-crypto revision that CI has published.")
endif()
