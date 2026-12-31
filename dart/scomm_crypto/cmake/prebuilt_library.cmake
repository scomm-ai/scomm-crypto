# Provide the cdylib for this target in prebuilt/<rust-triple>/.
#
# prebuilt/libraries.sha256 names a GitHub Release and the SHA-256 of each
# library in it. The git ref an app pins includes that file, so the pin still
# names the exact binary. The hash is checked on every configure, also for a
# library that is already there: git does not track it, so it can be left over
# from another ref. Without the right library the build stops.

set(SCOMM_CRYPTO_PREBUILT
  "${SCOMM_CRYPTO_ROOT}/prebuilt/${SCOMM_CRYPTO_TRIPLE}/${SCOMM_CRYPTO_LIB_FILENAME}")
set(_scomm_crypto_hashes "${SCOMM_CRYPTO_ROOT}/prebuilt/libraries.sha256")
if(NOT EXISTS "${_scomm_crypto_hashes}")
  message(FATAL_ERROR
    "scomm_crypto: ${_scomm_crypto_hashes} is missing. "
    "Pin a scomm-crypto revision that CI has published.")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_scomm_crypto_hashes}")

set(_scomm_crypto_release "")
set(_scomm_crypto_expected "")
file(STRINGS "${_scomm_crypto_hashes}" _scomm_crypto_lines)
foreach(_line IN LISTS _scomm_crypto_lines)
  if(_line MATCHES "^release +([^ ]+)$")
    set(_scomm_crypto_release "${CMAKE_MATCH_1}")
  elseif(_line MATCHES "^([0-9a-f]+) +([^ ]+) +([^ ]+)$")
    if(CMAKE_MATCH_2 STREQUAL SCOMM_CRYPTO_TRIPLE AND
       CMAKE_MATCH_3 STREQUAL SCOMM_CRYPTO_LIB_FILENAME)
      set(_scomm_crypto_expected "${CMAKE_MATCH_1}")
    endif()
  endif()
endforeach()
string(LENGTH "${_scomm_crypto_expected}" _scomm_crypto_length)
if(_scomm_crypto_release STREQUAL "" OR NOT _scomm_crypto_length EQUAL 64)
  message(FATAL_ERROR
    "scomm_crypto: ${_scomm_crypto_hashes} has no library for ${SCOMM_CRYPTO_TRIPLE}.")
endif()

set(_scomm_crypto_actual "")
if(EXISTS "${SCOMM_CRYPTO_PREBUILT}")
  file(SHA256 "${SCOMM_CRYPTO_PREBUILT}" _scomm_crypto_actual)
endif()

if(NOT _scomm_crypto_actual STREQUAL _scomm_crypto_expected)
  # A mirror, or a local server in tests. The hash above still decides.
  set(_scomm_crypto_base "$ENV{SCOMM_CRYPTO_RELEASE_URL}")
  if(_scomm_crypto_base STREQUAL "")
    set(_scomm_crypto_base "https://github.com/scomm-ai/scomm-crypto/releases/download")
  endif()
  set(_scomm_crypto_url
    "${_scomm_crypto_base}/${_scomm_crypto_release}/${SCOMM_CRYPTO_TRIPLE}-${SCOMM_CRYPTO_LIB_FILENAME}")
  # Its own name, so two builds at once cannot write into one file.
  string(RANDOM LENGTH 8 _scomm_crypto_random)
  set(_scomm_crypto_part "${SCOMM_CRYPTO_PREBUILT}.${_scomm_crypto_random}.part")

  message(STATUS "scomm_crypto: downloading ${_scomm_crypto_url}")
  foreach(_attempt RANGE 1 3)
    file(DOWNLOAD "${_scomm_crypto_url}" "${_scomm_crypto_part}"
      STATUS _scomm_crypto_status INACTIVITY_TIMEOUT 60 TLS_VERIFY ON)
    list(GET _scomm_crypto_status 0 _scomm_crypto_code)
    if(_scomm_crypto_code EQUAL 0)
      break()
    endif()
  endforeach()
  if(NOT _scomm_crypto_code EQUAL 0)
    file(REMOVE "${_scomm_crypto_part}")
    message(FATAL_ERROR
      "scomm_crypto: cannot download ${_scomm_crypto_url}: ${_scomm_crypto_status}")
  endif()

  file(SHA256 "${_scomm_crypto_part}" _scomm_crypto_actual)
  if(NOT _scomm_crypto_actual STREQUAL _scomm_crypto_expected)
    file(REMOVE "${_scomm_crypto_part}")
    message(FATAL_ERROR
      "scomm_crypto: ${_scomm_crypto_url} has SHA-256 ${_scomm_crypto_actual}, "
      "but ${_scomm_crypto_hashes} expects ${_scomm_crypto_expected}.")
  endif()
  file(RENAME "${_scomm_crypto_part}" "${SCOMM_CRYPTO_PREBUILT}")
endif()
