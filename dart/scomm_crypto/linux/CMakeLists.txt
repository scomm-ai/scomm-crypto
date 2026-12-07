cmake_minimum_required(VERSION 3.10)
set(PROJECT_NAME "scomm_crypto")
project(${PROJECT_NAME} LANGUAGES CXX)

# Flutter points CMAKE_CURRENT_SOURCE_DIR at .plugin_symlinks; resolve before the repo root.
get_filename_component(_SCOMM_CRYPTO_LINUX_DIR "${CMAKE_CURRENT_SOURCE_DIR}" REALPATH)
get_filename_component(SCOMM_CRYPTO_ROOT "${_SCOMM_CRYPTO_LINUX_DIR}/../../.." ABSOLUTE)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64")
  set(SCOMM_CRYPTO_TRIPLE "aarch64-unknown-linux-gnu")
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(i686|i386)$")
  set(SCOMM_CRYPTO_TRIPLE "i686-unknown-linux-gnu")
else()
  set(SCOMM_CRYPTO_TRIPLE "x86_64-unknown-linux-gnu")
endif()
set(SCOMM_CRYPTO_LIB_FILENAME "libscomm_crypto.so")
include("${CMAKE_CURRENT_LIST_DIR}/../cmake/prebuilt_library.cmake")

set(scomm_crypto_bundled_libraries
  "${SCOMM_CRYPTO_PREBUILT}"
  PARENT_SCOPE
)
