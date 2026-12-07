/* C interface of the scomm_crypto native library.
 *
 * One library, three symbol families, each declared in its own header and
 * unchanged from the separate scomm-openpgp and scomm-smime releases:
 *   scomm_openpgp.h  scomm_openpgp_* (ABI 7) and scomm_prims_*
 *   scomm_smime.h    scomm_smime_*   (ABI 13)
 * Free a buffer with the *_buffer_free of the family that returned it.
 *
 * As in those releases, 25 exported functions are not declared in either
 * header (most scomm_prims_*, two scomm_openpgp_*, four scomm_smime_*); the
 * Dart bindings declare them. abi/signatures.txt lists all 95.
 */
#ifndef SCOMM_CRYPTO_H
#define SCOMM_CRYPTO_H

#include "scomm_openpgp.h"
#include "scomm_smime.h"

#endif
