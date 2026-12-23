/* C interface of the scomm_crypto native library.
 *
 * One library, each symbol family declared in its own header; the first two
 * are unchanged from the separate scomm-openpgp and scomm-smime releases:
 *   scomm_openpgp.h  scomm_openpgp_* and scomm_prims_*
 *   scomm_smime.h    scomm_smime_*
 *   scomm_vault.h    scomm_vault_*
 * Free a buffer with the *_buffer_free of the family that returned it.
 *
 * Some exports are declared only by the Dart bindings (most scomm_prims_*);
 * abi/crosscheck.txt lists them, abi/signatures.txt lists every export.
 */
#ifndef SCOMM_CRYPTO_H
#define SCOMM_CRYPTO_H

#include "scomm_openpgp.h"
#include "scomm_smime.h"
#include "scomm_vault.h"

#endif
