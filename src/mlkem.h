/* mlkem.h — from-scratch ML-KEM-768 (FIPS 203), using src/keccak.h.
 * Deterministic core: callers supply the random seeds / coins (32 bytes each)
 * from a CSPRNG.  No malloc, no secret-dependent branches in decapsulation. */
#ifndef SG_MLKEM_H
#define SG_MLKEM_H

#include <stddef.h>
#include <stdint.h>

#define SG_MLKEM768_K 3u
#define SG_MLKEM768_EK_BYTES 1184u   /* 384*K + 32 */
#define SG_MLKEM768_DK_BYTES 2400u   /* 768*K + 96 */
#define SG_MLKEM768_CT_BYTES 1088u   /* 32*(10*K + 4) */
#define SG_MLKEM768_SS_BYTES 32u
#define SG_MLKEM768_SEED_BYTES 32u

/* KeyGen with explicit seeds: d = keygen seed, z = implicit-rejection seed.
 * Both must be 32 bytes of CSPRNG output.  Returns 0, or -1 on NULL. */
int sg_mlkem768_keygen(uint8_t ek[SG_MLKEM768_EK_BYTES],
                       uint8_t dk[SG_MLKEM768_DK_BYTES],
                       const uint8_t d[32], const uint8_t z[32]);

/* Encapsulate with explicit randomness m[32] (CSPRNG).  Performs the FIPS 203
 * encapsulation-key modulus check on ek; returns -1 if ek is malformed
 * (non-canonical 12-bit coefficient >= q) or NULL args.  ss gets the
 * shared secret, ct the ciphertext (both written only on success). */
int sg_mlkem768_encaps(uint8_t ct[SG_MLKEM768_CT_BYTES],
                       uint8_t ss[SG_MLKEM768_SS_BYTES],
                       const uint8_t ek[SG_MLKEM768_EK_BYTES],
                       const uint8_t m[32]);

/* Decapsulate.  Implicit rejection: on a ciphertext that does not re-encrypt
 * identically, the returned shared secret is SHAKE256(z || ct) instead of
 * failing.  Returns 0, or -1 on NULL / malformed sizes (never for bad ct).
 * Constant-time with respect to the comparison and selection. */
int sg_mlkem768_decaps(uint8_t ss[SG_MLKEM768_SS_BYTES],
                       const uint8_t ct[SG_MLKEM768_CT_BYTES],
                       const uint8_t dk[SG_MLKEM768_DK_BYTES]);

#endif /* SG_MLKEM_H */
