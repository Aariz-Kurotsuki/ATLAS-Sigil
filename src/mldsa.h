/* mldsa.h — from-scratch ML-DSA-65 (FIPS 204), using src/keccak.h.
 * Deterministic core: callers supply the seed xi[32] for key generation and
 * the per-message rnd[32] for signing (all-zero rnd = deterministic variant;
 * nonzero rnd = hedged variant).  No malloc, no external crypto.  Not audited.
 * Return conventions: sign/keygen return 0 on success, -1 on bad arguments.
 * Verify returns 1 valid, 0 invalid (including malformed hints), -1 on NULL. */
#ifndef SG_MLDSA_H
#define SG_MLDSA_H

#include <stddef.h>
#include <stdint.h>

#define SG_MLDSA65_PK_BYTES 1952u
#define SG_MLDSA65_SK_BYTES 4032u
#define SG_MLDSA65_SIG_BYTES 3309u
#define SG_MLDSA65_SEED_BYTES 32u
#define SG_MLDSA65_RND_BYTES 32u
#define SG_MLDSA65_MU_BYTES 64u
#define SG_MLDSA65_CTX_MAX 255u

/* ML-DSA.KeyGen_internal(xi): xi is 32 bytes from a CSPRNG. Returns 0/-1. */
int sg_mldsa65_keygen(uint8_t pk[SG_MLDSA65_PK_BYTES],
                      uint8_t sk[SG_MLDSA65_SK_BYTES],
                      const uint8_t xi[32]);

/* ML-DSA.Sign(sk, M, ctx): external pure interface, ctx <= 255 bytes.
 * M' = 0x00 || len(ctx) || ctx || M.  rnd must be 32 bytes (zero = deterministic).
 * Returns 0 on success, -1 on NULL args or ctxlen > 255. */
int sg_mldsa65_sign(uint8_t sig[SG_MLDSA65_SIG_BYTES],
                    const uint8_t sk[SG_MLDSA65_SK_BYTES],
                    const uint8_t *msg, size_t msglen,
                    const uint8_t *ctx, size_t ctxlen,
                    const uint8_t rnd[32]);

/* ML-DSA.Verify(pk, M, sig, ctx): external pure interface. 1 valid, 0 invalid,
 * -1 on NULL args or ctxlen > 255. */
int sg_mldsa65_verify(const uint8_t pk[SG_MLDSA65_PK_BYTES],
                      const uint8_t *msg, size_t msglen,
                      const uint8_t sig[SG_MLDSA65_SIG_BYTES],
                      const uint8_t *ctx, size_t ctxlen);

/* ML-DSA.Sign_internal / Verify_internal: the message argument is already the
 * formatted bit string M' (no 0x00/ctx prefix is added). */
int sg_mldsa65_sign_internal(uint8_t sig[SG_MLDSA65_SIG_BYTES],
                             const uint8_t sk[SG_MLDSA65_SK_BYTES],
                             const uint8_t *mprime, size_t mplen,
                             const uint8_t rnd[32]);
int sg_mldsa65_verify_internal(const uint8_t pk[SG_MLDSA65_PK_BYTES],
                               const uint8_t *mprime, size_t mplen,
                               const uint8_t sig[SG_MLDSA65_SIG_BYTES]);

/* External-mu mode: caller supplies mu = H(tr || M', 64) directly (FIPS 204
 * "externalMu" interface).  Verify_mu does not hash the public key. */
int sg_mldsa65_sign_mu(uint8_t sig[SG_MLDSA65_SIG_BYTES],
                       const uint8_t sk[SG_MLDSA65_SK_BYTES],
                       const uint8_t mu[SG_MLDSA65_MU_BYTES],
                       const uint8_t rnd[32]);
int sg_mldsa65_verify_mu(const uint8_t pk[SG_MLDSA65_PK_BYTES],
                         const uint8_t mu[SG_MLDSA65_MU_BYTES],
                         const uint8_t sig[SG_MLDSA65_SIG_BYTES]);

#endif /* SG_MLDSA_H */
