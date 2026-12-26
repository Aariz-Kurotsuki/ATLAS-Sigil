/* curve25519.h — X25519 (RFC 7748) and Ed25519 (RFC 8032) from scratch.
 *
 * Field arithmetic mod p = 2^255 - 19 uses 5 little-endian 51-bit limbs.
 * Scalar arithmetic mod L uses 4 little-endian 64-bit limbs.  No heap,
 * no external libraries; SHA-512 comes from sha2.h. */
#ifndef SG_CURVE25519_H
#define SG_CURVE25519_H

#include <stddef.h>
#include <stdint.h>

/* RFC 7748 X25519.  Clamps scalar internally.  u may have bit 255 set
 * (it is ignored per RFC 7748).  Results are written as 32 LE bytes. */
void sg_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32]);
void sg_x25519_base(uint8_t out[32], const uint8_t scalar[32]);

/* X25519 with RFC 7748 low-order check.  out is zeroed if the shared secret
 * is all-zero (peer was a low-order point).  Returns 0 ok, -1 rejected. */
int sg_x25519_shared(uint8_t out[32], const uint8_t scalar[32],
                     const uint8_t peer[32]);

/* Ed25519 (RFC 8032, pure Ed25519 with SHA-512). */
void sg_ed25519_public_key(uint8_t pk[32], const uint8_t seed[32]);

/* Returns 0 ok, -2 bad args (any NULL pointer), -1 hash failure (never in
 * this build; kept for API compatibility).  msg may be non-NULL with
 * msglen 0 for the empty message. */
int sg_ed25519_sign(uint8_t sig[64], const void *msg, size_t msglen,
                    const uint8_t seed[32]);

/* Returns 1 valid, 0 invalid, -1 malformed (NULL args, S >= L, non-canonical
 * or undecodable signature R / public key A). */
int sg_ed25519_verify(const uint8_t sig[64], const void *msg, size_t msglen,
                      const uint8_t pk[32]);

#endif /* SG_CURVE25519_H */
