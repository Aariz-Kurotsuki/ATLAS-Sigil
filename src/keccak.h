/* keccak.h — from-scratch Keccak-f[1600], SHA3-256/512 and SHAKE128/256 (FIPS 202).
 * C99, no dependencies.  All public symbols use the sg_ prefix. */
#ifndef SG_KECCAK_H
#define SG_KECCAK_H

#include <stddef.h>
#include <stdint.h>

#define SG_SHA3_256_RATE 136u
#define SG_SHA3_512_RATE 72u
#define SG_SHAKE128_RATE 168u
#define SG_SHAKE256_RATE 136u

#define SG_SHA3_DOMAIN 0x06u
#define SG_SHAKE_DOMAIN 0x1Fu

/* Generic sponge: absorb any number of chunks, finalize with a domain byte
 * (SG_SHA3_DOMAIN or SG_SHAKE_DOMAIN), then squeeze any number of bytes. */
typedef struct {
    uint64_t st[25];
    size_t rate;      /* bytes, multiple of 8, 8..200 */
    size_t pos;       /* byte offset inside the current rate block */
    int squeezing;
} sg_keccak;

/* rate is validated: if rate is 0, above 200 or not a multiple of 8 the
 * context is initialised with the SHA3-256 rate (136) so misuse cannot
 * corrupt memory. */
void sg_keccak_init(sg_keccak *k, size_t rate);
void sg_keccak_absorb(sg_keccak *k, const void *data, size_t len);
/* domain = SG_SHA3_DOMAIN (0x06) or SG_SHAKE_DOMAIN (0x1f).  Other values are
 * passed through masked to 0x7f after setting the pad10*1 final bit. */
void sg_keccak_finalize(sg_keccak *k, unsigned char domain);
/* May be called repeatedly; output is the continuous XOF stream. */
void sg_keccak_squeeze(sg_keccak *k, void *out, size_t len);

/* The raw permutation (for tests / teaching). */
void sg_keccak_f1600(uint64_t st[25]);

/* One-shot helpers.  NULL data is allowed only when len == 0. */
void sg_sha3_256(const void *data, size_t len, uint8_t out[32]);
void sg_sha3_512(const void *data, size_t len, uint8_t out[64]);
void sg_shake128(const void *data, size_t len, uint8_t *out, size_t outlen);
void sg_shake256(const void *data, size_t len, uint8_t *out, size_t outlen);

#endif /* SG_KECCAK_H */
