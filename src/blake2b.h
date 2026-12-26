/* blake2b.h — from-scratch BLAKE2b (RFC 7693), unkeyed and keyed. */
#ifndef SG_BLAKE2B_H
#define SG_BLAKE2B_H

#include <stddef.h>
#include <stdint.h>

#define SG_BLAKE2B_BLOCKBYTES 128u
#define SG_BLAKE2B_MAX_OUT 64u
#define SG_BLAKE2B_MAX_KEY 64u

typedef struct {
    uint64_t h[8];
    uint64_t t[2];
    uint8_t buf[128];
    size_t buflen;
    size_t outlen;
    int keyed;
} sg_blake2b_ctx;

/* outlen 1..64, keylen 0..64. Returns 0 on success, -1 on bad parameters. */
int sg_blake2b_init(sg_blake2b_ctx *c, size_t outlen,
                    const uint8_t *key, size_t keylen);
void sg_blake2b_update(sg_blake2b_ctx *c, const void *data, size_t len);
/* Writes c->outlen bytes to out; zeroizes the context. Returns 0, or -1 if
 * the context was not initialised for output. */
int sg_blake2b_final(sg_blake2b_ctx *c, uint8_t *out);

/* One-shot: outlen 1..64, key may be NULL with keylen 0. Returns 0/-1. */
int sg_blake2b(uint8_t *out, size_t outlen,
               const void *data, size_t len,
               const void *key, size_t keylen);

#endif /* SG_BLAKE2B_H */
