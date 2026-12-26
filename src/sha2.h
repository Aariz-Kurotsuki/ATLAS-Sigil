/* sha2.h — from-scratch SHA-256, SHA-512 (FIPS 180-4), HMAC (RFC 2104)
 * and HKDF (RFC 5869).  C99, no dependencies.  All symbols use sg_. */
#ifndef SG_SHA2_H
#define SG_SHA2_H

#include <stddef.h>
#include <stdint.h>

#define SG_SHA256_BLOCK 64u
#define SG_SHA256_DIGEST 32u
#define SG_SHA512_BLOCK 128u
#define SG_SHA512_DIGEST 64u

typedef struct {
    uint32_t h[8];
    uint64_t total;          /* bytes absorbed (mod 2^64) */
    uint8_t buf[64];
    size_t buflen;
} sg_sha256_ctx;

typedef struct {
    uint64_t h[8];
    uint64_t lo;             /* bytes absorbed, low 64 bits */
    uint64_t hi;             /* overflow beyond 2^64 bytes */
    uint8_t buf[128];
    size_t buflen;
} sg_sha512_ctx;

void sg_sha256_init(sg_sha256_ctx *c);
void sg_sha256_update(sg_sha256_ctx *c, const void *data, size_t len);
void sg_sha256_final(sg_sha256_ctx *c, uint8_t out[32]);
void sg_sha256(const void *data, size_t len, uint8_t out[32]);

void sg_sha512_init(sg_sha512_ctx *c);
void sg_sha512_update(sg_sha512_ctx *c, const void *data, size_t len);
void sg_sha512_final(sg_sha512_ctx *c, uint8_t out[64]);
void sg_sha512(const void *data, size_t len, uint8_t out[64]);

/* One-shot HMAC.  NULL key/msg allowed only with zero length. */
void sg_hmac_sha256(const void *key, size_t keylen, const void *msg, size_t msglen,
                    uint8_t out[32]);
void sg_hmac_sha512(const void *key, size_t keylen, const void *msg, size_t msglen,
                    uint8_t out[64]);

/* One-shot HKDF extract+expand.  Returns 0 on success, -1 if outlen is 0 or
 * exceeds 255 * hashlen (RFC 5869 limit), -2 on invalid pointers. */
int sg_hkdf_sha256(const void *salt, size_t saltlen,
                   const void *ikm, size_t ikmlen,
                   const void *info, size_t infolen,
                   uint8_t *out, size_t outlen);
int sg_hkdf_sha512(const void *salt, size_t saltlen,
                   const void *ikm, size_t ikmlen,
                   const void *info, size_t infolen,
                   uint8_t *out, size_t outlen);

/* Constant-time comparison for equal-length buffers.  Returns 0 equal, -1 not. */
int sg_ct_equal(const void *a, const void *b, size_t n);

#endif /* SG_SHA2_H */
