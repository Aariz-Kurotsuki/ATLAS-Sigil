/* blake2b.c — BLAKE2b (RFC 7693) with keying and variable digest size. */
#include "blake2b.h"
#include <string.h>

static const uint64_t IV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static const uint8_t SIGMA[10][16] = {
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
    { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
    {  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
    {  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
    {  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
    { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
    { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
    {  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
    { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 }
};

#define ROTR64(x, n) ((uint64_t)(((x) >> (n)) | ((x) << (64 - (n)))))

static uint64_t load64le(const uint8_t *p) {
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8 * i);
    return v;
}
static void store64le(uint8_t *p, uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static void G(uint64_t v[16], int a, int b, int c, int d, uint64_t x, uint64_t y) {
    v[a] = v[a] + v[b] + x; v[d] = ROTR64(v[d] ^ v[a], 32);
    v[c] = v[c] + v[d];     v[b] = ROTR64(v[b] ^ v[c], 24);
    v[a] = v[a] + v[b] + y; v[d] = ROTR64(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d];     v[b] = ROTR64(v[b] ^ v[c], 63);
}

static void compress(sg_blake2b_ctx *c, const uint8_t block[128], int last) {
    uint64_t m[16], v[16];
    int i, r;
    for (i = 0; i < 16; i++) m[i] = load64le(block + 8 * i);
    for (i = 0; i < 8; i++) { v[i] = c->h[i]; v[i + 8] = IV[i]; }
    v[12] ^= c->t[0];
    v[13] ^= c->t[1];
    if (last) v[14] = ~v[14];
    for (r = 0; r < 12; r++) {
        const uint8_t *s = SIGMA[r % 10];
        G(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        G(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        G(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        G(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        G(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        G(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        G(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        G(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (i = 0; i < 8; i++) c->h[i] ^= v[i] ^ v[i + 8];
}

int sg_blake2b_init(sg_blake2b_ctx *c, size_t outlen,
                    const uint8_t *key, size_t keylen) {
    int i;
    if (!c || outlen == 0 || outlen > 64u || keylen > 64u) return -1;
    if (!key && keylen) return -1;
    memset(c, 0, sizeof(*c));
    for (i = 0; i < 8; i++) c->h[i] = IV[i];
    c->h[0] ^= 0x01010000ULL ^ ((uint64_t)keylen << 8) ^ (uint64_t)outlen;
    c->outlen = outlen;
    c->keyed = keylen != 0;
    if (keylen) {
        memcpy(c->buf, key, keylen);
        c->buflen = 128u;  /* key block is absorbed as the first block */
    }
    return 0;
}

void sg_blake2b_update(sg_blake2b_ctx *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    size_t fill;
    if (!c || (!p && len != 0) || len == 0) return;
    if (c->buflen + len > 128u) {
        fill = 128u - c->buflen;
        memcpy(c->buf + c->buflen, p, fill);
        c->t[0] += 128u;
        if (c->t[0] < 128u) c->t[1]++;
        compress(c, c->buf, 0);
        p += fill; len -= fill; c->buflen = 0;
        while (len > 128u) {
            c->t[0] += 128u;
            if (c->t[0] < 128u) c->t[1]++;
            compress(c, p, 0);
            p += 128; len -= 128u;
        }
    }
    memcpy(c->buf + c->buflen, p, len);
    c->buflen += len;
}

int sg_blake2b_final(sg_blake2b_ctx *c, uint8_t *out) {
    uint8_t full[64];
    size_t i;
    if (!c || !out || c->outlen == 0 || c->outlen > 64u) return -1;
    c->t[0] += (uint64_t)c->buflen;
    if (c->t[0] < (uint64_t)c->buflen) c->t[1]++;
    if (c->buflen < 128u) memset(c->buf + c->buflen, 0, 128u - c->buflen);
    compress(c, c->buf, 1);
    for (i = 0; i < 8; i++) store64le(full + 8 * i, c->h[i]);
    memcpy(out, full, c->outlen);
    memset(full, 0, sizeof(full));
    memset(c, 0, sizeof(*c));
    return 0;
}

int sg_blake2b(uint8_t *out, size_t outlen,
               const void *data, size_t len,
               const void *key, size_t keylen) {
    sg_blake2b_ctx c;
    if (!out) return -1;
    if (sg_blake2b_init(&c, outlen, (const uint8_t *)key, keylen) != 0) return -1;
    if (len) sg_blake2b_update(&c, data, len);
    return sg_blake2b_final(&c, out);
}
