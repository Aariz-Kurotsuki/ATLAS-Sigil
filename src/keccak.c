/* keccak.c — Keccak-f[1600] permutation, SHA3-256/512, SHAKE128/256 (FIPS 202). */
#include "keccak.h"
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

#define ROTL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

static const uint64_t g_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};
static const unsigned char g_rotc[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
};
static const unsigned char g_piln[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
};

void sg_keccak_f1600(uint64_t st[25]) {
    int r, i, j;
    uint64_t t, bc[5];
    for (r = 0; r < 24; r++) {
        /* theta */
        for (i = 0; i < 5; i++)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ ROTL64(bc[(i + 1) % 5], 1);
            for (j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        /* rho + pi */
        t = st[1];
        for (i = 0; i < 24; i++) {
            j = g_piln[i];
            bc[0] = st[j];
            st[j] = ROTL64(t, g_rotc[i]);
            t = bc[0];
        }
        /* chi */
        for (j = 0; j < 25; j += 5) {
            for (i = 0; i < 5; i++) bc[i] = st[j + i];
            for (i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        /* iota */
        st[0] ^= g_rc[r];
    }
}

static size_t valid_rate(size_t rate) {
    if (rate < 8u || rate > 200u || (rate % 8u) != 0u) return SG_SHA3_256_RATE;
    return rate;
}

void sg_keccak_init(sg_keccak *k, size_t rate) {
    if (!k) return;
    memset(k->st, 0, sizeof(k->st));
    k->rate = valid_rate(rate);
    k->pos = 0;
    k->squeezing = 0;
}

static void xor_byte(sg_keccak *k, size_t idx, unsigned char b) {
    k->st[idx >> 3] ^= (uint64_t)b << (8u * (idx & 7u));
}

static unsigned char get_byte(const sg_keccak *k, size_t idx) {
    return (unsigned char)((k->st[idx >> 3] >> (8u * (idx & 7u))) & 0xffu);
}

void sg_keccak_absorb(sg_keccak *k, const void *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    size_t i;
    if (!k || (!p && len != 0) || k->squeezing) return;
    for (i = 0; i < len; i++) {
        xor_byte(k, k->pos, p[i]);
        k->pos++;
        if (k->pos == k->rate) {
            sg_keccak_f1600(k->st);
            k->pos = 0;
        }
    }
}

void sg_keccak_finalize(sg_keccak *k, unsigned char domain) {
    if (!k || k->squeezing) return;
    xor_byte(k, k->pos, (unsigned char)(domain & 0x7fu));   /* pad10*1 first bit */
    xor_byte(k, k->rate - 1u, 0x80u);                       /* final bit */
    sg_keccak_f1600(k->st);
    k->pos = 0;
    k->squeezing = 1;
}

void sg_keccak_squeeze(sg_keccak *k, void *out, size_t len) {
    unsigned char *p = (unsigned char *)out;
    size_t i;
    if (!k || (!p && len != 0) || !k->squeezing) return;
    for (i = 0; i < len; i++) {
        if (k->pos == k->rate) {
            sg_keccak_f1600(k->st);
            k->pos = 0;
        }
        p[i] = get_byte(k, k->pos);
        k->pos++;
    }
}

void sg_sha3_256(const void *data, size_t len, uint8_t out[32]) {
    sg_keccak k;
    sg_keccak_init(&k, SG_SHA3_256_RATE);
    sg_keccak_absorb(&k, data, len);
    sg_keccak_finalize(&k, SG_SHA3_DOMAIN);
    sg_keccak_squeeze(&k, out, 32);
    wipe(&k, sizeof(k));
}

void sg_sha3_512(const void *data, size_t len, uint8_t out[64]) {
    sg_keccak k;
    sg_keccak_init(&k, SG_SHA3_512_RATE);
    sg_keccak_absorb(&k, data, len);
    sg_keccak_finalize(&k, SG_SHA3_DOMAIN);
    sg_keccak_squeeze(&k, out, 64);
    wipe(&k, sizeof(k));
}

void sg_shake128(const void *data, size_t len, uint8_t *out, size_t outlen) {
    sg_keccak k;
    sg_keccak_init(&k, SG_SHAKE128_RATE);
    sg_keccak_absorb(&k, data, len);
    sg_keccak_finalize(&k, SG_SHAKE_DOMAIN);
    sg_keccak_squeeze(&k, out, outlen);
    wipe(&k, sizeof(k));
}

void sg_shake256(const void *data, size_t len, uint8_t *out, size_t outlen) {
    sg_keccak k;
    sg_keccak_init(&k, SG_SHAKE256_RATE);
    sg_keccak_absorb(&k, data, len);
    sg_keccak_finalize(&k, SG_SHAKE_DOMAIN);
    sg_keccak_squeeze(&k, out, outlen);
    wipe(&k, sizeof(k));
}
