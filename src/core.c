#include "core.h"

#include <stddef.h>

/* floor(2^64 / phi), the public golden-ratio constant. */
#define SIGIL_RC_BASE 0x9E3779B97F4A7C15ULL

static uint64_t rotl64(uint64_t x, unsigned n) {
    return (x << n) | (x >> (64u - n));
}

static uint64_t load_le64(const uint8_t *p) {
    return ((uint64_t)p[0])
         | ((uint64_t)p[1] << 8)
         | ((uint64_t)p[2] << 16)
         | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32)
         | ((uint64_t)p[5] << 40)
         | ((uint64_t)p[6] << 48)
         | ((uint64_t)p[7] << 56);
}

static void store_le64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32);
    p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48);
    p[7] = (uint8_t)(v >> 56);
}

static void mix(uint64_t *x, uint64_t *y, unsigned r) {
    *x += *y;
    *y = rotl64(*y ^ *x, r);
}

static void core_round(uint64_t s[4], uint64_t rc) {
    mix(&s[0], &s[1], 17);
    mix(&s[2], &s[3], 23);
    s[0] ^= rc;
    s[2] += rc;
    mix(&s[0], &s[3], 31);
    mix(&s[2], &s[1], 41);

    uint64_t t = s[0];
    s[0] = s[1];
    s[1] = s[2];
    s[2] = s[3];
    s[3] = t;
}

void sigil_core(const uint8_t in[SIGIL_CORE_BLOCK],
                uint8_t out[SIGIL_CORE_BLOCK]) {
    uint64_t s[4];
    for (size_t i = 0; i < 4; i++) {
        s[i] = load_le64(in + i * 8u);
    }

    uint64_t rc = SIGIL_RC_BASE;
    for (unsigned r = 0; r < SIGIL_CORE_ROUNDS; r++) {
        core_round(s, rc);
        rc += SIGIL_RC_BASE;
    }

    for (size_t i = 0; i < 4; i++) {
        store_le64(out + i * 8u, s[i]);
    }
}
