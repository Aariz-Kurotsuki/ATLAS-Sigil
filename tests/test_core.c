#include "../src/core.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;

static void check(int cond, const char *what) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", what);
        failures++;
    }
}

static void hex(const uint8_t *p, size_t n, char *out) {
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2] = d[p[i] >> 4];
        out[i * 2 + 1] = d[p[i] & 15];
    }
    out[n * 2] = '\0';
}

static size_t popcount_diff(const uint8_t *a, const uint8_t *b) {
    size_t n = 0;
    for (size_t i = 0; i < SIGIL_CORE_BLOCK; i++) {
        uint8_t v = (uint8_t)(a[i] ^ b[i]);
        while (v) {
            n += (size_t)(v & 1u);
            v >>= 1;
        }
    }
    return n;
}

int main(void) {
    uint8_t zero[32] = {0};
    uint8_t out[32], out2[32];

    sigil_core(zero, out);
    sigil_core(zero, out2);
    check(memcmp(out, out2, 32) == 0, "core is deterministic");

    char h[65];
    hex(out, 32, h);
    check(strcmp(h,
        "efe40cba3df7af9bfbf49153907c0f87c297715c1009ede9a21e44b8ff32a3cd") == 0,
        "known answer for all-zero input");

    uint8_t seq[32];
    for (unsigned i = 0; i < 32; i++) seq[i] = (uint8_t)i;
    sigil_core(seq, out2);
    hex(out2, 32, h);
    check(strcmp(h,
        "bffce73c1d765b0fc3dd90148a7194f7d56bbb5f397ebc32565ff2f6f3858e00") == 0,
        "known answer for 00..1f input");

    /* One input bit flipped must change many output bits. */
    size_t min_hamming = 256;
    for (size_t bit = 0; bit < 256; bit++) {
        uint8_t in[32] = {0};
        in[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        sigil_core(in, out2);
        size_t d = popcount_diff(out, out2);
        if (d < min_hamming) min_hamming = d;
    }
    check(min_hamming >= 100, "avalanche: every single-bit flip changes >= 100 bits");

    /* The core must be a permutation: sample pairs and check no collision. */
    uint8_t seen[64][32];
    for (unsigned i = 0; i < 64; i++) {
        uint8_t in[32] = {0};
        in[0] = (uint8_t)i;
        sigil_core(in, seen[i]);
    }
    for (unsigned i = 0; i < 64; i++) {
        for (unsigned j = i + 1; j < 64; j++) {
            check(memcmp(seen[i], seen[j], 32) != 0, "distinct inputs give distinct outputs");
        }
    }

    if (failures) {
        fprintf(stderr, "core tests: %d failure(s)\n", failures);
        return 1;
    }
    printf("core tests: all passed (min avalanche = %zu bits)\n", min_hamming);
    return 0;
}
