/* fuzz_keys.h - shared deterministic test identities and passphrase for the
 * libFuzzer target and its corpus generator.  Test-only; never used by the
 * shipped binaries and never real secrets. */
#ifndef SG_FUZZ_KEYS_H
#define SG_FUZZ_KEYS_H

#include <stddef.h>
#include <stdint.h>

#include "../src/sigil2.h"

#define FUZZ_PASS "fuzz-passphrase-2026"
#define FUZZ_PASS_LEN 20u
#define FUZZ_SELECTORS 7u

static inline void fuzz_fill_random(uint8_t out[SG2_ID_RANDOM_SIZE], unsigned base) {
    for (size_t i = 0; i < SG2_ID_RANDOM_SIZE; i++)
        out[i] = (uint8_t)(base + i * 7u);
}

static inline void fuzz_fill_bytes(uint8_t *out, size_t n, unsigned base) {
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(base + i * 31u);
}

#endif
