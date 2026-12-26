#ifndef SIGIL_CORE_H
#define SIGIL_CORE_H

#include <stdint.h>

#define SIGIL_CORE_ROUNDS 16
#define SIGIL_CORE_BLOCK 32

/* Sigil Core v0: 32-byte permutation, 16 ARX rounds. */
void sigil_core(const uint8_t in[SIGIL_CORE_BLOCK],
                uint8_t out[SIGIL_CORE_BLOCK]);

#endif
