#include "codec.h"

#include <stddef.h>

static const char ALPHA[] = SIGIL_ALPHA;

int sigil_alpha_index(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return 26 + (int)(c - 'a');
    if (c >= '0' && c <= '9') return 52 + (int)(c - '0');
    return -1;
}

void sigil_pair_encode(uint8_t b, char out[2]) {
    unsigned p = 15u * (unsigned)b;
    out[0] = ALPHA[p / SIGIL_ALPHA_LEN];
    out[1] = ALPHA[p % SIGIL_ALPHA_LEN];
}

int sigil_pair_decode(unsigned char a, unsigned char b, uint8_t *out) {
    int ia = sigil_alpha_index(a);
    int ib = sigil_alpha_index(b);
    if (ia < 0 || ib < 0) return -1;
    unsigned p = (unsigned)ia * SIGIL_ALPHA_LEN + (unsigned)ib;
    if (p % 15u != 0u) return -1;
    unsigned v = p / 15u;
    if (v > 255u) return -1;
    *out = (uint8_t)v;
    return 0;
}
