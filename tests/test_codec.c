#include "../src/codec.h"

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

int main(void) {
    char pair[2];
    uint8_t b;

    for (unsigned v = 0; v < 256; v++) {
        sigil_pair_encode((uint8_t)v, pair);
        check(sigil_alpha_index((unsigned char)pair[0]) >= 0, "encoded first char in alphabet");
        check(sigil_alpha_index((unsigned char)pair[1]) >= 0, "encoded second char in alphabet");
        check(sigil_pair_decode((unsigned char)pair[0], (unsigned char)pair[1], &b) == 0,
              "decode accepts encoded pair");
        check(b == v, "round trip byte value");
    }

    /* Known examples from docs/SPEC.md. */
    sigil_pair_encode(0, pair);
    check(pair[0] == 'A' && pair[1] == 'A', "byte 0 -> AA");
    sigil_pair_encode(1, pair);
    check(pair[0] == 'A' && pair[1] == 'P', "byte 1 -> AP");
    sigil_pair_encode(111, pair);
    check(pair[0] == 'a' && pair[1] == '1', "byte 111 -> a1");
    sigil_pair_encode(132, pair);
    check(pair[0] == 'f' && pair[1] == '6', "byte 132 -> f6");

    /* Exhaustively count valid pairs and check invalid pairs are rejected. */
    unsigned valid = 0;
    for (unsigned i = 0; i < SIGIL_ALPHA_LEN; i++) {
        for (unsigned j = 0; j < SIGIL_ALPHA_LEN; j++) {
            unsigned char c1 = (unsigned char)SIGIL_ALPHA[i];
            unsigned char c2 = (unsigned char)SIGIL_ALPHA[j];
            if (sigil_pair_decode(c1, c2, &b) == 0) {
                valid++;
                unsigned p = i * SIGIL_ALPHA_LEN + j;
                check(p % 15u == 0u && p / 15u <= 255u, "valid pair follows mapping rule");
            }
        }
    }
    check(valid == 256, "exactly 256 valid byte pairs");

    check(sigil_pair_decode('!', 'A', &b) != 0, "special character rejected");
    check(sigil_pair_decode('A', 'B', &b) != 0, "non-selected pair rejected");
    check(sigil_pair_decode('A', ' ', &b) != 0, "space rejected as pair char");

    if (failures) {
        fprintf(stderr, "codec tests: %d failure(s)\n", failures);
        return 1;
    }
    printf("codec tests: all passed\n");
    return 0;
}
