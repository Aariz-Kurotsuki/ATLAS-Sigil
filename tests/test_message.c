#include "../src/codec.h"
#include "../src/engine.h"
#include "../src/message.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

static void check(int cond, const char *what) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", what);
        failures++;
    }
}

int main(void) {
    static const uint8_t seed[] = "Aa1_.xY9";
    static const uint8_t other_seed[] = "Bb2_.xY9";

    char *ct = NULL;
    size_t ct_len = 0;
    uint8_t *pt = NULL;
    size_t pt_len = 0;

    check(sigil_message_encrypt(seed, 8, (const uint8_t *)"hello", 5,
                                &ct, &ct_len) == 0,
          "encrypt hello");
    check(ct && ct_len == 2u * (SIGIL_OVERHEAD + 5u), "ciphertext length");
    for (size_t i = 0; i < ct_len; i++) {
        check(sigil_alpha_index((unsigned char)ct[i]) >= 0, "ciphertext alphabet");
    }

    check(sigil_message_decrypt(seed, 8, ct, ct_len, &pt, &pt_len) == 0,
          "decrypt hello");
    check(pt && pt_len == 5 && memcmp(pt, "hello", 5) == 0, "round trip hello");
    free(pt);
    pt = NULL;

    /* Whitespace in ciphertext is ignored. */
    char *pretty = malloc(ct_len * 2 + 4);
    check(pretty != NULL, "alloc pretty");
    if (pretty) {
        size_t j = 0;
        for (size_t i = 0; i < ct_len; i++) {
            if (i > 0 && i % 40u == 0) pretty[j++] = '\n';
            pretty[j++] = ct[i];
        }
        pretty[j] = '\0';
        check(sigil_message_decrypt(seed, 8, pretty, j, &pt, &pt_len) == 0,
              "decrypt with whitespace");
        check(pt && pt_len == 5 && memcmp(pt, "hello", 5) == 0,
              "whitespace round trip");
        free(pt);
        pt = NULL;
        free(pretty);
    }

    /* Fresh nonce: two encryptions differ. */
    char *ct2 = NULL;
    size_t ct2_len = 0;
    check(sigil_message_encrypt(seed, 8, (const uint8_t *)"hello", 5,
                                &ct2, &ct2_len) == 0,
          "encrypt hello again");
    check(ct2 && ct2_len == ct_len && strcmp(ct, ct2) != 0,
          "fresh nonce changes ciphertext");
    free(ct2);

    /* Wrong seed fails. */
    check(sigil_message_decrypt(other_seed, 8, ct, ct_len, &pt, &pt_len) != 0,
          "wrong seed rejected");
    check(pt == NULL, "wrong seed leaves no plaintext");

    /* Tampered ciphertext fails. */
    char *tampered = strdup(ct);
    check(tampered != NULL, "alloc tampered");
    if (tampered) {
        tampered[ct_len - 1] = tampered[ct_len - 1] == 'A' ? 'B' : 'A';
        check(sigil_message_decrypt(seed, 8, tampered, ct_len, &pt, &pt_len) != 0,
              "tampered ciphertext rejected");
        check(pt == NULL, "tampered ciphertext leaves no plaintext");
        free(tampered);
    }

    /* Truncation and invalid pair. */
    check(sigil_message_decrypt(seed, 8, ct, ct_len - 2, &pt, &pt_len) != 0,
          "truncated ciphertext rejected");
    check(sigil_message_decrypt(seed, 8, "ABABABABABAB", 12, &pt, &pt_len) != 0,
          "invalid pair rejected");
    check(sigil_message_decrypt(seed, 8, "!!!!", 4, &pt, &pt_len) != 0,
          "invalid character rejected");
    free(ct);

    /* Empty message. */
    ct = NULL;
    ct_len = 0;
    check(sigil_message_encrypt(seed, 8, (const uint8_t *)"", 0, &ct, &ct_len) == 0,
          "encrypt empty");
    check(ct && ct_len == 2u * SIGIL_OVERHEAD, "empty ciphertext length");
    check(sigil_message_decrypt(seed, 8, ct, ct_len, &pt, &pt_len) == 0,
          "decrypt empty");
    check(pt && pt_len == 0, "empty round trip");
    free(pt);
    pt = NULL;
    free(ct);

    /* Binary bytes including NUL and 0xFF. */
    uint8_t binary[256];
    for (unsigned i = 0; i < 256; i++) binary[i] = (uint8_t)i;
    ct = NULL;
    ct_len = 0;
    check(sigil_message_encrypt(seed, 8, binary, sizeof binary, &ct, &ct_len) == 0,
          "encrypt binary");
    check(sigil_message_decrypt(seed, 8, ct, ct_len, &pt, &pt_len) == 0,
          "decrypt binary");
    check(pt && pt_len == sizeof binary && memcmp(pt, binary, sizeof binary) == 0,
          "binary round trip");
    free(pt);
    free(ct);

    check(sigil_message_encrypt((const uint8_t *)"short", 5,
                                (const uint8_t *)"x", 1, &ct, &ct_len) != 0,
          "invalid seed rejected");

    if (failures) {
        fprintf(stderr, "message tests: %d failure(s)\n", failures);
        return 1;
    }
    printf("message tests: all passed\n");
    return 0;
}
