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

/* Build a pair-encoded envelope with an explicit header version and KDF. */
static char *make_envelope(uint8_t header_version, uint8_t kdf_version,
                           const uint8_t *seed, size_t seed_len,
                           const uint8_t nonce[SIGIL_NONCE_SIZE],
                           const uint8_t *plain, size_t plain_len,
                           size_t *text_len) {
    uint8_t k_enc[SIGIL_KEY_SIZE], k_mac[SIGIL_KEY_SIZE];
    if (sigil_derive_keys_version(seed, seed_len, kdf_version,
                                  k_enc, k_mac) != 0) {
        return NULL;
    }
    size_t payload_len = SIGIL_OVERHEAD + plain_len;
    uint8_t *payload = malloc(payload_len);
    char *text = malloc(payload_len * 2u + 1u);
    if (!payload || !text) {
        free(payload);
        free(text);
        sigil_wipe(k_enc, sizeof k_enc);
        sigil_wipe(k_mac, sizeof k_mac);
        return NULL;
    }

    payload[0] = 'A';
    payload[1] = 'S';
    payload[2] = header_version;
    memcpy(payload + 3, nonce, SIGIL_NONCE_SIZE);

    sigil_stream st;
    sigil_stream_init(&st, k_enc, k_mac, nonce);
    if (sigil_stream_encrypt(&st, plain, plain_len,
                             payload + SIGIL_HEADER_SIZE) != 0) {
        free(payload);
        free(text);
        sigil_wipe(&st, sizeof st);
        sigil_wipe(k_enc, sizeof k_enc);
        sigil_wipe(k_mac, sizeof k_mac);
        return NULL;
    }
    sigil_stream_tag(&st, payload + SIGIL_HEADER_SIZE + plain_len);

    for (size_t i = 0; i < payload_len; i++) {
        sigil_pair_encode(payload[i], text + 2u * i);
    }
    text[payload_len * 2u] = '\0';
    *text_len = payload_len * 2u;

    sigil_wipe(&st, sizeof st);
    free(payload);
    sigil_wipe(k_enc, sizeof k_enc);
    sigil_wipe(k_mac, sizeof k_mac);
    return text;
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

    /* New ciphertext advertises the v0.1 format version. */
    uint8_t version_byte = 0xff;
    if (ct) {
        check(sigil_pair_decode((unsigned char)ct[4], (unsigned char)ct[5],
                                &version_byte) == 0,
              "decode envelope version pair");
    }
    check(version_byte == SIGIL_FORMAT_CURRENT, "new envelope uses format 0x01");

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

    /* Legacy v0 envelopes still decrypt with the same seed. */
    uint8_t nonce[SIGIL_NONCE_SIZE];
    for (unsigned i = 0; i < SIGIL_NONCE_SIZE; i++) nonce[i] = (uint8_t)i;
    size_t old_len = 0;
    char *old_ct = make_envelope(SIGIL_FORMAT_V0, SIGIL_FORMAT_V0,
                                 seed, 8, nonce,
                                 (const uint8_t *)"legacy hello", 12, &old_len);
    check(old_ct != NULL, "build legacy v0 envelope");
    if (old_ct) {
        check(sigil_message_decrypt(seed, 8, old_ct, old_len, &pt, &pt_len) == 0,
              "decrypt legacy v0 envelope");
        check(pt && pt_len == 12 && memcmp(pt, "legacy hello", 12) == 0,
              "legacy v0 plaintext round trip");
        free(pt);
        pt = NULL;
        check(sigil_message_decrypt(other_seed, 8, old_ct, old_len,
                                    &pt, &pt_len) != 0,
              "legacy v0 envelope rejects wrong seed");
        free(old_ct);
    }

    /* Version byte selects the KDF: mismatched or unknown versions fail closed. */
    size_t bad_len = 0;
    char *mismatch1 = make_envelope(SIGIL_FORMAT_V01, SIGIL_FORMAT_V0,
                                    seed, 8, nonce,
                                    (const uint8_t *)"hello", 5, &bad_len);
    check(mismatch1 != NULL, "build version-1 header with legacy KDF");
    if (mismatch1) {
        check(sigil_message_decrypt(seed, 8, mismatch1, bad_len,
                                    &pt, &pt_len) != 0,
              "header version 1 does not accept legacy v0 tag");
        check(pt == NULL, "version mismatch leaves no plaintext");
        free(mismatch1);
    }
    char *mismatch0 = make_envelope(SIGIL_FORMAT_V0, SIGIL_FORMAT_V01,
                                    seed, 8, nonce,
                                    (const uint8_t *)"hello", 5, &bad_len);
    check(mismatch0 != NULL, "build version-0 header with v0.1 KDF");
    if (mismatch0) {
        check(sigil_message_decrypt(seed, 8, mismatch0, bad_len,
                                    &pt, &pt_len) != 0,
              "header version 0 does not accept v0.1 tag");
        check(pt == NULL, "legacy version mismatch leaves no plaintext");
        free(mismatch0);
    }
    char *unknown = make_envelope(0x02u, SIGIL_FORMAT_V01,
                                  seed, 8, nonce,
                                  (const uint8_t *)"hello", 5, &bad_len);
    check(unknown != NULL, "build unknown-version envelope");
    if (unknown) {
        check(sigil_message_decrypt(seed, 8, unknown, bad_len,
                                    &pt, &pt_len) != 0,
              "unknown envelope version rejected");
        check(pt == NULL, "unknown version leaves no plaintext");
        free(unknown);
    }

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
