#include "../src/engine.h"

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

static void encrypt_all(const uint8_t *k_enc, const uint8_t *k_mac,
                        const uint8_t *nonce, const uint8_t *pt, size_t n,
                        uint8_t *ct, uint8_t tag[16]) {
    sigil_stream st;
    sigil_stream_init(&st, k_enc, k_mac, nonce);
    check(sigil_stream_encrypt(&st, pt, n, ct) == 0, "stream encrypt");
    sigil_stream_tag(&st, tag);
}

static void decrypt_all(const uint8_t *k_enc, const uint8_t *k_mac,
                        const uint8_t *nonce, const uint8_t *ct, size_t n,
                        uint8_t *pt, uint8_t tag[16]) {
    sigil_stream st;
    sigil_stream_init(&st, k_enc, k_mac, nonce);
    check(sigil_stream_decrypt(&st, ct, n, pt) == 0, "stream decrypt");
    sigil_stream_tag(&st, tag);
}

int main(void) {
    static const uint8_t seed[] = "Aa1_.xY9";
    static const uint8_t bad_short[] = "short";
    static const uint8_t bad_char[] = "Aa1_.xY?";
    uint8_t k_enc[32], k_mac[32], k_enc2[32], k_mac2[32];

    check(sigil_seed_valid(seed, 8) == 1, "valid 8-char seed accepted");
    check(sigil_seed_valid(bad_short, 5) == 0, "short seed rejected");
    check(sigil_seed_valid(bad_char, 8) == 0, "seed with '?' rejected");

    check(sigil_derive_keys(seed, 8, k_enc, k_mac) == 0, "derive keys");
    check(sigil_derive_keys(seed, 8, k_enc2, k_mac2) == 0, "derive keys again");
    check(memcmp(k_enc, k_enc2, 32) == 0 && memcmp(k_mac, k_mac2, 32) == 0,
          "key derivation deterministic");

    char h[129];
    hex(k_enc, 32, h);
    check(strcmp(h, "88f9c02476f8a3331cfe40fdc41066f57a096d430e76879c3f7318085eaa02e3") == 0,
          "known k_enc");
    hex(k_mac, 32, h);
    check(strcmp(h, "38af0e293817c7822d66eb76aea0f3bd3f48e834f3455a6072b50bfcd83e6c45") == 0,
          "known k_mac");

    static const uint8_t other_seed[] = "Bb2_.xY9";
    uint8_t ok2[32], om2[32];
    check(sigil_derive_keys(other_seed, 8, ok2, om2) == 0, "derive other seed");
    check(memcmp(k_enc, ok2, 32) != 0 && memcmp(k_mac, om2, 32) != 0,
          "different seed gives different keys");

    uint8_t nonce[16];
    for (unsigned i = 0; i < 16; i++) nonce[i] = (uint8_t)i;

    /* Known-answer: empty plaintext. */
    uint8_t tag[16], tag2[16], ct[512], pt[512];
    encrypt_all(k_enc, k_mac, nonce, (const uint8_t *)"", 0, ct, tag);
    hex(tag, 16, h);
    check(strcmp(h, "932184c63e0b8685dd2ca2b0e677b2ba") == 0, "known tag for empty message");

    decrypt_all(k_enc, k_mac, nonce, ct, 0, pt, tag2);
    check(sigil_tag_equal(tag, tag2) == 1, "empty message tag round trip");

    /* Known-answer: "hello". */
    static const uint8_t hello[] = "hello";
    encrypt_all(k_enc, k_mac, nonce, hello, 5, ct, tag);
    hex(ct, 5, h);
    check(strcmp(h, "ba136d0412") == 0, "known ciphertext for hello");
    hex(tag, 16, h);
    check(strcmp(h, "4a874b454e639c880beb4e632a6bc897") == 0, "known tag for hello");

    decrypt_all(k_enc, k_mac, nonce, ct, 5, pt, tag2);
    check(memcmp(pt, hello, 5) == 0, "hello decrypts back");
    check(sigil_tag_equal(tag, tag2) == 1, "hello tag round trip");

    /* Known-answer: "ATLAS-Sigil". */
    static const uint8_t sigil[] = "ATLAS-Sigil";
    encrypt_all(k_enc, k_mac, nonce, sigil, 11, ct, tag);
    hex(ct, 11, h);
    check(strcmp(h, "93224d292eeffd774713b5") == 0, "known ciphertext for ATLAS-Sigil");
    hex(tag, 16, h);
    check(strcmp(h, "f8d4849c0a51e5a5ddc6ced8fb3231f1") == 0, "known tag for ATLAS-Sigil");

    /* Round trip for lengths around block boundaries, including binary bytes. */
    static const size_t lens[] = { 0, 1, 15, 16, 31, 32, 33, 63, 64, 65, 200 };
    for (size_t li = 0; li < sizeof lens / sizeof lens[0]; li++) {
        size_t n = lens[li];
        uint8_t input[256];
        for (size_t i = 0; i < n; i++) input[i] = (uint8_t)((i * 73u + 19u) & 0xffu);
        encrypt_all(k_enc, k_mac, nonce, input, n, ct, tag);
        decrypt_all(k_enc, k_mac, nonce, ct, n, pt, tag2);
        check(memcmp(pt, input, n) == 0, "binary round trip plaintext");
        check(sigil_tag_equal(tag, tag2) == 1, "binary round trip tag");
    }

    /* Known-answer for 64-byte binary range. */
    uint8_t range[64];
    for (unsigned i = 0; i < 64; i++) range[i] = (uint8_t)i;
    encrypt_all(k_enc, k_mac, nonce, range, 64, ct, tag);
    hex(ct, 64, h);
    check(strcmp(h,
        "d277036b79c7a8192873d3f05d3572e49ba6be2110e239c903c09f2fd9849c98"
        "e23d0345302d47faae81cbf295d03aeb81fcc82b71188ac5bba6f913736ff10a") == 0,
        "known ciphertext for 0..63");
    hex(tag, 16, h);
    check(strcmp(h, "ace744d323f85443e32050e8b9ab8953") == 0,
          "known tag for 0..63");

    /* Chunking must not change output. */
    uint8_t chunked[64], chunked_tag[16];
    sigil_stream cs;
    sigil_stream_init(&cs, k_enc, k_mac, nonce);
    for (unsigned i = 0; i < 64; i++) {
        check(sigil_stream_encrypt(&cs, range + i, 1, chunked + i) == 0, "chunk encrypt");
    }
    sigil_stream_tag(&cs, chunked_tag);
    check(memcmp(chunked, ct, 64) == 0, "chunked ciphertext matches one-shot");
    check(sigil_tag_equal(chunked_tag, tag) == 1, "chunked tag matches one-shot");

    /* Tamper: one flipped ciphertext bit, and truncated ciphertext. */
    uint8_t tampered[64];
    memcpy(tampered, ct, 64);
    tampered[0] ^= 0x01;
    uint8_t t_tag[16];
    sigil_stream ts;
    sigil_stream_init(&ts, k_enc, k_mac, nonce);
    sigil_stream_decrypt(&ts, tampered, 64, pt);
    sigil_stream_tag(&ts, t_tag);
    check(sigil_tag_equal(t_tag, tag) == 0, "flipped ciphertext bit rejected");

    sigil_stream_init(&ts, k_enc, k_mac, nonce);
    sigil_stream_decrypt(&ts, ct, 63, pt);
    sigil_stream_tag(&ts, t_tag);
    check(sigil_tag_equal(t_tag, tag) == 0, "truncated ciphertext rejected");

    /* Wrong nonce. */
    uint8_t nonce2[16];
    memcpy(nonce2, nonce, 16);
    nonce2[0] ^= 0x80;
    sigil_stream_init(&ts, k_enc, k_mac, nonce2);
    sigil_stream_decrypt(&ts, ct, 64, pt);
    sigil_stream_tag(&ts, t_tag);
    check(sigil_tag_equal(t_tag, tag) == 0, "wrong nonce rejected");

    /* Wrong seed. */
    sigil_stream_init(&ts, ok2, om2, nonce);
    sigil_stream_decrypt(&ts, ct, 64, pt);
    sigil_stream_tag(&ts, t_tag);
    check(sigil_tag_equal(t_tag, tag) == 0, "wrong seed rejected");

    /* Random seed generation: length, charset, and non-constant output. */
    uint8_t rseed[32], rseed2[32];
    check(sigil_random_seed(rseed, 8) == 0, "random seed 8");
    check(sigil_seed_valid(rseed, 8) == 1, "random seed is valid");
    check(sigil_random_seed(rseed2, 8) == 0, "random seed 8 again");
    check(memcmp(rseed, rseed2, 8) != 0, "random seeds differ");
    check(sigil_random_seed(rseed, 7) != 0, "random seed too short rejected");
    check(sigil_random_seed(rseed, 33) != 0, "random seed too long rejected");

    if (failures) {
        fprintf(stderr, "engine tests: %d failure(s)\n", failures);
        return 1;
    }
    printf("engine tests: all passed\n");
    return 0;
}
