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

static void test_legacy_v0(const uint8_t *seed, size_t seed_len,
                           const uint8_t *nonce) {
    uint8_t k_enc[32], k_mac[32], ct[512], pt[512], tag[16], tag2[16];
    char h[129];

    check(sigil_derive_keys_version(seed, seed_len, SIGIL_FORMAT_V0,
                                    k_enc, k_mac) == 0,
          "derive legacy v0 keys");
    hex(k_enc, 32, h);
    check(strcmp(h, "88f9c02476f8a3331cfe40fdc41066f57a096d430e76879c3f7318085eaa02e3") == 0,
          "legacy v0 k_enc");
    hex(k_mac, 32, h);
    check(strcmp(h, "38af0e293817c7822d66eb76aea0f3bd3f48e834f3455a6072b50bfcd83e6c45") == 0,
          "legacy v0 k_mac");

    encrypt_all(k_enc, k_mac, nonce, (const uint8_t *)"", 0, ct, tag);
    hex(tag, 16, h);
    check(strcmp(h, "932184c63e0b8685dd2ca2b0e677b2ba") == 0,
          "legacy v0 empty tag");

    static const uint8_t hello[] = "hello";
    encrypt_all(k_enc, k_mac, nonce, hello, 5, ct, tag);
    hex(ct, 5, h);
    check(strcmp(h, "ba136d0412") == 0, "legacy v0 hello ciphertext");
    hex(tag, 16, h);
    check(strcmp(h, "4a874b454e639c880beb4e632a6bc897") == 0,
          "legacy v0 hello tag");
    decrypt_all(k_enc, k_mac, nonce, ct, 5, pt, tag2);
    check(memcmp(pt, hello, 5) == 0, "legacy v0 hello decrypts");
    check(sigil_tag_equal(tag, tag2) == 1, "legacy v0 hello tag round trip");

    uint8_t range[64];
    for (unsigned i = 0; i < 64; i++) range[i] = (uint8_t)i;
    encrypt_all(k_enc, k_mac, nonce, range, 64, ct, tag);
    hex(ct, 64, h);
    check(strcmp(h,
        "d277036b79c7a8192873d3f05d3572e49ba6be2110e239c903c09f2fd9849c98"
        "e23d0345302d47faae81cbf295d03aeb81fcc82b71188ac5bba6f913736ff10a") == 0,
        "legacy v0 0..63 ciphertext");
    hex(tag, 16, h);
    check(strcmp(h, "ace744d323f85443e32050e8b9ab8953") == 0,
          "legacy v0 0..63 tag");
}

int main(void) {
    static const uint8_t seed[] = "Aa1_.xY9";
    static const uint8_t seed32[] = "Aa1_.xY9Aa1_.xY9Aa1_.xY9Aa1_.xY9";
    static const uint8_t bad_short[] = "short";
    static const uint8_t bad_char[] = "Aa1_.xY?";
    uint8_t k_enc[32], k_mac[32], k_enc2[32], k_mac2[32];
    char h[129];

    check(sigil_seed_valid(seed, 8) == 1, "valid 8-char seed accepted");
    check(sigil_seed_valid(seed32, 32) == 1, "valid 32-char seed accepted");
    check(sigil_seed_valid(bad_short, 5) == 0, "short seed rejected");
    check(sigil_seed_valid(bad_char, 8) == 0, "seed with '?' rejected");
    check(sigil_seed_valid(seed, 33) == 0, "seed longer than 32 rejected");
    check(sigil_seed_valid(NULL, 8) == 0, "NULL seed rejected");

    /* Nine bytes: one-byte length prefix plus the 8-byte seed. */
    uint8_t nonce[16];
    for (unsigned i = 0; i < 16; i++) nonce[i] = (uint8_t)i;

    test_legacy_v0(seed, 8, nonce);

    /* Current KDF: v0.1 seed-driven recipe (Candidate C). */
    check(sigil_derive_keys(seed, 8, k_enc, k_mac) == 0, "derive v0.1 keys");
    check(sigil_derive_keys_version(seed, 8, SIGIL_FORMAT_CURRENT,
                                    k_enc2, k_mac2) == 0,
          "derive current-version keys");
    check(memcmp(k_enc, k_enc2, 32) == 0 && memcmp(k_mac, k_mac2, 32) == 0,
          "default KDF is current version");
    check(sigil_derive_keys_version(seed, 8, 0x02u, k_enc2, k_mac2) != 0,
          "unknown format version rejected by KDF");
    check(sigil_derive_keys_version(bad_short, 5, SIGIL_FORMAT_V0,
                                    k_enc2, k_mac2) != 0,
          "invalid seed rejected by legacy KDF");

    hex(k_enc, 32, h);
    check(strcmp(h, "3415cd5f0885251447e582220dc0aed1447daf20e49584b769a4e1b51b0947a0") == 0,
          "v0.1 known k_enc");
    hex(k_mac, 32, h);
    check(strcmp(h, "c96ed16c69327617c0a10fa06f592d0c2209a4846adc019965c4de5238dc92bf") == 0,
          "v0.1 known k_mac");
    check(memcmp(k_enc, k_mac, 32) != 0, "enc and mac keys are domain-separated");

    check(sigil_derive_keys(seed, 8, k_enc2, k_mac2) == 0, "derive v0.1 again");
    check(memcmp(k_enc, k_enc2, 32) == 0 && memcmp(k_mac, k_mac2, 32) == 0,
          "v0.1 key derivation deterministic");

    uint8_t v0_enc[32], v0_mac[32];
    check(sigil_derive_keys_version(seed, 8, SIGIL_FORMAT_V0,
                                    v0_enc, v0_mac) == 0,
          "derive v0 keys for separation check");
    check(memcmp(k_enc, v0_enc, 32) != 0 && memcmp(k_mac, v0_mac, 32) != 0,
          "v0.1 keys differ from legacy v0 keys");

    /* Full-length seed KAT. */
    check(sigil_derive_keys(seed32, 32, k_enc2, k_mac2) == 0,
          "derive 32-char seed keys");
    hex(k_enc2, 32, h);
    check(strcmp(h, "cd9722391e699b225c8dd74bdbf12fddc2e56c778644acd2b7fb5b74e39cd141") == 0,
          "v0.1 32-char seed k_enc");
    hex(k_mac2, 32, h);
    check(strcmp(h, "ce8f7fdc89642ca6691bc1bb74d79a32a2af292e619761db8f951c62c000529c") == 0,
          "v0.1 32-char seed k_mac");

    static const uint8_t other_seed[] = "Bb2_.xY9";
    uint8_t ok2[32], om2[32];
    check(sigil_derive_keys(other_seed, 8, ok2, om2) == 0, "derive other seed");
    check(memcmp(k_enc, ok2, 32) != 0 && memcmp(k_mac, om2, 32) != 0,
          "different seed gives different keys");

    /* Every seed position and character order must matter. */
    uint8_t base_enc[32], base_mac[32], m_enc[32], m_mac[32], mut[32];
    check(sigil_derive_keys(seed32, 32, base_enc, base_mac) == 0,
          "derive mutation base");

    static const size_t remove_pos[] = { 0, 15, 31 };
    for (size_t ri = 0; ri < sizeof remove_pos / sizeof remove_pos[0]; ri++) {
        size_t p = remove_pos[ri];
        memcpy(mut, seed32, p);
        memcpy(mut + p, seed32 + p + 1, 31 - p);
        check(sigil_derive_keys(mut, 31, m_enc, m_mac) == 0,
              "derive seed with one char removed");
        check(memcmp(m_enc, base_enc, 32) != 0 || memcmp(m_mac, base_mac, 32) != 0,
              "removing a seed character changes keys");
    }

    static const size_t swap_pos[] = { 0, 15, 30 };
    for (size_t si = 0; si < sizeof swap_pos / sizeof swap_pos[0]; si++) {
        size_t p = swap_pos[si];
        memcpy(mut, seed32, 32);
        uint8_t t = mut[p];
        mut[p] = mut[p + 1];
        mut[p + 1] = t;
        check(sigil_derive_keys(mut, 32, m_enc, m_mac) == 0,
              "derive seed with swapped chars");
        check(memcmp(m_enc, base_enc, 32) != 0 || memcmp(m_mac, base_mac, 32) != 0,
              "swapping two seed characters changes keys");
    }

    for (size_t p = 0; p < 8; p++) {
        memcpy(mut, seed, 8);
        mut[p] = (mut[p] == (uint8_t)'A') ? (uint8_t)'B' : (uint8_t)'A';
        check(memcmp(mut, seed, 8) != 0, "mutation changes seed");
        check(sigil_derive_keys(mut, 8, m_enc, m_mac) == 0,
              "derive one-char mutation");
        check(memcmp(m_enc, k_enc, 32) != 0 || memcmp(m_mac, k_mac, 32) != 0,
              "one-character seed mutation changes keys");
    }

    /* Stream KATs with v0.1 keys. */
    uint8_t tag[16], tag2[16], ct[512], pt[512];
    static const uint8_t hello[] = "hello";
    encrypt_all(k_enc, k_mac, nonce, hello, 5, ct, tag);
    hex(ct, 5, h);
    check(strcmp(h, "3b81d39660") == 0, "v0.1 known ciphertext for hello");
    hex(tag, 16, h);
    check(strcmp(h, "a371a26456e66a583edd9816001e77cb") == 0,
          "v0.1 known tag for hello");

    decrypt_all(k_enc, k_mac, nonce, ct, 5, pt, tag2);
    check(memcmp(pt, hello, 5) == 0, "hello decrypts back");
    check(sigil_tag_equal(tag, tag2) == 1, "hello tag round trip");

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

    /* Known-answer for the 64-byte binary range 0..63. */
    uint8_t range[64];
    for (unsigned i = 0; i < 64; i++) range[i] = (uint8_t)i;
    encrypt_all(k_enc, k_mac, nonce, range, 64, ct, tag);
    hex(ct, 64, h);
    check(strcmp(h,
        "53e5bdf90ba2de6780ac3ee794d441d6c294e7d648993bc19b877e3dcdaf8d3c"
        "ab57f443117a6a7fbf65cebbf2e7548eb3937703eec352a8514e3785dc11c6ca") == 0,
        "v0.1 known ciphertext for 0..63");
    hex(tag, 16, h);
    check(strcmp(h, "d4ef7274e3b4854645ddd4c079f1d862") == 0,
          "v0.1 known tag for 0..63");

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
    check(SIGIL_SEED_GENERATED == 32u, "generated seed length is 32");
    check(sigil_random_seed(rseed, 8) == 0, "random seed 8");
    check(sigil_seed_valid(rseed, 8) == 1, "random seed is valid");
    check(sigil_random_seed(rseed2, 8) == 0, "random seed 8 again");
    check(memcmp(rseed, rseed2, 8) != 0, "random seeds differ");
    check(sigil_random_seed(rseed, SIGIL_SEED_GENERATED) == 0,
          "random generated-length seed");
    check(sigil_seed_valid(rseed, SIGIL_SEED_GENERATED) == 1,
          "random generated-length seed is valid");
    check(sigil_random_seed(rseed2, SIGIL_SEED_GENERATED) == 0,
          "random generated-length seed again");
    check(memcmp(rseed, rseed2, SIGIL_SEED_GENERATED) != 0,
          "generated-length random seeds differ");
    check(sigil_random_seed(rseed, 7) != 0, "random seed too short rejected");
    check(sigil_random_seed(rseed, 33) != 0, "random seed too long rejected");

    if (failures) {
        fprintf(stderr, "engine tests: %d failure(s)\n", failures);
        return 1;
    }
    printf("engine tests: all passed\n");
    return 0;
}
