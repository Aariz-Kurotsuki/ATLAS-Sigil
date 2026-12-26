/* test_keccak.c — known-answer tests for sg_keccak (FIPS 202).
 * Expected values were produced with Python 3 hashlib (sha3_256, sha3_512,
 * shake_128, shake_256), an independent implementation. */
#include "../src/keccak.h"
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

static void to_hex(const unsigned char *b, size_t n, char *out) {
    static const char hx[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) { out[2 * i] = hx[b[i] >> 4]; out[2 * i + 1] = hx[b[i] & 15]; }
    out[2 * n] = 0;
}

static void check_hex(const char *name, const unsigned char *got, size_t n, const char *want) {
    char hex[600];
    to_hex(got, n, hex);
    if (strcmp(hex, want) == 0) { g_pass++; }
    else { g_fail++; printf("  FAIL %s\n    got  %s\n    want %s\n", name, hex, want); }
}

static void check_sha3_256(const char *name, const void *m, size_t len, const char *want) {
    unsigned char out[32]; char label[128];
    sg_sha3_256(m, len, out);
    snprintf(label, sizeof(label), "sha3-256 %s", name);
    check_hex(label, out, 32, want);
}
static void check_sha3_512(const char *name, const void *m, size_t len, const char *want) {
    unsigned char out[64]; char label[128];
    sg_sha3_512(m, len, out);
    snprintf(label, sizeof(label), "sha3-512 %s", name);
    check_hex(label, out, 64, want);
}
static void check_shake128(const char *name, const void *m, size_t len, const char *want) {
    unsigned char out[32]; char label[128];
    sg_shake128(m, len, out, 32);
    snprintf(label, sizeof(label), "shake128-32 %s", name);
    check_hex(label, out, 32, want);
}
static void check_shake256(const char *name, const void *m, size_t len, const char *want) {
    unsigned char out[64]; char label[128];
    sg_shake256(m, len, out, 64);
    snprintf(label, sizeof(label), "shake256-64 %s", name);
    check_hex(label, out, 64, want);
}

int main(void) {
    static const char *M_ABC = "abc";
    static const char *M_TWO = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    unsigned char pat[1000];
    size_t i;
    for (i = 0; i < sizeof(pat); i++) pat[i] = (unsigned char)(i % 251u);

    check_sha3_256("empty", "", 0,
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    check_sha3_256("abc", M_ABC, 3,
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    check_sha3_256("twoblock", M_TWO, strlen(M_TWO),
        "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376");
    check_sha3_256("pat1000", pat, sizeof(pat),
        "48e66a01861d0eadaacdb7a6ae7db6b9ac79242ecced4154a9fbb33c4e3cc571");

    check_sha3_512("empty", "", 0,
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26");
    check_sha3_512("abc", M_ABC, 3,
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0");
    check_sha3_512("twoblock", M_TWO, strlen(M_TWO),
        "04a371e84ecfb5b8b77cb48610fca8182dd457ce6f326a0fd3d7ec2f1e91636dee691fbe0c985302ba1b0d8dc78c086346b533b49c030d99a27daf1139d6e75e");
    check_sha3_512("pat1000", pat, sizeof(pat),
        "b8030d306ae990bc794bfb3a6100f67851889d6c272257afac7d1077a18660d6ea8d0da5d2299c3ebaa0d34baf62cc58ac1fd4476506cf512a4897bb083a6fc4");

    check_shake128("empty", "", 0, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
    check_shake128("abc", M_ABC, 3, "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8");
    check_shake128("twoblock", M_TWO, strlen(M_TWO), "1a96182b50fb8c7e74e0a707788f55e98209b8d91fade8f32f8dd5cff7bf21f5");
    check_shake128("pat1000", pat, sizeof(pat), "a72440f7f5aa7c14c8e0187420611da7e2ba62f5bb2e88a91b9c9448cac30078");

    check_shake256("empty", "", 0, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be");
    check_shake256("abc", M_ABC, 3, "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4");
    check_shake256("twoblock", M_TWO, strlen(M_TWO), "4d8c2dd2435a0128eefbb8c36f6f87133a7911e18d979ee1ae6be5d4fd2e332940d8688a4e6a59aa8060f1f9bc996c05aca3c696a8b66279dc672c740bb224ec");
    check_shake256("pat1000", pat, sizeof(pat), "34833f03ed88bb5f083ce590c7ae5af93ede33e11f53c70e47916c7044746acbdca19a73ff13905e91f8dc25ce6e41ae59fe75441bd548dda9114aca1da71802");

    /* Streaming parity: chunked absorb + incremental squeeze == one-shot. */
    {
        unsigned char one[400], inc[400];
        unsigned char chunk[77];
        size_t off = 0, n;
        sg_keccak k;
        sg_shake256(pat, sizeof(pat), one, sizeof(one));
        sg_keccak_init(&k, SG_SHAKE256_RATE);
        while (off < sizeof(pat)) {
            n = sizeof(pat) - off; if (n > sizeof(chunk)) n = sizeof(chunk);
            memcpy(chunk, pat + off, n);
            sg_keccak_absorb(&k, chunk, n);
            off += n;
        }
        sg_keccak_finalize(&k, SG_SHAKE_DOMAIN);
        sg_keccak_squeeze(&k, inc, 1);
        sg_keccak_squeeze(&k, inc + 1, 199);
        sg_keccak_squeeze(&k, inc + 200, 200);
        if (memcmp(one, inc, sizeof(one)) == 0) g_pass++;
        else { g_fail++; printf("  FAIL streaming shake256 mismatch\n"); }
    }

    /* Chunk boundaries at exactly rate, rate-1, rate+1 for SHA3-256. */
    {
        static const size_t sizes[3] = { SG_SHA3_256_RATE - 1, SG_SHA3_256_RATE, SG_SHA3_256_RATE + 1 };
        int s;
        unsigned char buf[SG_SHA3_256_RATE + 1], a[32], b[32];
        for (i = 0; i < sizeof(buf); i++) buf[i] = (unsigned char)(i * 7u + 3u);
        for (s = 0; s < 3; s++) {
            sg_keccak k;
            size_t off;
            sg_sha3_256(buf, sizes[s], a);
            sg_keccak_init(&k, SG_SHA3_256_RATE);
            for (off = 0; off < sizes[s]; off++) sg_keccak_absorb(&k, buf + off, 1);
            sg_keccak_finalize(&k, SG_SHA3_DOMAIN);
            sg_keccak_squeeze(&k, b, 32);
            if (memcmp(a, b, 32) == 0) g_pass++;
            else { g_fail++; printf("  FAIL chunked sha3-256 size %zu\n", sizes[s]); }
        }
    }

    /* Invalid rate falls back to 136 and behaves as SHA3-256. */
    {
        sg_keccak k; unsigned char a[32], b[32];
        sg_keccak_init(&k, 0);
        sg_keccak_absorb(&k, "abc", 3);
        sg_keccak_finalize(&k, SG_SHA3_DOMAIN);
        sg_keccak_squeeze(&k, a, 32);
        sg_sha3_256("abc", 3, b);
        if (memcmp(a, b, 32) == 0 && k.rate == SG_SHA3_256_RATE) g_pass++;
        else { g_fail++; printf("  FAIL invalid-rate fallback\n"); }
        sg_keccak_init(&k, 201); if (k.rate == SG_SHA3_256_RATE) g_pass++; else g_fail++;
        sg_keccak_init(&k, 13);  if (k.rate == SG_SHA3_256_RATE) g_pass++; else g_fail++;
        sg_keccak_init(&k, 0); if (k.rate == SG_SHA3_256_RATE) g_pass++; else g_fail++;
    }

    printf("keccak tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
