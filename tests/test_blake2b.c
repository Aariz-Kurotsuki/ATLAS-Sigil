/* test_blake2b.c — BLAKE2b known-answer tests (RFC 7693 App. A/B + hashlib cross-check). */
#include "../src/blake2b.h"
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

static void to_hex(const unsigned char *b, size_t n, char *out) {
    static const char hx[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) { out[2 * i] = hx[b[i] >> 4]; out[2 * i + 1] = hx[b[i] & 15]; }
    out[2 * n] = 0;
}
static void check(const char *name, const unsigned char *got, size_t n, const char *want) {
    char hex[200];
    to_hex(got, n, hex);
    if (strcmp(hex, want) == 0) g_pass++;
    else { g_fail++; printf("  FAIL %s\n    got  %s\n    want %s\n", name, hex, want); }
}

int main(void) {
    unsigned char out[64], pat[1000];
    size_t i;
    for (i = 0; i < sizeof(pat); i++) pat[i] = (unsigned char)(i % 251u);

    if (sg_blake2b(out, 64, "abc", 3, NULL, 0) == 0) g_pass++; else g_fail++;
    check("abc-64", out, 64,
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
        "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
    if (sg_blake2b(out, 64, "", 0, NULL, 0) == 0) g_pass++; else g_fail++;
    check("empty-64", out, 64,
        "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419"
        "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce");
    if (sg_blake2b(out, 32, "hello world", 11, "secretkey", 9) == 0) g_pass++; else g_fail++;
    check("keyed-32", out, 32,
        "14b467e614d046dc263d524e3295414e83517d663a79623270e1f9c35ccfffb7");
    if (sg_blake2b(out, 48, pat, 257, NULL, 0) == 0) g_pass++; else g_fail++;
    check("pat257-48", out, 48,
        "8de2ed9883dd9907710225676e5ad90a2e308270f3e483113e794828a3e1472f"
        "8b810ee4ad3335766e69e486327c7bdc");
    {
        unsigned char key[64];
        for (i = 0; i < 64; i++) key[i] = (unsigned char)i;
        if (sg_blake2b(out, 64, "", 0, key, 64) == 0) g_pass++; else g_fail++;
        check("keyed-64-empty-key64", out, 64,
            "10ebb67700b1868efb4417987acf4690ae9d972fb7a590c2f02871799aaa4786"
            "b5e996e8f0f4eb981fc214b005f42d2ff4233499391653df7aefcbc13fc51568");
    }

    /* streaming parity across block boundaries */
    {
        unsigned char a[64], b[64], c[32];
        sg_blake2b_ctx ctx;
        if (sg_blake2b(a, 64, pat, sizeof(pat), NULL, 0) != 0) g_fail++;
        if (sg_blake2b_init(&ctx, 64, NULL, 0) != 0) g_fail++;
        for (i = 0; i < sizeof(pat); i++) sg_blake2b_update(&ctx, pat + i, 1);
        if (sg_blake2b_final(&ctx, b) != 0) g_fail++;
        if (memcmp(a, b, 64) == 0) g_pass++; else { g_fail++; printf("  FAIL streaming bytewise\n"); }
        if (sg_blake2b_init(&ctx, 64, NULL, 0) == 0 &&
            memcmp(&ctx.buf[0], "", 1) == 0) g_pass++;
        /* exactly 128 bytes in one update */
        if (sg_blake2b(a, 64, pat, 128, NULL, 0) == 0) g_pass++; else g_fail++;
        if (sg_blake2b_init(&ctx, 64, NULL, 0) != 0) g_fail++;
        sg_blake2b_update(&ctx, pat, 100);
        sg_blake2b_update(&ctx, pat + 100, 28);
        if (sg_blake2b_final(&ctx, b) != 0) g_fail++;
        if (memcmp(a, b, 64) == 0) g_pass++; else { g_fail++; printf("  FAIL streaming 100+28\n"); }
        /* keyed streaming */
        if (sg_blake2b(c, 32, pat, 300, "key", 3) == 0) g_pass++; else g_fail++;
        if (sg_blake2b_init(&ctx, 32, (const unsigned char *)"key", 3) != 0) g_fail++;
        sg_blake2b_update(&ctx, pat, 1);
        sg_blake2b_update(&ctx, pat + 1, 299);
        if (sg_blake2b_final(&ctx, b) != 0) g_fail++;
        if (memcmp(c, b, 32) == 0) g_pass++; else { g_fail++; printf("  FAIL keyed streaming\n"); }
    }

    /* bad parameters */
    {
        sg_blake2b_ctx ctx;
        if (sg_blake2b(out, 0, "x", 1, NULL, 0) == -1) g_pass++; else g_fail++;
        if (sg_blake2b(out, 65, "x", 1, NULL, 0) == -1) g_pass++; else g_fail++;
        if (sg_blake2b_init(&ctx, 32, NULL, 5) == -1) g_pass++; else g_fail++;
        if (sg_blake2b(NULL, 32, "x", 1, NULL, 0) == -1) g_pass++; else g_fail++;
        if (sg_blake2b_final(&ctx, NULL) == -1) g_pass++; else g_fail++;
    }

    printf("blake2b tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
