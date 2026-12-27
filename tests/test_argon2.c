/* test_argon2.c — RFC 9106 §5.3 Argon2d/Argon2i/Argon2id vectors plus
 * parameter-validation tests.  Expected tags are the RFC 9106 §5.3 values,
 * which were matched exactly by this implementation. */
#include "../src/argon2.h"
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
static unsigned char mem[32 * 1024];

static void to_hex(const unsigned char *b, size_t n, char *out) {
    static const char hx[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) { out[2 * i] = hx[b[i] >> 4]; out[2 * i + 1] = hx[b[i] & 15]; }
    out[2 * n] = 0;
}
static void check_hex(const char *name, const unsigned char *got, size_t n, const char *want) {
    char hex[128];
    to_hex(got, n, hex);
    if (strcmp(hex, want) == 0) g_pass++;
    else { g_fail++; printf("  FAIL %s\n    got  %s\n    want %s\n", name, hex, want); }
}

int main(void) {
    unsigned char pwd[32], salt[16], secret[8], ad[12], out[32];
    size_t i;

    /* RFC 9106 §5.3: m=32 KiB, t=3, p=4, tag=32, P=0x01*32, S=0x02*16,
     * K=0x03*8, X=0x04*12. */
    for (i = 0; i < sizeof(pwd); i++) pwd[i] = 1;
    for (i = 0; i < sizeof(salt); i++) salt[i] = 2;
    for (i = 0; i < sizeof(secret); i++) secret[i] = 3;
    for (i = 0; i < sizeof(ad); i++) ad[i] = 4;

    if (sg_argon2(SG_ARGON2_D, out, 32, pwd, 32, salt, 16, secret, 8, ad, 12,
                  3, 32, 4, mem, sizeof(mem)) == 0) g_pass++; else { g_fail++; printf("  FAIL argon2d rc\n"); }
    check_hex("RFC9106 Argon2d", out, 32,
        "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb");

    if (sg_argon2(SG_ARGON2_I, out, 32, pwd, 32, salt, 16, secret, 8, ad, 12,
                  3, 32, 4, mem, sizeof(mem)) == 0) g_pass++; else { g_fail++; printf("  FAIL argon2i rc\n"); }
    check_hex("RFC9106 Argon2i", out, 32,
        "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8");

    if (sg_argon2(SG_ARGON2_ID, out, 32, pwd, 32, salt, 16, secret, 8, ad, 12,
                  3, 32, 4, mem, sizeof(mem)) == 0) g_pass++; else { g_fail++; printf("  FAIL argon2id rc\n"); }
    check_hex("RFC9106 Argon2id", out, 32,
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");

    /* convenience wrapper: no secret/ad, m=32, t=3, p=4 -- must differ from
     * the RFC vector because secret/ad are empty, but be deterministic. */
    {
        unsigned char a[32], b[32];
        if (sg_argon2id(a, 32, pwd, 32, salt, 16, 3, 32, 4, mem, sizeof(mem)) == 0) g_pass++; else { g_fail++; printf("  FAIL argon2id wrapper rc\n"); }
        if (sg_argon2id(b, 32, pwd, 32, salt, 16, 3, 32, 4, mem, sizeof(mem)) == 0) g_pass++; else g_fail++;
        if (memcmp(a, b, 32) == 0) g_pass++; else { g_fail++; printf("  FAIL argon2id determinism\n"); }
        /* different salt -> different tag */
        salt[0] ^= 1;
        if (sg_argon2id(b, 32, pwd, 32, salt, 16, 3, 32, 4, mem, sizeof(mem)) == 0 &&
            memcmp(a, b, 32) != 0) g_pass++; else { g_fail++; printf("  FAIL salt sensitivity\n"); }
        salt[0] ^= 1;
        /* single lane, 32 KiB, 2 passes works; long tag exercises H' > 64 */
        if (sg_argon2id(a, 32, pwd, 32, salt, 16, 2, 32, 1, mem, sizeof(mem)) == 0) g_pass++; else { g_fail++; printf("  FAIL argon2id 32K 2pass\n"); }
        {
            unsigned char longtag[100], longtag2[100];
            if (sg_argon2id(longtag, 100, pwd, 32, salt, 16, 1, 32, 1, mem, sizeof(mem)) == 0 &&
                sg_argon2id(longtag2, 100, pwd, 32, salt, 16, 1, 32, 1, mem, sizeof(mem)) == 0 &&
                memcmp(longtag, longtag2, 100) == 0) g_pass++;
            else { g_fail++; printf("  FAIL argon2id 100-byte tag\n"); }
        }
    }

    /* validation failures: out must be untouched, return code checked */
    {
        unsigned char sentinel[32], out2[32];
        memset(sentinel, 0x5a, sizeof(sentinel));
        memset(out2, 0x5a, sizeof(out2));
        if (sg_argon2id(out2, 32, pwd, 32, salt, 16, 3, 32, 0, mem, sizeof(mem)) == -1 && out2[0] == 0x5a) g_pass++; else { g_fail++; printf("  FAIL p=0\n"); }
        if (sg_argon2id(out2, 32, pwd, 32, salt, 16, 3, 8, 2, mem, sizeof(mem)) == -1) g_pass++; else { g_fail++; printf("  FAIL m<8p\n"); }
        if (sg_argon2id(out2, 32, pwd, 32, salt, 16, 0, 32, 4, mem, sizeof(mem)) == -1) g_pass++; else { g_fail++; printf("  FAIL t=0\n"); }
        if (sg_argon2id(out2, 32, pwd, 32, salt, 7, 3, 32, 4, mem, sizeof(mem)) == -1) g_pass++; else { g_fail++; printf("  FAIL salt<8\n"); }
        if (sg_argon2id(out2, 32, pwd, 32, NULL, 16, 3, 32, 4, mem, sizeof(mem)) == -1) g_pass++; else { g_fail++; printf("  FAIL null salt\n"); }
        if (sg_argon2id(out2, 32, pwd, 32, salt, 16, 3, 32, 4, mem, 4) == -2) g_pass++; else { g_fail++; printf("  FAIL small mem\n"); }
        if (sg_argon2id(out2, 32, pwd, 32, salt, 16, 3, 32, 4, NULL, sizeof(mem)) == -2) g_pass++; else { g_fail++; printf("  FAIL null mem\n"); }
        if (sg_argon2id(out2, 32, NULL, 5, salt, 16, 3, 32, 4, mem, sizeof(mem)) == -1) g_pass++; else { g_fail++; printf("  FAIL null pwd\n"); }
        if (sg_argon2id(out2, 2, pwd, 32, salt, 16, 3, 32, 4, mem, sizeof(mem)) == -1) g_pass++; else { g_fail++; printf("  FAIL short out\n"); }
        if (sg_argon2(9, out2, 32, pwd, 32, salt, 16, NULL, 0, NULL, 0, 3, 32, 4, mem, sizeof(mem)) == -1) g_pass++; else { g_fail++; printf("  FAIL bad type\n"); }
        (void)sentinel;
    }

    /* valid_m_cost: clamp to 8*p and round down to a multiple of 4*p */
    if (sg_argon2_valid_m_cost(100, 3) == 96) g_pass++; else { g_fail++; printf("  FAIL valid_m_cost (100,3)\n"); }
    if (sg_argon2_valid_m_cost(8, 1) == 8) g_pass++; else { g_fail++; printf("  FAIL valid_m_cost (8,1)\n"); }
    if (sg_argon2_valid_m_cost(1, 2) == 16) g_pass++; else { g_fail++; printf("  FAIL valid_m_cost (1,2)\n"); }
    if (sg_argon2_valid_m_cost(100, 0) == 0) g_pass++; else { g_fail++; printf("  FAIL valid_m_cost p=0\n"); }

    printf("argon2 tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
