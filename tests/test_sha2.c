/* test_sha2.c — known-answer tests for sha2.c.
 * Sources: FIPS 180-4 examples (empty, "abc", two-block), RFC 4231 HMAC
 * test cases 1-4, 6, 7, and RFC 5869 HKDF test cases 1-3.  Values were
 * independently cross-checked with Python 3 hashlib/hmac on 2026-12-27. */
#include "../src/sha2.h"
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
    char hex[300];
    to_hex(got, n, hex);
    if (strcmp(hex, want) == 0) g_pass++;
    else { g_fail++; printf("  FAIL %s\n    got  %s\n    want %s\n", name, hex, want); }
}

static void check256(const char *name, const void *m, size_t len, const char *want) {
    unsigned char out[32]; char label[128];
    sg_sha256(m, len, out);
    snprintf(label, sizeof(label), "sha256 %s", name);
    check_hex(label, out, 32, want);
}
static void check512(const char *name, const void *m, size_t len, const char *want) {
    unsigned char out[64]; char label[128];
    sg_sha512(m, len, out);
    snprintf(label, sizeof(label), "sha512 %s", name);
    check_hex(label, out, 64, want);
}
static void check_hmac256(const char *name, const void *k, size_t kl, const void *m, size_t ml, const char *want) {
    unsigned char out[32]; char label[128];
    sg_hmac_sha256(k, kl, m, ml, out);
    snprintf(label, sizeof(label), "hmac-sha256 %s", name);
    check_hex(label, out, 32, want);
}
static void check_hmac512(const char *name, const void *k, size_t kl, const void *m, size_t ml, const char *want) {
    unsigned char out[64]; char label[128];
    sg_hmac_sha512(k, kl, m, ml, out);
    snprintf(label, sizeof(label), "hmac-sha512 %s", name);
    check_hex(label, out, 64, want);
}
static void check_hkdf256(const char *name, const void *salt, size_t sl, const void *ikm, size_t il,
                          const void *info, size_t inl, uint8_t *out, size_t outlen, const char *want) {
    char label[128];
    if (sg_hkdf_sha256(salt, sl, ikm, il, info, inl, out, outlen) != 0) {
        g_fail++; printf("  FAIL hkdf-sha256 %s returned error\n", name); return;
    }
    snprintf(label, sizeof(label), "hkdf-sha256 %s", name);
    check_hex(label, out, outlen, want);
}
static void check_hkdf512(const char *name, const void *salt, size_t sl, const void *ikm, size_t il,
                          const void *info, size_t inl, uint8_t *out, size_t outlen, const char *want) {
    char label[128];
    if (sg_hkdf_sha512(salt, sl, ikm, il, info, inl, out, outlen) != 0) {
        g_fail++; printf("  FAIL hkdf-sha512 %s returned error\n", name); return;
    }
    snprintf(label, sizeof(label), "hkdf-sha512 %s", name);
    check_hex(label, out, outlen, want);
}

int main(void) {
    static const char *SUB = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    unsigned char pat[1000], pat130[130];
    size_t i;
    for (i = 0; i < sizeof(pat); i++) pat[i] = (unsigned char)(i % 251u);
    for (i = 0; i < sizeof(pat130); i++) pat130[i] = (unsigned char)(i % 251u);

    /* SHA-256 */
    check256("empty", "", 0,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check256("abc", "abc", 3,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    check256("twoblock", SUB, strlen(SUB),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    check256("pat130", pat130, sizeof(pat130),
        "8d39b60b9c767c58975b270c1d6b13c9b4507e5aee7ad496a3528e4c7f880721");
    check256("pat1000", pat, sizeof(pat),
        "4e4c294b331f7a2099a379bec34b9f9fc03dc46ab465d998f4d683da53487e6d");

    /* SHA-512 */
    check512("empty", "", 0,
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
    check512("abc", "abc", 3,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    check512("twoblock", SUB, strlen(SUB),
        "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c335"
        "96fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445");
    check512("pat130", pat130, sizeof(pat130),
        "90272b89212c81b9700897f611f13ac1d291c33a437000c1423336b4d962dd39"
        "ce23413160f023963e12f4ccf90d2762b31bfc6818ef865e8a7cbf918a94c1db");
    check512("pat1000", pat, sizeof(pat),
        "5096498d96f50f9a137c4db5b8b0cd38383ad55350fb5a98805fedc31fa1262f"
        "1f0cf4d6f12d7ecd8dedd933a4c9126344fe22e937a8ad35fdeae1e876ae698b");

    /* HMAC RFC 4231 */
    {
        unsigned char k1[20], k6[131], k3[20], k4[25], d3[50], d4[50];
        memset(k1, 0x0b, 20); memset(k6, 0xaa, 131);
        memset(k3, 0xaa, 20); memset(d3, 0xdd, 50);
        for (i = 0; i < 25; i++) k4[i] = (unsigned char)(i + 1);
        memset(d4, 0xcd, 50);
        check_hmac256("rfc4231-1", k1, 20, "Hi There", 8,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        check_hmac512("rfc4231-1", k1, 20, "Hi There", 8,
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
            "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");
        check_hmac256("rfc4231-2", "Jefe", 4, "what do ya want for nothing?", 28,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        check_hmac512("rfc4231-2", "Jefe", 4, "what do ya want for nothing?", 28,
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
            "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");
        check_hmac256("rfc4231-3", k3, 20, d3, 50,
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
        check_hmac512("rfc4231-3", k3, 20, d3, 50,
            "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39"
            "bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb");
        check_hmac256("rfc4231-4", k4, 25, d4, 50,
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
        check_hmac512("rfc4231-4", k4, 25, d4, 50,
            "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3db"
            "a91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd");
        check_hmac256("rfc4231-6", k6, 131, "Test Using Larger Than Block-Size Key - Hash Key First", 54,
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
        check_hmac512("rfc4231-6", k6, 131, "Test Using Larger Than Block-Size Key - Hash Key First", 54,
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352"
            "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598");
        check_hmac256("rfc4231-7", k6, 131,
            "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.", 152,
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
        check_hmac512("rfc4231-7", k6, 131,
            "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.", 152,
            "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944"
            "b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58");
    }

    /* HKDF RFC 5869 */
    {
        unsigned char ikm[80], salt[80], info[80], out[120];
        for (i = 0; i < 80; i++) ikm[i] = (unsigned char)i;
        for (i = 0; i < 80; i++) salt[i] = (unsigned char)(0x60 + i);
        for (i = 0; i < 80; i++) info[i] = (unsigned char)(0xb0 + i);
        {
            unsigned char ikm1[22]; memset(ikm1, 0x0b, 22);
            unsigned char salt1[13]; for (i = 0; i < 13; i++) salt1[i] = (unsigned char)i;
            unsigned char info1[10]; for (i = 0; i < 10; i++) info1[i] = (unsigned char)(0xf0 + i);
            check_hkdf256("rfc5869-1", salt1, 13, ikm1, 22, info1, 10, out, 42,
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
            check_hkdf256("rfc5869-3", NULL, 0, ikm1, 22, NULL, 0, out, 42,
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
            check_hkdf512("hkdf512-1", salt1, 13, ikm1, 22, info1, 10, out, 42,
                "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb");
        }
        check_hkdf256("rfc5869-2", salt, 80, ikm, 80, info, 80, out, 82,
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
            "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71c"
            "c30c58179ec3e87c14c01d5c1f3434f1d87");
        if (sg_hkdf_sha256(NULL, 0, ikm, 80, NULL, 0, out, 0) == -1) g_pass++; else { g_fail++; printf("  FAIL hkdf zero outlen\n"); }
        if (sg_hkdf_sha256(NULL, 0, NULL, 5, NULL, 0, out, 32) == -2) g_pass++; else { g_fail++; printf("  FAIL hkdf null ikm\n"); }
        {
            uint8_t big[256 * 32];
            if (sg_hkdf_sha256(NULL, 0, ikm, 80, NULL, 0, big, sizeof(big)) == -1) g_pass++;
            else { g_fail++; printf("  FAIL hkdf overlong\n"); }
        }
    }

    /* Streaming parity: chunked updates at awkward boundaries. */
    {
        unsigned char a[32], b[32], a5[64], b5[64];
        sg_sha256_ctx c2;
        sg_sha512_ctx c5;
        sg_sha256(pat, sizeof(pat), a);
        sg_sha256_init(&c2);
        for (i = 0; i < sizeof(pat); i += 37) {
            size_t n = sizeof(pat) - i; if (n > 37) n = 37;
            sg_sha256_update(&c2, pat + i, n);
        }
        sg_sha256_final(&c2, b);
        if (memcmp(a, b, 32) == 0) g_pass++; else { g_fail++; printf("  FAIL streaming sha256\n"); }

        sg_sha512(pat, sizeof(pat), a5);
        sg_sha512_init(&c5);
        for (i = 0; i < sizeof(pat); i += 113) {
            size_t n = sizeof(pat) - i; if (n > 113) n = 113;
            sg_sha512_update(&c5, pat + i, n);
        }
        sg_sha512_final(&c5, b5);
        if (memcmp(a5, b5, 64) == 0) g_pass++; else { g_fail++; printf("  FAIL streaming sha512\n"); }

        /* block boundary sizes around 55/56/64 for sha256 and 111/112/128 for sha512 */
        {
            static const size_t sz256[4] = { 55, 56, 63, 64 };
            static const size_t sz512[4] = { 111, 112, 127, 128 };
            unsigned char buf[200], h1[64], h2[64];
            int k;
            for (i = 0; i < sizeof(buf); i++) buf[i] = (unsigned char)(i * 11 + 7);
            for (k = 0; k < 4; k++) {
                sg_sha256(buf, sz256[k], h1);
                sg_sha256_init(&c2);
                sg_sha256_update(&c2, buf, sz256[k] / 2);
                sg_sha256_update(&c2, buf + sz256[k] / 2, sz256[k] - sz256[k] / 2);
                sg_sha256_final(&c2, h2);
                if (memcmp(h1, h2, 32) == 0) g_pass++; else { g_fail++; printf("  FAIL split sha256 %zu\n", sz256[k]); }

                sg_sha512(buf, sz512[k], h1);
                sg_sha512_init(&c5);
                sg_sha512_update(&c5, buf, 1);
                sg_sha512_update(&c5, buf + 1, sz512[k] - 1);
                sg_sha512_final(&c5, h2);
                if (memcmp(h1, h2, 64) == 0) g_pass++; else { g_fail++; printf("  FAIL split sha512 %zu\n", sz512[k]); }
            }
        }
    }

    /* ct_equal */
    {
        unsigned char x[4] = {1,2,3,4}, y[4] = {1,2,3,4};
        if (sg_ct_equal(x, y, 4) == 0) g_pass++; else g_fail++;
        y[3] = 5;
        if (sg_ct_equal(x, y, 4) == -1) g_pass++; else g_fail++;
        if (sg_ct_equal(NULL, y, 4) == -1) g_pass++; else g_fail++;
        if (sg_ct_equal(x, y, 0) == 0) g_pass++; else g_fail++;
    }

    printf("sha2 tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
