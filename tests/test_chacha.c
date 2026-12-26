/* test_chacha.c — known-answer tests for chacha.c.
 * Vectors: RFC 8439 sections 2.3.2, 2.4.2, 2.5.2, 2.8.2 and
 * draft-irtf-cfrg-xchacha-03 sections 2.2.1 and A.1 (fetched from
 * rfc-editor.org / ietf.org archive, 2026-12-27). */
#include "../src/chacha.h"
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

static size_t unhex(const char *h, unsigned char *out, size_t cap) {
    size_t n = 0;
    while (*h) {
        int hi, lo;
        char c = *h++;
        if (c == ':' || c == ' ' || c == '\n') continue;
        hi = (c >= '0' && c <= '9') ? c - '0' : (c | 32) - 'a' + 10;
        c = *h++;
        if (c == ':' || c == ' ' || c == '\n') { while (*h == ':' || *h == ' ' || *h == '\n') h++; c = *h++; }
        lo = (c >= '0' && c <= '9') ? c - '0' : (c | 32) - 'a' + 10;
        if (n < cap) out[n++] = (unsigned char)((hi << 4) | lo);
    }
    return n;
}

static int eqhex(const char *what, const unsigned char *got, size_t n, const char *wanthex) {
    unsigned char want[512];
    size_t wn = unhex(wanthex, want, sizeof(want));
    if (wn == n && memcmp(got, want, n) == 0) { g_pass++; return 1; }
    g_fail++;
    printf("  FAIL %s (got %zu bytes, want %zu)\n    got ", what, n, wn);
    { size_t i; for (i = 0; i < n && i < 48; i++) printf("%02x", got[i]); printf("\n    want "); for (i = 0; i < wn && i < 48; i++) printf("%02x", want[i]); printf("\n"); }
    return 0;
}

static const char *PT_TEXT = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

int main(void) {
    unsigned char key[32], nonce12[12], nonce24[24], out[256], ct[256], tag[16];
    size_t i;

    /* §2.3.2 block function */
    {
        unsigned char keyb[32], nb[12], blk[64];
        for (i = 0; i < 32; i++) keyb[i] = (unsigned char)i;
        unhex("000000090000004a00000000", nb, 12);
        sg_chacha20_block(keyb, 1u, nb, blk);
        eqhex("RFC8439 2.3.2 block", blk, 64,
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
            "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e");
    }

    /* §2.4.2 encryption */
    {
        unsigned char kb[32], nb[12], c[256];
        size_t ptlen = strlen(PT_TEXT);
        for (i = 0; i < 32; i++) kb[i] = (unsigned char)i;
        unhex("000000000000004a00000000", nb, 12);
        if (sg_chacha20_xor(kb, 1u, nb, (const unsigned char *)PT_TEXT, c, ptlen) == 0) g_pass++; else g_fail++;
        eqhex("RFC8439 2.4.2 ciphertext", c, ptlen,
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
            "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
            "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
            "5af90bbf74a35be6b40b8eedf2785e42874d");
    }

    /* §2.5.2 Poly1305 */
    {
        unsigned char pkey[32], mac[16];
        unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", pkey, 32);
        sg_poly1305(pkey, (const unsigned char *)"Cryptographic Forum Research Group", 34, mac);
        eqhex("RFC8439 2.5.2 poly1305", mac, 16, "a8061dc1305136c6c22b8baf0c0127a9");
        if (sg_poly1305_verify(pkey, (const unsigned char *)"Cryptographic Forum Research Group", 34, mac) == 0) g_pass++; else { g_fail++; printf("  FAIL poly verify ok\n"); }
        mac[15] ^= 1;
        if (sg_poly1305_verify(pkey, (const unsigned char *)"Cryptographic Forum Research Group", 34, mac) == -1) g_pass++; else { g_fail++; printf("  FAIL poly verify bad\n"); }
        /* Poly1305 of the empty message is the pad s (key bytes 16..31). */
        sg_poly1305(pkey, (const unsigned char *)"", 0, mac);
        eqhex("RFC8439 poly1305 empty = pad", mac, 16, "0103808afb0db2fd4abff6af4149f51b");
    }

    /* §2.8.2 AEAD */
    {
        unsigned char kb[32], nb[12], ab[12], c[256], t[16], back[256];
        size_t ptlen = strlen(PT_TEXT);
        for (i = 0; i < 32; i++) kb[i] = (unsigned char)(0x80 + i);
        unhex("070000004041424344454647", nb, 12);
        unhex("50515253c0c1c2c3c4c5c6c7", ab, 12);
        if (sg_chacha20_poly1305_seal(kb, nb, ab, 12, (const unsigned char *)PT_TEXT, ptlen, c, t) == 0) g_pass++; else g_fail++;
        eqhex("RFC8439 2.8.2 ciphertext", c, ptlen,
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b6116");
        eqhex("RFC8439 2.8.2 tag", t, 16, "1ae10b594f09e26a7e902ecbd0600691");
        if (sg_chacha20_poly1305_open(kb, nb, ab, 12, c, ptlen, t, back) == 0 &&
            memcmp(back, PT_TEXT, ptlen) == 0) g_pass++; else { g_fail++; printf("  FAIL RFC8439 2.8.2 open\n"); }

        /* negative: tampered tag / ciphertext / aad -> -1 and pt untouched */
        memset(back, 0xAA, sizeof(back));
        t[0] ^= 0x80;
        if (sg_chacha20_poly1305_open(kb, nb, ab, 12, c, ptlen, t, back) == -1 && back[0] == 0xAA) g_pass++; else { g_fail++; printf("  FAIL tampered tag\n"); }
        t[0] ^= 0x80;
        c[5] ^= 0x01;
        if (sg_chacha20_poly1305_open(kb, nb, ab, 12, c, ptlen, t, back) == -1 && back[0] == 0xAA) g_pass++; else { g_fail++; printf("  FAIL tampered ct\n"); }
        c[5] ^= 0x01;
        ab[0] ^= 0x01;
        if (sg_chacha20_poly1305_open(kb, nb, ab, 12, c, ptlen, t, back) == -1) g_pass++; else { g_fail++; printf("  FAIL tampered aad\n"); }
        ab[0] ^= 0x01;
        if (sg_chacha20_poly1305_open(kb, nb, ab, 12, c, ptlen - 1, t, back) == -1) g_pass++; else { g_fail++; printf("  FAIL truncated ct\n"); }
        nb[11] ^= 0x01;
        if (sg_chacha20_poly1305_open(kb, nb, ab, 12, c, ptlen, t, back) == -1) g_pass++; else { g_fail++; printf("  FAIL wrong nonce\n"); }
    }

    /* XChaCha20 HChaCha20 §2.2.1 */
    {
        unsigned char kb[32], nb[16], sub[32];
        for (i = 0; i < 32; i++) kb[i] = (unsigned char)i;
        unhex("000000090000004a0000000031415927", nb, 16);
        sg_hchacha20(kb, nb, sub);
        eqhex("XChaCha 2.2.1 HChaCha20", sub, 32,
            "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");
    }

    /* XChaCha20-Poly1305 draft A.1 */
    {
        unsigned char kb[32], nb[24], ab[12], c[256], t[16], back[256];
        size_t ptlen = strlen(PT_TEXT);
        for (i = 0; i < 32; i++) kb[i] = (unsigned char)(0x80 + i);
        unhex("404142434445464748494a4b4c4d4e4f5051525354555657", nb, 24);
        unhex("50515253c0c1c2c3c4c5c6c7", ab, 12);
        if (sg_xchacha20_poly1305_seal(kb, nb, ab, 12, (const unsigned char *)PT_TEXT, ptlen, c, t) == 0) g_pass++; else g_fail++;
        eqhex("XChaCha A.1 ciphertext", c, ptlen,
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
            "21f9664c97637da9768812f615c68b13b52e");
        eqhex("XChaCha A.1 tag", t, 16, "c0875924c1c7987947deafd8780acf49");
        if (sg_xchacha20_poly1305_open(kb, nb, ab, 12, c, ptlen, t, back) == 0 &&
            memcmp(back, PT_TEXT, ptlen) == 0) g_pass++; else { g_fail++; printf("  FAIL XChaCha open\n"); }
        t[3] ^= 0x10;
        if (sg_xchacha20_poly1305_open(kb, nb, ab, 12, c, ptlen, t, back) == -1) g_pass++; else { g_fail++; printf("  FAIL XChaCha bad tag\n"); }
    }

    /* roundtrips: empty, 1 byte, 64, 65, 1000 bytes with AAD */
    {
        static const size_t lens[5] = { 0, 1, 64, 65, 1000 };
        int k;
        for (i = 0; i < 32; i++) key[i] = (unsigned char)(i * 13 + 5);
        for (i = 0; i < 24; i++) nonce24[i] = (unsigned char)(i * 7 + 1);
        for (k = 0; k < 5; k++) {
            size_t n = lens[k], j;
            static unsigned char big_pt[1000], big_ct[1000], big_back[1000], big_aad[37];
            for (j = 0; j < n; j++) big_pt[j] = (unsigned char)(j * 29 + 11);
            for (j = 0; j < sizeof(big_aad); j++) big_aad[j] = (unsigned char)(j * 3);
            if (sg_xchacha20_poly1305_seal(key, nonce24, big_aad, sizeof(big_aad), big_pt, n, big_ct, tag) != 0) { g_fail++; printf("  FAIL rt seal %zu\n", n); continue; }
            if (sg_xchacha20_poly1305_open(key, nonce24, big_aad, sizeof(big_aad), big_ct, n, tag, big_back) != 0 || (n && memcmp(big_pt, big_back, n) != 0)) { g_fail++; printf("  FAIL rt open %zu\n", n); }
            else g_pass++;
        }
    }

    /* in-place seal/open */
    {
        unsigned char buf[128], t2[16];
        for (i = 0; i < 32; i++) key[i] = (unsigned char)(i + 1);
        for (i = 0; i < 12; i++) nonce12[i] = (unsigned char)(i + 1);
        for (i = 0; i < sizeof(buf); i++) buf[i] = (unsigned char)i;
        if (sg_chacha20_poly1305_seal(key, nonce12, NULL, 0, buf, sizeof(buf), buf, t2) == 0 &&
            sg_chacha20_poly1305_open(key, nonce12, NULL, 0, buf, sizeof(buf), t2, buf) == 0) {
            int ok = 1; for (i = 0; i < sizeof(buf); i++) if (buf[i] != (unsigned char)i) ok = 0;
            if (ok) g_pass++; else { g_fail++; printf("  FAIL in-place content\n"); }
        } else { g_fail++; printf("  FAIL in-place call\n"); }
    }

    /* counter continuation: 100 bytes from counter 1 == block1[0..63] + block2[0..35] */
    {
        unsigned char b1[64], b2[64], ks[100], c[100], z[100];
        for (i = 0; i < 32; i++) key[i] = (unsigned char)(0xA0 + i);
        for (i = 0; i < 12; i++) nonce12[i] = (unsigned char)(0x50 + i);
        memset(z, 0, sizeof(z));
        sg_chacha20_block(key, 1u, nonce12, b1);
        sg_chacha20_block(key, 2u, nonce12, b2);
        memcpy(ks, b1, 64); memcpy(ks + 64, b2, 36);
        sg_chacha20_xor(key, 1u, nonce12, z, c, 100);
        if (memcmp(c, ks, 100) == 0) g_pass++; else { g_fail++; printf("  FAIL counter continuation\n"); }
        /* counter wrap guard: 129 bytes starting at 0xffffffff needs 3 blocks -> error */
        if (sg_chacha20_xor(key, 0xffffffffu, nonce12, z, c, 129) == -1) g_pass++; else { g_fail++; printf("  FAIL counter wrap guard\n"); }
        /* exactly one block (64 bytes) fits at counter 0xffffffff; 65 would wrap -> -1 */
        if (sg_chacha20_xor(key, 0xffffffffu, nonce12, z, c, 64) == 0) g_pass++; else { g_fail++; printf("  FAIL counter max one block\n"); }
        if (sg_chacha20_xor(key, 0xffffffffu, nonce12, z, c, 65) == -1) g_pass++; else { g_fail++; printf("  FAIL counter max overflow block\n"); }
    }

    /* bad arguments */
    {
        if (sg_chacha20_poly1305_seal(NULL, nonce12, NULL, 0, out, 1, ct, tag) == -2) g_pass++; else g_fail++;
        if (sg_chacha20_poly1305_open(key, nonce12, NULL, 0, NULL, 5, tag, out) == -2) g_pass++; else g_fail++;
        if (sg_poly1305_verify(key, NULL, 5, tag) == -1) g_pass++; else g_fail++;  /* NULL msg with len>0 must not verify */
    }

    printf("chacha tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
