/* test_sigil2.c — ATLAS-Sigil v2 envelope tests.
 * Deterministic vectors here are SELF-GENERATED regression vectors, not
 * external KATs: primitives themselves are covered by official RFC/NIST
 * vectors in the other test files. */
#define _POSIX_C_SOURCE 200809L
#include "../src/sigil2.h"
#include "../src/sha2.h"
#include "../src/chacha.h"
#include "../src/argon2.h"
#include "../src/curve25519.h"
#include "../src/mlkem.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CH SG2_CHUNK_SIZE

static int g_pass = 0, g_fail = 0;

static void check(int cond, const char *name) {
    if (cond) g_pass++;
    else { g_fail++; printf("  FAIL %s\n", name); }
}

static int write_full(int fd, const uint8_t *b, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, b, n);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        b += (size_t)w; n -= (size_t)w;
    }
    return 0;
}

static int tmp_fd(void) {
    const char *dir = getenv("TMPDIR");
    char tmpl[512];
    int fd;
    if (!dir || !*dir) dir = "/tmp";
    if (snprintf(tmpl, sizeof tmpl, "%s/sigil2test.XXXXXX", dir) >= (int)sizeof tmpl) return -1;
    fd = mkstemp(tmpl);
    if (fd < 0) return -1;
    (void)unlink(tmpl);
    return fd;
}

static int read_all(int fd, uint8_t **out, size_t *outlen) {
    struct stat st;
    uint8_t *buf;
    size_t got = 0;
    *out = NULL; *outlen = 0;
    if (fstat(fd, &st) != 0 || st.st_size < 0) return -1;
    buf = malloc((size_t)st.st_size + 1);
    if (!buf) return -1;
    if (lseek(fd, 0, SEEK_SET) == (off_t)-1) { free(buf); return -1; }
    while (got < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + got, (size_t)st.st_size - got);
        if (r < 0) { if (errno == EINTR) continue; free(buf); return -1; }
        if (r == 0) break;
        got += (size_t)r;
    }
    buf[got] = 0;
    *out = buf; *outlen = got;
    return got == (size_t)st.st_size ? 0 : -1;
}

static int seal_buf(const uint8_t *pt, size_t ptlen, const sg2_options *opt,
                    const uint8_t *rnd, size_t rlen,
                    uint8_t **out, size_t *outlen, char *err, size_t errn) {
    int in = tmp_fd(), ofd = tmp_fd(), rc;
    *out = NULL; *outlen = 0;
    if (in < 0 || ofd < 0) { if (in >= 0) close(in); if (ofd >= 0) close(ofd); return -1; }
    if (ptlen && write_full(in, pt, ptlen) != 0) { close(in); close(ofd); return -1; }
    if (lseek(in, 0, SEEK_SET) == (off_t)-1) { close(in); close(ofd); return -1; }
    rc = sg2_seal_fd(in, ofd, opt, rnd, rlen, err, errn);
    if (rc == 0 && read_all(ofd, out, outlen) != 0) rc = -1;
    close(in); close(ofd);
    return rc;
}

static int open_buf(const uint8_t *ct, size_t ctlen, const sg2_options *opt,
                    uint8_t **out, size_t *outlen, char *err, size_t errn) {
    int in = tmp_fd(), ofd = tmp_fd(), rc;
    *out = NULL; *outlen = 0;
    if (in < 0 || ofd < 0) { if (in >= 0) close(in); if (ofd >= 0) close(ofd); return -1; }
    if (ctlen && write_full(in, ct, ctlen) != 0) { close(in); close(ofd); return -1; }
    if (lseek(in, 0, SEEK_SET) == (off_t)-1) { close(in); close(ofd); return -1; }
    rc = sg2_open_fd(in, ofd, opt, err, errn);
    if (rc == 0 && read_all(ofd, out, outlen) != 0) rc = -1;
    close(in); close(ofd);
    return rc;
}

static void fill_pattern(uint8_t *b, size_t n, unsigned seed) {
    size_t i;
    unsigned x = seed * 2654435761u + 1u;
    for (i = 0; i < n; i++) {
        x = x * 1664525u + 1013904223u;
        b[i] = (uint8_t)(x >> 24);
    }
}

/* --- identity tests --- */
static void test_identities(sg2_secret_id *sec_a, sg2_public_id *pub_a,
                            sg2_secret_id *sec_b, sg2_public_id *pub_b) {
    uint8_t rnd_a[SG2_ID_RANDOM_SIZE], rnd_b[SG2_ID_RANDOM_SIZE];
    sg2_public_id derived, decoded_pub;
    sg2_secret_id decoded_sec;
    uint8_t buf[SG2_ID_SECRET_SIZE > SG2_ID_PUBLIC_SIZE ? SG2_ID_SECRET_SIZE : SG2_ID_PUBLIC_SIZE];
    int i;
    for (i = 0; i < (int)SG2_ID_RANDOM_SIZE; i++) { rnd_a[i] = (uint8_t)(i * 7 + 3); rnd_b[i] = (uint8_t)(i * 11 + 5); }
    check(sg2_id_generate(sec_a, pub_a, rnd_a) == 0, "id generate A");
    check(sg2_id_generate(sec_b, pub_b, rnd_b) == 0, "id generate B");
    check(sg2_id_public_from_secret(&derived, sec_a) == 0 &&
          memcmp(&derived, pub_a, sizeof derived) == 0, "public derived from secret matches");
    check(memcmp(pub_a->ed_pub, pub_b->ed_pub, 32) != 0, "distinct identities");

    check(sg2_secret_id_encode(buf, sec_a) == SG2_ID_SECRET_SIZE, "secret encode size");
    check(sg2_secret_id_decode(&decoded_sec, buf, SG2_ID_SECRET_SIZE) == 0 &&
          memcmp(&decoded_sec, sec_a, sizeof decoded_sec) == 0, "secret encode/decode roundtrip");
    buf[0] = 'X';
    check(sg2_secret_id_decode(&decoded_sec, buf, SG2_ID_SECRET_SIZE) == -1, "secret bad magic");
    check(sg2_secret_id_decode(&decoded_sec, buf, SG2_ID_SECRET_SIZE - 1) == -1, "secret short rejected");

    check(sg2_public_id_encode(buf, pub_a) == SG2_ID_PUBLIC_SIZE, "public encode size");
    check(sg2_public_id_decode(&decoded_pub, buf, SG2_ID_PUBLIC_SIZE) == 0 &&
          memcmp(&decoded_pub, pub_a, sizeof decoded_pub) == 0, "public encode/decode roundtrip");
    buf[4] = 2;
    check(sg2_public_id_decode(&decoded_pub, buf, SG2_ID_PUBLIC_SIZE) == -1, "public bad version");
    check(sg2_public_id_decode(&decoded_pub, NULL, SG2_ID_PUBLIC_SIZE) == -1, "public NULL rejected");
}

/* --- seed mode tests --- */
static void test_seed_mode(void) {
    static const uint8_t pass[] = "correct horse battery staple";
    static const uint8_t pass2[] = "correct horse battery stapl3";
    const uint8_t *rnd = (const uint8_t *)"0123456789abcdef";
    sg2_options opt, oopt;
    uint8_t *ct = NULL, *pt = NULL, *ct2 = NULL, *pt2 = NULL;
    size_t ctlen = 0, ptlen = 0, ct2len = 0;
    char err[160];
    uint8_t digest[32];
    char hexbuf[65];
    static const char expect_hex[] = "6c9b9edaeef9565490b5c1ef6765a5b25236d49129396d82f8efbdd3e844d4cf";

    sg2_options_init(&opt);
    opt.passphrase = pass;
    opt.passphrase_len = sizeof pass - 1;
    opt.argon_m_kib = 8192;
    opt.argon_t = 1;
    opt.argon_p = 1;
    oopt = opt;

    /* deterministic regression vector: fixed pass/random/params/plaintext */
    {
        static const char msg[] = "ATLAS-Sigil v2 regression vector\n";
        check(seal_buf((const uint8_t *)msg, sizeof msg - 1, &opt, rnd, 16,
                       &ct, &ctlen, err, sizeof err) == 0, "seed seal deterministic");
        check(ctlen > SG2_SEED_HDR_SIZE + 16 && ctlen < 200, "seed envelope size");
        check(ct[0] == 'A' && ct[1] == 'S' && ct[2] == 0x02 && ct[3] == 0x01 &&
              ct[4] == SG2_MODE_SEED && ct[5] == 0, "seed header fields");
        check(ct[6] == 0x00 && ct[7] == 0x00 && ct[8] == 0x10 && ct[9] == 0x00 &&
              ct[10] == 0 && ct[11] == 0 && ct[12] == 0 && ct[13] == 0, "chunk size/reserved");
        check(memcmp(ct + 14, rnd, 16) == 0, "salt in header");
        check(ct[30] == 0x00 && ct[31] == 0x20 && ct[32] == 0 && ct[33] == 0 &&
              ct[34] == 0 && ct[35] == 0 && ct[36] == 0 && ct[37] == 0, "m_cost LE64=8192");
        check(ct[38] == 1 && ct[39] == 0 && ct[40] == 0 && ct[41] == 0 &&
              ct[42] == 1 && ct[43] == 0 && ct[44] == 0 && ct[45] == 0, "t=1 p=1");
        sg_sha256(ct, ctlen, digest);
        for (int i = 0; i < 32; i++) sprintf(hexbuf + 2 * i, "%02x", digest[i]);
        hexbuf[64] = 0;
        check(strcmp(hexbuf, expect_hex) == 0,
              "deterministic envelope sha256 (self-generated regression vector)");
        check(open_buf(ct, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == 0 &&
              ptlen == sizeof msg - 1 && memcmp(pt, msg, ptlen) == 0, "deterministic open");
        free(pt); pt = NULL;

        /* second seal with same inputs must be byte-identical */
        check(seal_buf((const uint8_t *)msg, sizeof msg - 1, &opt, rnd, 16,
                       &ct2, &ct2len, err, sizeof err) == 0 &&
              ct2len == ctlen && memcmp(ct, ct2, ctlen) == 0, "seal deterministic");
        free(ct2); ct2 = NULL;
        free(ct); ct = NULL;
    }

    /* roundtrips across chunk boundaries */
    {
        static const size_t sizes[] = { 0, 1, 37, CH - 1, CH, CH + 1, 2 * CH + 123 };
        size_t k;
        for (k = 0; k < sizeof sizes / sizeof sizes[0]; k++) {
            size_t n = sizes[k];
            uint8_t *data = malloc(n ? n : 1);
            char name[96];
            if (!data) { check(0, "malloc"); return; }
            fill_pattern(data, n, (unsigned)k + 1);
            snprintf(name, sizeof name, "seed roundtrip size %zu seal", n);
            check(seal_buf(data, n, &opt, rnd, 16, &ct, &ctlen, err, sizeof err) == 0, name);
            snprintf(name, sizeof name, "seed roundtrip size %zu open", n);
            check(open_buf(ct, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == 0 &&
                  ptlen == n && (n == 0 || memcmp(pt, data, n) == 0), name);
            /* structural check on record framing for big inputs */
            if (n == CH || n == CH + 1 || n == 2 * CH + 123) {
                size_t hdr = SG2_SEED_HDR_SIZE;
                uint32_t len0 = (uint32_t)ct[hdr] | ((uint32_t)ct[hdr + 1] << 8) |
                                ((uint32_t)ct[hdr + 2] << 16) | ((uint32_t)ct[hdr + 3] << 24);
                char name2[96];
                snprintf(name2, sizeof name2, "record framing size %zu", n);
                check(len0 == CH, name2);
            }
            free(ct); ct = NULL;
            free(pt); pt = NULL;
            free(data);
        }
    }

    /* empty plaintext is a single final record with ct_len 0 + 16-byte tag */
    {
        static const size_t empty_size = SG2_SEED_HDR_SIZE + 4 + 16;
        check(seal_buf(NULL, 0, &opt, rnd, 16, &ct, &ctlen, err, sizeof err) == 0 &&
              ctlen == empty_size, "empty envelope is header + empty record + tag");
        free(ct); ct = NULL;
    }

    /* failure cases on a 2-chunk + tail message */
    {
        size_t n = 2 * CH + 123, off;
        uint8_t *data = malloc(n);
        char name[128];
        if (!data) { check(0, "malloc"); return; }
        fill_pattern(data, n, 99);
        check(seal_buf(data, n, &opt, rnd, 16, &ct, &ctlen, err, sizeof err) == 0, "tamper base seal");

        /* wrong passphrase (clone options) */
        {
            sg2_options bad = oopt; bad.passphrase = pass2; bad.passphrase_len = sizeof pass2 - 1;
            check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1 &&
                  pt == NULL, "wrong passphrase rejected");
        }
        /* short passphrase on seal */
        {
            static const uint8_t shortp[] = "short";
            sg2_options bad = opt; bad.passphrase = shortp; bad.passphrase_len = 5;
            check(seal_buf(data, n, &bad, rnd, 16, &ct2, &ct2len, err, sizeof err) == -1 &&
                  ct2 == NULL, "short passphrase seal rejected");
            bad = oopt; bad.passphrase = shortp; bad.passphrase_len = 5;
            check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1, "short passphrase open rejected");
        }
        /* invalid argon params on seal */
        {
            sg2_options bad = opt; bad.argon_m_kib = 1024;
            check(seal_buf(data, n, &bad, rnd, 16, &ct2, &ct2len, err, sizeof err) == -1, "m_cost too small rejected");
            bad = opt; bad.argon_t = 0;
            check(seal_buf(data, n, &bad, rnd, 16, &ct2, &ct2len, err, sizeof err) == -1, "t_cost 0 rejected");
            bad = opt; bad.argon_p = 0;
            check(seal_buf(data, n, &bad, rnd, 16, &ct2, &ct2len, err, sizeof err) == -1, "p_cost 0 rejected");
            bad = opt; bad.argon_p = 17;
            check(seal_buf(data, n, &bad, rnd, 16, &ct2, &ct2len, err, sizeof err) == -1, "p_cost too large rejected");
        }
        /* header field tampering */
        {
            static const size_t offsets[] = { 2, 3, 4, 5, 6, 10, 14, 30, 38, 42 };
            size_t k;
            for (k = 0; k < sizeof offsets / sizeof offsets[0]; k++) {
                uint8_t *bad = malloc(ctlen);
                memcpy(bad, ct, ctlen);
                bad[offsets[k]] ^= 0x01;
                snprintf(name, sizeof name, "header tamper at offset %zu rejected", offsets[k]);
                check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1, name);
                free(bad);
            }
        }
        /* salt tamper (auth failure) */
        {
            uint8_t *bad = malloc(ctlen);
            memcpy(bad, ct, ctlen); bad[20] ^= 0x80;
            check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1, "salt tamper rejected");
            free(bad);
        }
        /* ciphertext bit flips: first byte, middle of chunk 1, final chunk */
        {
            static const size_t spots[] = { SG2_SEED_HDR_SIZE + 4 + 5,
                                            SG2_SEED_HDR_SIZE + 4 + CH + 4 + 10,
                                            0 /* replaced below */ };
            size_t k;
            for (k = 0; k < 3; k++) {
                size_t off2 = spots[k];
                uint8_t *bad;
                if (k == 2) off2 = ctlen - 16 - 10;
                bad = malloc(ctlen);
                memcpy(bad, ct, ctlen);
                bad[off2] ^= 0x01;
                snprintf(name, sizeof name, "ciphertext tamper at %zu rejected", off2);
                check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1, name);
                free(bad);
            }
        }
        /* tag tamper on first and final record */
        {
            size_t first_tag = SG2_SEED_HDR_SIZE + 4 + CH;
            uint8_t *bad = malloc(ctlen);
            memcpy(bad, ct, ctlen); bad[first_tag + 3] ^= 0x01;
            check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1, "chunk 0 tag tamper rejected");
            memcpy(bad, ct, ctlen); bad[ctlen - 1] ^= 0x01;
            check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1, "final tag tamper rejected");
            free(bad);
        }
        /* truncation at various points */
        {
            static const size_t cuts[] = { 0, 1, 13, 14, 45, 46, 50, 100 };
            size_t k;
            for (k = 0; k < sizeof cuts / sizeof cuts[0]; k++) {
                if (cuts[k] >= ctlen) continue;
                snprintf(name, sizeof name, "truncation to %zu rejected", cuts[k]);
                check(open_buf(ct, cuts[k], &oopt, &pt, &ptlen, err, sizeof err) == -1, name);
            }
            /* cut inside chunk 0, cut inside chunk 1, cut 1 byte off end */
            {
                static const size_t cuts2[] = { SG2_SEED_HDR_SIZE + 4 + 5,
                                                SG2_SEED_HDR_SIZE + 4 + CH + 4 + 5 };
                for (k = 0; k < 2; k++) {
                    snprintf(name, sizeof name, "truncation mid-chunk to %zu rejected", cuts2[k]);
                    check(open_buf(ct, cuts2[k], &oopt, &pt, &ptlen, err, sizeof err) == -1, name);
                }
                check(open_buf(ct, ctlen - 1, &oopt, &pt, &ptlen, err, sizeof err) == -1, "truncation last byte rejected");
                check(open_buf(ct, ctlen - 17, &oopt, &pt, &ptlen, err, sizeof err) == -1, "truncation last tag rejected");
            }
        }
        /* trailing data rejected */
        {
            uint8_t *bad = malloc(ctlen + 1);
            memcpy(bad, ct, ctlen); bad[ctlen] = 0x00;
            check(open_buf(bad, ctlen + 1, &oopt, &pt, &ptlen, err, sizeof err) == -1, "trailing zero byte rejected");
            free(bad);
        }
        /* swap first two records (reorder) rejected */
        {
            size_t reclen = 4 + CH + 16;
            size_t total = ctlen;
            uint8_t *bad = malloc(total);
            memcpy(bad, ct, SG2_SEED_HDR_SIZE);
            memcpy(bad + SG2_SEED_HDR_SIZE, ct + SG2_SEED_HDR_SIZE + reclen, reclen);
            memcpy(bad + SG2_SEED_HDR_SIZE + reclen, ct + SG2_SEED_HDR_SIZE, total - SG2_SEED_HDR_SIZE - reclen);
            check(open_buf(bad, total, &oopt, &pt, &ptlen, err, sizeof err) == -1, "chunk reorder rejected");
            free(bad);
        }
        /* duplicate first record (extension) rejected */
        {
            size_t reclen = 4 + CH + 16;
            uint8_t *bad = malloc(ctlen + reclen);
            memcpy(bad, ct, SG2_SEED_HDR_SIZE + reclen);
            memcpy(bad + SG2_SEED_HDR_SIZE + reclen, ct + SG2_SEED_HDR_SIZE, ctlen - SG2_SEED_HDR_SIZE);
            check(open_buf(bad, ctlen + reclen, &oopt, &pt, &ptlen, err, sizeof err) == -1, "chunk duplication rejected");
            free(bad);
        }
        /* final record ct_len tampered to CHUNK (claims non-final -> truncation) rejected */
        {
            uint8_t *bad = malloc(ctlen);
            size_t final_off = SG2_SEED_HDR_SIZE + 2 * (4 + CH + 16);
            memcpy(bad, ct, ctlen);
            bad[final_off] = (uint8_t)(CH & 0xff);
            bad[final_off + 1] = (uint8_t)((CH >> 8) & 0xff);
            bad[final_off + 2] = (uint8_t)((CH >> 16) & 0xff);
            bad[final_off + 3] = (uint8_t)((CH >> 24) & 0xff);
            check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1, "final ct_len claimed full rejected");
            free(bad);
        }
        (void)off;
        free(ct); ct = NULL;
        free(data);
    }

    /* mode mismatch: seed options can't open recipient, etc. covered later. */
    free(ct); free(pt); free(ct2); free(pt2);
}

/* --- recipient mode tests --- */
static void test_recipient_mode(const sg2_secret_id *sec_a, const sg2_public_id *pub_a,
                                const sg2_secret_id *sec_b) {
    const uint8_t rnd[64] = {
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
        0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,
        0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,
        0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f
    };
    static const uint8_t sign_seed[32] = {
        0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f,0x60,
        0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f,0x70
    };
    uint8_t signer_pub[32], other_pub[32];
    sg2_options opt, oopt;
    uint8_t *ct = NULL, *pt = NULL, *ct2 = NULL;
    size_t ctlen = 0, ptlen = 0, ct2len = 0;
    char err[160];
    static const size_t sizes[] = { 0, 1, 37, CH - 1, CH, CH + 5, 2 * CH + 7 };
    size_t k;

    sg_ed25519_public_key(signer_pub, sign_seed);
    memset(other_pub, 0xAA, sizeof other_pub);

    sg2_options_init(&opt);
    opt.mode = SG2_MODE_RECIPIENT;
    opt.recipient = pub_a;
    opt.sign_seed = sign_seed;
    oopt = opt;
    oopt.recipient = NULL;
    oopt.recipient_sk = sec_a;
    oopt.sign_seed = NULL;
    oopt.expected_signer = signer_pub;

    /* signed + unsigned roundtrips across sizes */
    for (k = 0; k < sizeof sizes / sizeof sizes[0]; k++) {
        size_t n = sizes[k];
        uint8_t *data = malloc(n ? n : 1);
        char name[96];
        if (!data) { check(0, "malloc"); return; }
        fill_pattern(data, n, (unsigned)k + 50);
        snprintf(name, sizeof name, "recipient signed roundtrip size %zu", n);
        check(seal_buf(data, n, &opt, rnd, 64, &ct, &ctlen, err, sizeof err) == 0, name);
        check(ct[4] == SG2_MODE_RECIPIENT && ct[5] == SG2_FLAG_SIGNED, "recipient signed header");
        check(open_buf(ct, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == 0 &&
              ptlen == n && (n == 0 || memcmp(pt, data, n) == 0), name);
        free(ct); ct = NULL; free(pt); pt = NULL;

        /* unsigned */
        opt.sign_seed = NULL;
        oopt.expected_signer = NULL;
        snprintf(name, sizeof name, "recipient unsigned roundtrip size %zu", n);
        check(seal_buf(data, n, &opt, rnd, 64, &ct, &ctlen, err, sizeof err) == 0, name);
        check(ct[4] == SG2_MODE_RECIPIENT && ct[5] == 0, "recipient unsigned header");
        check(open_buf(ct, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == 0 &&
              ptlen == n && (n == 0 || memcmp(pt, data, n) == 0), name);
        free(ct); ct = NULL; free(pt); pt = NULL;
        opt.sign_seed = sign_seed;
        oopt.expected_signer = signer_pub;
        free(data);
    }

    /* base signed small payload for tamper tests */
    {
        static const char msg[] = "recipient-mode payload";
        size_t sig_off;
        check(seal_buf((const uint8_t *)msg, sizeof msg - 1, &opt, rnd, 64,
                       &ct, &ctlen, err, sizeof err) == 0, "signed base seal");
        sig_off = ctlen - SG2_SIG_TRAILER_SIZE;
        check(ctlen > SG2_RECIPIENT_HDR_SIZE + 4 + 16 + SG2_SIG_TRAILER_SIZE, "signed envelope size");
        check(ct[sig_off] == 'A' && ct[sig_off + 1] == 'S' && ct[sig_off + 2] == 'G' &&
              ct[sig_off + 3] == '2' && ct[sig_off + 4] == 1 && ct[sig_off + 5] == 1, "trailer fields");
        check(memcmp(ct + sig_off + 6, signer_pub, 32) == 0, "trailer signer pub");

        /* wrong recipient */
        {
            sg2_options bad = oopt; bad.recipient_sk = sec_b;
            check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1, "wrong recipient rejected");
        }
        /* expected signer mismatch / missing / unsigned with expected signer */
        {
            sg2_options bad = oopt; bad.expected_signer = other_pub;
            check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1, "expected signer mismatch rejected");
            bad = oopt; bad.expected_signer = NULL;
            check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1, "signed without expected signer rejected");
        }
        /* header/epk/ct_kem tamper */
        {
            uint8_t *bad = malloc(ctlen);
            memcpy(bad, ct, ctlen); bad[16] ^= 0x01;
            check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1, "epk tamper rejected");
            memcpy(bad, ct, ctlen); bad[SG2_RECIPIENT_HDR_SIZE - 1] ^= 0x01;
            check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1, "ct_kem tamper rejected");
            free(bad);
        }
        /* low-order epk (all zero) */
        {
            uint8_t *bad = malloc(ctlen);
            memcpy(bad, ct, ctlen);
            memset(bad + 14, 0, 32);
            check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1, "low-order epk rejected");
            free(bad);
        }
        /* ciphertext tamper in signed envelope */
        {
            uint8_t *bad = malloc(ctlen);
            memcpy(bad, ct, ctlen);
            bad[SG2_RECIPIENT_HDR_SIZE + 4] ^= 0x01;
            check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1, "signed envelope ct tamper rejected");
            free(bad);
        }
        /* signature trailer tampering */
        {
            static const size_t toffs[] = { 0, 4, 5, 6, 37, 38, 101 };
            size_t j;
            for (j = 0; j < sizeof toffs / sizeof toffs[0]; j++) {
                uint8_t *bad = malloc(ctlen);
                char name[96];
                memcpy(bad, ct, ctlen);
                bad[sig_off + toffs[j]] ^= 0x01;
                snprintf(name, sizeof name, "signature trailer tamper at +%zu rejected", toffs[j]);
                check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1, name);
                free(bad);
            }
            /* truncated / extended trailer */
            check(open_buf(ct, ctlen - 1, &oopt, &pt, &ptlen, err, sizeof err) == -1, "truncated trailer rejected");
            {
                uint8_t *bad = malloc(ctlen + 1);
                memcpy(bad, ct, ctlen); bad[ctlen] = 0;
                check(open_buf(bad, ctlen + 1, &oopt, &pt, &ptlen, err, sizeof err) == -1, "trailing data after trailer rejected");
                free(bad);
            }
        }
        free(ct); ct = NULL;
    }

    /* unsigned envelope + expected_signer => rejected */
    {
        opt.sign_seed = NULL;
        check(seal_buf((const uint8_t *)"x", 1, &opt, rnd, 64, &ct, &ctlen, err, sizeof err) == 0, "unsigned base seal");
        {
            sg2_options bad = oopt; bad.expected_signer = signer_pub;
            check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1, "unsigned with expected signer rejected");
        }
        /* tampering flags byte to claim signed -> parse/trailing failure */
        {
            uint8_t *bad = malloc(ctlen);
            memcpy(bad, ct, ctlen); bad[5] |= SG2_FLAG_SIGNED; bad[20] ^= 0;
            check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1, "forged signed flag rejected");
            free(bad);
        }
        free(ct); ct = NULL;
    }

    /* invalid recipient ML-KEM ek (non-canonical 12-bit coeff) rejected at seal */
    {
        sg2_public_id badpub = *pub_a;
        badpub.mlkem_ek[0] = 0xff;
        badpub.mlkem_ek[1] = (uint8_t)((badpub.mlkem_ek[1] & 0xf0) | 0x0f);
        opt.sign_seed = NULL;
        opt.recipient = &badpub;
        check(seal_buf((const uint8_t *)"x", 1, &opt, rnd, 64, &ct2, &ct2len, err, sizeof err) == -1,
              "non-canonical ML-KEM ek rejected at seal");
        opt.recipient = pub_a;
    }
    /* invalid X25519 recipient key (all-zero x_pub) rejected at seal */
    {
        sg2_public_id badpub = *pub_a;
        memset(badpub.x_pub, 0, 32);
        opt.recipient = &badpub;
        check(seal_buf((const uint8_t *)"x", 1, &opt, rnd, 64, &ct2, &ct2len, err, sizeof err) == -1,
              "low-order recipient X25519 key rejected at seal");
        opt.recipient = pub_a;
    }
    /* sign_seed in seed mode rejected */
    {
        sg2_options bad;
        static const uint8_t pass[] = "correct horse battery staple";
        sg2_options_init(&bad);
        bad.passphrase = pass; bad.passphrase_len = sizeof pass - 1;
        bad.argon_m_kib = 8192; bad.argon_t = 1; bad.argon_p = 1;
        bad.sign_seed = sign_seed;
        check(seal_buf((const uint8_t *)"x", 1, &bad, rnd, 16, &ct2, &ct2len, err, sizeof err) == -1,
              "signing in seed mode rejected");
    }
    /* NULL args */
    {
        check(sg2_seal_fd(-1, -1, NULL, rnd, 64, err, sizeof err) == -1, "seal NULL opt rejected");
        check(sg2_open_fd(-1, -1, NULL, err, sizeof err) == -1, "open NULL opt rejected");
    }
    free(ct); free(pt); free(ct2);
}

int main(void) {
    sg2_secret_id sec_a, sec_b;
    sg2_public_id pub_a, pub_b;
    memset(&sec_a, 0, sizeof sec_a); memset(&sec_b, 0, sizeof sec_b);
    memset(&pub_a, 0, sizeof pub_a); memset(&pub_b, 0, sizeof pub_b);

    test_identities(&sec_a, &pub_a, &sec_b, &pub_b);
    test_seed_mode();
    test_recipient_mode(&sec_a, &pub_a, &sec_b);

    printf("sigil2 tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
