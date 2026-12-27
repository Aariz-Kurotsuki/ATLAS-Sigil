/* test_sigil2_fuzz.c — deterministic fuzz-style v2 envelope checks.
 *
 * Deterministic PRNG (fixed default seed) drives random plaintext sizes and
 * contents across chunk boundaries.  Every envelope is sealed and opened in
 * hybrid-signed recipient mode (Ed25519 + ML-DSA-65 trailer), the exact
 * envelope size is checked against the framing formula, and random byte flips,
 * truncations and trailing bytes must all fail closed.  A short seed-mode loop covers passphrase mode,
 * and a fixed 12-iteration multi-recipient loop covers mode 0x03 (2-3 recipients, signed and
 * unsigned, header/payload tamper, non-recipient rejection).
 *
 * Usage: tests/test_sigil2_fuzz [iterations]   (default 40, seed recipient)
 *        Seed mode runs 8 iterations; multi-recipient runs 12.  Exit 0 = all passed. */
#define _POSIX_C_SOURCE 200809L
#include "../src/sigil2.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CH SG2_CHUNK_SIZE
#define MAX_PT (2u * CH + 4096u)

static int g_pass = 0, g_fail = 0;
static unsigned long long g_rng = 0x9e3779b97f4a7c15ULL;

static unsigned long long rnd64(void) {
    unsigned long long x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 2685821657736338717ULL;
}

static size_t rnd_below(size_t n) {
    return n ? (size_t)(rnd64() % (unsigned long long)n) : 0;
}

static void check(int cond, const char *what, int iter, size_t n) {
    if (cond) g_pass++;
    else { g_fail++; printf("  FAIL iter=%d size=%zu: %s\n", iter, n, what); }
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
    if (snprintf(tmpl, sizeof tmpl, "%s/sigil2fuzz.XXXXXX", dir) >= (int)sizeof tmpl) return -1;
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

static void fill_random(uint8_t *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) b[i] = (uint8_t)(rnd64() >> 32);
}

/* records = floor(ptlen / CH) + 1; overhead = 20 bytes per record. */
static size_t expected_envelope(size_t hdr, size_t ptlen) {
    size_t records = ptlen / CH + 1u;
    return hdr + ptlen + 20u * records;
}

static const size_t special_sizes[] = {
    0, 1, 2, 15, 16, 63, 64, 127, 128, 1023, 4095, 65535,
    CH - 2, CH - 1, CH, CH + 1, CH + 2, CH + 17,
    2 * CH - 1, 2 * CH, 2 * CH + 1, 2 * CH + 123, 3 * CH + 7
};

int main(int argc, char **argv) {
    int iterations = 40;
    sg2_secret_id sec_a, sec_b, sec_c;
    sg2_public_id pub_a, pub_b, pub_c;
    uint8_t idrnd[SG2_ID_RANDOM_SIZE];
    uint8_t *pt = NULL, *ct = NULL, *dec = NULL, *bad = NULL;
    char err[160];
    int i;
    size_t j;

    if (argc > 1) {
        long v = strtol(argv[1], NULL, 10);
        if (v < 1 || v > 100000) { fprintf(stderr, "usage: %s [iterations 1..100000]\n", argv[0]); return 2; }
        iterations = (int)v;
    }
    for (j = 0; j < SG2_ID_RANDOM_SIZE; j++) idrnd[j] = (uint8_t)(rnd64() >> 24);
    if (sg2_id_generate(&sec_a, &pub_a, idrnd) != 0) { fprintf(stderr, "identity A failed\n"); return 1; }
    for (j = 0; j < SG2_ID_RANDOM_SIZE; j++) idrnd[j] = (uint8_t)(rnd64() >> 24);
    if (sg2_id_generate(&sec_b, &pub_b, idrnd) != 0) { fprintf(stderr, "identity B failed\n"); return 1; }
    for (j = 0; j < SG2_ID_RANDOM_SIZE; j++) idrnd[j] = (uint8_t)(rnd64() >> 24);
    if (sg2_id_generate(&sec_c, &pub_c, idrnd) != 0) { fprintf(stderr, "identity C failed\n"); return 1; }

    pt = malloc(MAX_PT + 3u * CH);
    bad = malloc(MAX_PT * 2u + 3u * CH + 4096u);
    if (!pt || !bad) { fprintf(stderr, "out of memory\n"); free(pt); free(bad); return 1; }

    /* --- signed recipient mode --- */
    for (i = 0; i < iterations; i++) {
        size_t n, ctlen = 0, declen = 0, want, k;
        uint8_t rnd[64];
        sg2_options sopt, oopt;

        if (i < (int)(sizeof special_sizes / sizeof special_sizes[0])) n = special_sizes[i];
        else if ((i & 3) == 0) n = rnd_below(4096);
        else n = rnd_below(2u * CH + 123u);
        fill_random(pt, n);
        fill_random(rnd, sizeof rnd);

        sg2_options_init(&sopt);
        sopt.mode = SG2_MODE_RECIPIENT;
        sopt.recipient = &pub_a;
        sopt.sign_seed = sec_b.ed_seed;
        sopt.sign_mldsa_seed = sec_b.mldsa_seed;
        oopt = sopt;
        oopt.recipient = NULL;
        oopt.recipient_sk = &sec_a;
        oopt.sign_seed = NULL;
        oopt.sign_mldsa_seed = NULL;
        oopt.expected_signer = pub_b.ed_pub;
        oopt.expected_hybrid_signer = &pub_b;

        check(seal_buf(pt, n, &sopt, rnd, sizeof rnd, &ct, &ctlen, err, sizeof err) == 0,
              "signed recipient seal", i, n);
        want = expected_envelope(SG2_RECIPIENT_HDR_SIZE + SG2_SIG_TRAILER_SIZE, n);
        check(ctlen == want, "envelope size matches framing formula", i, n);
        check(open_buf(ct, ctlen, &oopt, &dec, &declen, err, sizeof err) == 0 &&
              declen == n && (n == 0 || memcmp(dec, pt, n) == 0),
              "signed recipient open roundtrip", i, n);
        free(dec); dec = NULL;

        /* two random single-bit/byte flips must fail closed */
        for (k = 0; k < 2 && ctlen > 0; k++) {
            size_t off = rnd_below(ctlen);
            memcpy(bad, ct, ctlen);
            bad[off] ^= (uint8_t)(1u << rnd_below(8));
            check(open_buf(bad, ctlen, &oopt, &dec, &declen, err, sizeof err) == -1,
                  "random byte flip rejected", i, n);
            free(dec); dec = NULL;
        }
        /* random truncation must fail closed */
        if (ctlen > 0) {
            size_t tlen = rnd_below(ctlen);
            check(open_buf(ct, tlen, &oopt, &dec, &declen, err, sizeof err) == -1,
                  "random truncation rejected", i, n);
            free(dec); dec = NULL;
        }
        /* one trailing byte must fail closed */
        memcpy(bad, ct, ctlen);
        bad[ctlen] = (uint8_t)rnd64();
        check(open_buf(bad, ctlen + 1, &oopt, &dec, &declen, err, sizeof err) == -1,
              "trailing byte rejected", i, n);
        free(dec); dec = NULL;
        free(ct); ct = NULL;
    }

    /* --- multi-recipient mode (fixed 12 iterations) --- */
    for (i = 0; i < 12; i++) {
        size_t n, ctlen = 0, declen = 0, want, k, hdrlen;
        size_t nrec = (i % 3 == 0) ? 3u : 2u;
        sg2_public_id recs[3];
        const sg2_secret_id *rsec[3];
        uint8_t rnd[32u + 64u * 3u];
        sg2_options sopt, oopt;
        int signed_it = (i & 1) != 0;

        if (i == 0) n = 0;
        else if (i == 1) n = CH - 1;
        else if (i == 2) n = CH;
        else if (i == 3) n = CH + 1;
        else if (i == 4) n = 2u * CH;
        else if (i == 5) n = 2u * CH + 7u;
        else n = rnd_below(2u * CH + 123u);
        recs[0] = pub_a; recs[1] = pub_b; recs[2] = pub_c;
        rsec[0] = &sec_a; rsec[1] = &sec_b; rsec[2] = &sec_c;
        fill_random(pt, n);
        fill_random(rnd, 32u + 64u * nrec);

        sg2_options_init(&sopt);
        sopt.mode = SG2_MODE_MULTI;
        sopt.recipients = recs;
        sopt.recipient_count = nrec;
        if (signed_it) {
            sopt.sign_seed = sec_a.ed_seed;
            sopt.sign_mldsa_seed = sec_a.mldsa_seed;
        }
        oopt = sopt;
        oopt.recipients = NULL;
        oopt.recipient_count = 0;
        oopt.sign_seed = NULL;
        oopt.sign_mldsa_seed = NULL;
        if (signed_it) {
            oopt.expected_signer = pub_a.ed_pub;
            oopt.expected_hybrid_signer = &pub_a;
        }

        check(seal_buf(pt, n, &sopt, rnd, sizeof rnd, &ct, &ctlen, err, sizeof err) == 0,
              "multi seal", 2000 + i, n);
        hdrlen = SG2_MULTI_HDR_SIZE(nrec);
        want = expected_envelope(hdrlen + (signed_it ? SG2_SIG_TRAILER_SIZE : 0u), n);
        check(ctlen == want, "multi envelope size matches framing formula", 2000 + i, n);
        check(ct && ctlen >= hdrlen && ct[4] == SG2_MODE_MULTI &&
              ct[5] == (uint8_t)(signed_it ? SG2_FLAG_SIGNED : 0) &&
              ct[14] == (uint8_t)nrec && ct[15] == 0 && ct[16] == 0 && ct[17] == 0,
              "multi header mode/flags/count", 2000 + i, n);

        /* Every listed recipient opens the same envelope. */
        for (k = 0; k < nrec && ct; k++) {
            oopt.recipient_sk = rsec[k];
            check(open_buf(ct, ctlen, &oopt, &dec, &declen, err, sizeof err) == 0 &&
                  declen == n && (n == 0 || memcmp(dec, pt, n) == 0),
                  "multi open roundtrip for listed recipient", 2000 + i, n);
            free(dec); dec = NULL;
        }
        /* A non-recipient is rejected when the envelope has exactly two slots. */
        if (nrec == 2u && ct) {
            oopt.recipient_sk = &sec_c;
            check(open_buf(ct, ctlen, &oopt, &dec, &declen, err, sizeof err) == -1,
                  "multi non-recipient rejected", 2000 + i, n);
            free(dec); dec = NULL;
            oopt.recipient_sk = &sec_a;
        }
        /* Tamper with a random slot's wrapped-key field: fails for every recipient. */
        if (ct && ctlen > hdrlen) {
            size_t slot = rnd_below(nrec);
            size_t off = SG2_MULTI_PREFIX_SIZE + slot * SG2_MULTI_ENTRY_SIZE +
                         SG2_MULTI_WRAP_OFF + rnd_below(SG2_MULTI_WRAP_SIZE);
            memcpy(bad, ct, ctlen);
            bad[off] ^= (uint8_t)(1u << rnd_below(8));
            oopt.recipient_sk = &sec_a;
            check(open_buf(bad, ctlen, &oopt, &dec, &declen, err, sizeof err) == -1,
                  "multi header wrap-field flip rejected", 2000 + i, n);
            free(dec); dec = NULL;
            /* Payload (chunk region) flip. */
            memcpy(bad, ct, ctlen);
            off = hdrlen + rnd_below(ctlen - hdrlen);
            bad[off] ^= (uint8_t)(1u << rnd_below(8));
            check(open_buf(bad, ctlen, &oopt, &dec, &declen, err, sizeof err) == -1,
                  "multi payload flip rejected", 2000 + i, n);
            free(dec); dec = NULL;
            /* Random truncation and trailing byte. */
            check(open_buf(ct, rnd_below(ctlen), &oopt, &dec, &declen, err, sizeof err) == -1,
                  "multi truncation rejected", 2000 + i, n);
            free(dec); dec = NULL;
            memcpy(bad, ct, ctlen);
            bad[ctlen] = (uint8_t)rnd64();
            check(open_buf(bad, ctlen + 1, &oopt, &dec, &declen, err, sizeof err) == -1,
                  "multi trailing byte rejected", 2000 + i, n);
            free(dec); dec = NULL;
        }
        free(ct); ct = NULL;
    }

    /* --- seed mode (reduced Argon2 cost) --- */
    {
        static const uint8_t pass[] = "fuzz passphrase 2026";
        sg2_options sopt, oopt;
        sg2_options_init(&sopt);
        sopt.passphrase = pass;
        sopt.passphrase_len = sizeof pass - 1u;
        sopt.argon_m_kib = 8192;
        sopt.argon_t = 1;
        sopt.argon_p = 1;
        oopt = sopt;
        for (i = 0; i < 8; i++) {
            size_t n = (i == 0) ? 0 : (i == 1) ? CH : (i == 2) ? CH + 1 : (i == 3) ? CH - 1 : rnd_below(2u * CH + 77u);
            uint8_t salt[16];
            size_t ctlen = 0, declen = 0, want;
            fill_random(pt, n);
            fill_random(salt, sizeof salt);
            check(seal_buf(pt, n, &sopt, salt, sizeof salt, &ct, &ctlen, err, sizeof err) == 0,
                  "seed seal", 1000 + i, n);
            want = expected_envelope(SG2_SEED_HDR_SIZE, n);
            check(ctlen == want, "seed envelope size matches framing formula", 1000 + i, n);
            check(open_buf(ct, ctlen, &oopt, &dec, &declen, err, sizeof err) == 0 &&
                  declen == n && (n == 0 || memcmp(dec, pt, n) == 0),
                  "seed open roundtrip", 1000 + i, n);
            free(dec); dec = NULL;
            if (ctlen > 0) {
                size_t off = rnd_below(ctlen);
                memcpy(bad, ct, ctlen);
                bad[off] ^= (uint8_t)(1u << rnd_below(8));
                check(open_buf(bad, ctlen, &oopt, &dec, &declen, err, sizeof err) == -1,
                      "seed byte flip rejected", 1000 + i, n);
                free(dec); dec = NULL;
            }
            free(ct); ct = NULL;
        }
    }

    free(dec);
    free(bad);
    free(pt);
    printf("sigil2 fuzz: %d passed, %d failed (recipient iterations: %d, seed iterations: 8, multi-recipient iterations: 12)\n",
           g_pass, g_fail, iterations);
    return g_fail ? 1 : 0;
}
