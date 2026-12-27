/* fuzz_seed_gen.c - writes deterministic seed corpus files for fuzz_sigil2.
 * Test-only companion to fuzz_sigil2.c; uses the same fuzz_keys.h identities
 * and passphrase so seeded inputs reach the deep parser/chunk/signature paths. */
#define _POSIX_C_SOURCE 200809L
#include "../src/sigil2.h"
#include "fuzz_keys.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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
    if (snprintf(tmpl, sizeof tmpl, "%s/sigilcorpus.XXXXXX", dir) >= (int)sizeof tmpl)
        return -1;
    fd = mkstemp(tmpl);
    if (fd < 0) return -1;
    (void)unlink(tmpl);
    return fd;
}

static int seal_buf(const sg2_options *opt, const uint8_t *rnd, size_t rndlen,
                    const uint8_t *pt, size_t ptlen, uint8_t **ct, size_t *ctlen) {
    int inf = tmp_fd(), outf = tmp_fd(), rc = -1;
    char err[256];
    size_t cap = 4096, got = 0;
    uint8_t *buf = NULL;
    *ct = NULL; *ctlen = 0;
    if (inf < 0 || outf < 0) goto done;
    if (ptlen && write_full(inf, pt, ptlen) != 0) goto done;
    if (lseek(inf, 0, SEEK_SET) == (off_t)-1) goto done;
    if (sg2_seal_fd(inf, outf, opt, rnd, rndlen, err, sizeof err) != 0) {
        fprintf(stderr, "seal failed: %s\n", err);
        goto done;
    }
    if (lseek(outf, 0, SEEK_SET) == (off_t)-1) goto done;
    buf = malloc(cap);
    if (!buf) goto done;
    for (;;) {
        ssize_t r;
        if (got == cap) {
            uint8_t *nb;
            cap *= 2u;
            nb = realloc(buf, cap);
            if (!nb) goto done;
            buf = nb;
        }
        r = read(outf, buf + got, cap - got);
        if (r < 0) { if (errno == EINTR) continue; goto done; }
        if (r == 0) break;
        got += (size_t)r;
    }
    *ct = buf; *ctlen = got; buf = NULL;
    rc = 0;
done:
    if (inf >= 0) close(inf);
    if (outf >= 0) close(outf);
    free(buf);
    return rc;
}

static int write_corpus(const char *dir, const char *name, uint8_t selector,
                        const uint8_t *data, size_t len) {
    char path[1024];
    FILE *f;
    if (snprintf(path, sizeof path, "%s/%s", dir, name) >= (int)sizeof path) return -1;
    f = fopen(path, "wb");
    if (!f) { perror(path); return -1; }
    if (fputc(selector, f) == EOF || (len && fwrite(data, 1, len, f) != len)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    printf("wrote %s (selector %u, %zu bytes payload)\n", path, selector, len);
    return 0;
}

int main(int argc, char **argv) {
    sg2_secret_id recip_sk, signer_sk, other_sk;
    sg2_public_id recip_pk, signer_pk, other_pk, recipients[2];
    uint8_t r[SG2_ID_RANDOM_SIZE], rnd[256], pt[300];
    uint8_t *ct = NULL; size_t ctlen = 0;
    sg2_options opt;
    char err[256];
    int rc = 0;

    if (argc != 2) {
        fprintf(stderr, "usage: %s CORPUS_DIR\n", argv[0]);
        return 2;
    }
    fuzz_fill_random(r, 0x11u); (void)sg2_id_generate(&recip_sk, &recip_pk, r);
    fuzz_fill_random(r, 0x6bu); (void)sg2_id_generate(&signer_sk, &signer_pk, r);
    fuzz_fill_random(r, 0xc5u); (void)sg2_id_generate(&other_sk, &other_pk, r);
    fuzz_fill_bytes(pt, sizeof pt, 0x5au);

    /* selector 0: unsigned recipient envelope */
    sg2_options_init(&opt);
    opt.mode = SG2_MODE_RECIPIENT;
    opt.recipient = &recip_pk;
    fuzz_fill_bytes(rnd, 64, 0x21u);
    if (seal_buf(&opt, rnd, 64, pt, sizeof pt, &ct, &ctlen) != 0) return 1;
    rc |= write_corpus(argv[1], "recipient_unsigned", 0, ct, ctlen);
    free(ct); ct = NULL;

    /* selector 1: hybrid-signed recipient envelope */
    opt.sign_seed = signer_sk.ed_seed;
    opt.sign_mldsa_seed = signer_sk.mldsa_seed;
    fuzz_fill_bytes(rnd, 160, 0x41u);
    if (seal_buf(&opt, rnd, 64, pt, sizeof pt, &ct, &ctlen) != 0) return 1;
    rc |= write_corpus(argv[1], "recipient_signed_hybrid", 1, ct, ctlen);
    free(ct); ct = NULL;

    /* selector 1/6: legacy Ed25519-only trailer */
    opt.sign_mldsa_seed = NULL;
    fuzz_fill_bytes(rnd, 64, 0x61u);
    if (seal_buf(&opt, rnd, 64, pt, sizeof pt, &ct, &ctlen) != 0) return 1;
    rc |= write_corpus(argv[1], "recipient_signed_legacy", 1, ct, ctlen);
    free(ct); ct = NULL;

    /* selector 3: multi-recipient envelope (2 recipients) */
    sg2_options_init(&opt);
    recipients[0] = recip_pk; recipients[1] = other_pk;
    opt.mode = SG2_MODE_MULTI;
    opt.recipients = recipients;
    opt.recipient_count = 2;
    fuzz_fill_bytes(rnd, 160, 0x81u);
    if (seal_buf(&opt, rnd, 160, pt, sizeof pt, &ct, &ctlen) != 0) return 1;
    rc |= write_corpus(argv[1], "multi_unsigned", 3, ct, ctlen);
    free(ct); ct = NULL;

    /* selector 2: seed/passphrase envelope with cheap Argon2id */
    sg2_options_init(&opt);
    opt.mode = SG2_MODE_SEED;
    opt.passphrase = (const uint8_t *)FUZZ_PASS;
    opt.passphrase_len = FUZZ_PASS_LEN;
    opt.argon_m_kib = 8192; opt.argon_t = 1; opt.argon_p = 1;
    fuzz_fill_bytes(rnd, 16, 0xa1u);
    if (seal_buf(&opt, rnd, 16, pt, sizeof pt, &ct, &ctlen) != 0) return 1;
    rc |= write_corpus(argv[1], "seed_cheap_argon", 2, ct, ctlen);
    free(ct); ct = NULL;

    /* selector 4: ASKE encrypted private key */
    {
        uint8_t kf[SG2_KEYFILE_SIZE];
        fuzz_fill_bytes(rnd, SG2_KEYFILE_RANDOM_SIZE, 0xc1u);
        if (sg2_keyfile_wrap(kf, &recip_sk, (const uint8_t *)FUZZ_PASS, FUZZ_PASS_LEN,
                             8192, 1, 1, rnd, err, sizeof err) != 0) {
            fprintf(stderr, "keyfile wrap failed: %s\n", err);
            return 1;
        }
        rc |= write_corpus(argv[1], "keyfile_aske", 4, kf, sizeof kf);
    }

    /* selector 5: encoded identities */
    {
        uint8_t asp[SG2_ID_PUBLIC_SIZE], ask[SG2_ID_SECRET_SIZE];
        size_t n1 = sg2_public_id_encode(asp, &recip_pk);
        size_t n2 = sg2_secret_id_encode(ask, &recip_sk);
        if (n1 == 0 || n2 == 0) return 1;
        rc |= write_corpus(argv[1], "identity_asp2", 5, asp, n1);
        rc |= write_corpus(argv[1], "identity_ask2", 5, ask, n2);
    }
    return rc ? 1 : 0;
}
