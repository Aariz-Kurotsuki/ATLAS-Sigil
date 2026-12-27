/* fuzz_sigil2.c - coverage-guided libFuzzer target for ATLAS-Sigil v2.
 *
 * Test-only.  Not part of the shipped engine.  Input byte 0 selects one of
 * FUZZ_SELECTORS paths over the remaining bytes:
 *   0  sg2_open_fd recipient mode, unsigned (fixed recipient key)
 *   1  sg2_open_fd recipient mode, expected hybrid signer, legacy allowed
 *   2  sg2_open_fd seed/passphrase mode (Argon2 cost clamped to m=8192,t=1,p=1)
 *   3  sg2_open_fd multi-recipient mode (fixed recipient key, up to 16 slots)
 *   4  sg2_keyfile_unwrap (Argon2 cost clamped like selector 2)
 *   5  sg2_secret_id_decode / sg2_public_id_decode round-trip
 *   6  sg2_open_fd recipient mode with expected legacy Ed25519 signer
 *
 * Invariant checked for every open: when sg2_open_fd fails, the output fd
 * must be byte-for-byte untouched (always-stage fail-closed contract).
 *
 * Build/run: tests/run_fuzz.sh (clang + libFuzzer); never part of "make test".
 */
#define _GNU_SOURCE
#include "../src/sigil2.h"
#include "fuzz_keys.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define SENTINEL "PREFIXTAIL"
#define SENTINEL_LEN 10u

static sg2_secret_id g_recip_sk, g_signer_sk, g_other_sk;
static sg2_public_id g_recip_pk, g_signer_pk, g_other_pk;
static int g_init;

static void init_keys(void) {
    uint8_t r[SG2_ID_RANDOM_SIZE];
    if (g_init) return;
    fuzz_fill_random(r, 0x11u);
    (void)sg2_id_generate(&g_recip_sk, &g_recip_pk, r);
    fuzz_fill_random(r, 0x6bu);
    (void)sg2_id_generate(&g_signer_sk, &g_signer_pk, r);
    fuzz_fill_random(r, 0xc5u);
    (void)sg2_id_generate(&g_other_sk, &g_other_pk, r);
    g_init = 1;
}

static int write_full(int fd, const uint8_t *b, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, b, n);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        b += (size_t)w; n -= (size_t)w;
    }
    return 0;
}

/* Prefer memfd_create (no filesystem churn); fall back to an unlinked temp. */
static int make_fd(const uint8_t *data, size_t len, int fill_sentinel) {
    int fd = -1;
#ifdef MFD_CLOEXEC
    fd = memfd_create("sigil-fuzz", MFD_CLOEXEC);
#endif
    if (fd < 0) {
        const char *dir = getenv("TMPDIR");
        char tmpl[512];
        if (!dir || !*dir) dir = "/tmp";
        if (snprintf(tmpl, sizeof tmpl, "%s/sigilfuzz.XXXXXX", dir) >= (int)sizeof tmpl)
            return -1;
        fd = mkstemp(tmpl);
        if (fd < 0) return -1;
        (void)unlink(tmpl);
    }
    if (fill_sentinel) {
        if (write_full(fd, (const uint8_t *)SENTINEL, SENTINEL_LEN) != 0) {
            close(fd);
            return -1;
        }
    } else if (len > 0) {
        if (write_full(fd, data, len) != 0) { close(fd); return -1; }
        if (lseek(fd, 0, SEEK_SET) == (off_t)-1) { close(fd); return -1; }
    }
    return fd;
}

static void check_untouched(int out_fd, const char *err, int rc) {
    uint8_t buf[SENTINEL_LEN];
    ssize_t got;
    if (rc == 0) return;
    got = pread(out_fd, buf, sizeof buf, 0);
    if (got != (ssize_t)SENTINEL_LEN || memcmp(buf, SENTINEL, SENTINEL_LEN) != 0) {
        fprintf(stderr, "fuzz invariant violated: failed open wrote output (err=%s)\n",
                err && *err ? err : "?");
        abort();
    }
}

static void run_open(int selector, const uint8_t *payload, size_t len) {
    sg2_options opt;
    sg2_secret_id sk;
    char err[256];
    int inf, outf, rc;

    sg2_options_init(&opt);
    memset(&sk, 0, sizeof sk);
    if (selector == 0) {
        opt.mode = SG2_MODE_RECIPIENT;
        opt.recipient_sk = &g_recip_sk;
    } else if (selector == 1) {
        opt.mode = SG2_MODE_RECIPIENT;
        opt.recipient_sk = &g_recip_sk;
        opt.expected_signer = g_signer_pk.ed_pub;
        opt.expected_hybrid_signer = &g_signer_pk;
        opt.allow_legacy_signature = 1;
    } else if (selector == 2) {
        opt.mode = SG2_MODE_SEED;
        opt.passphrase = (const uint8_t *)FUZZ_PASS;
        opt.passphrase_len = FUZZ_PASS_LEN;
    } else if (selector == 3) {
        opt.mode = SG2_MODE_RECIPIENT;
        opt.recipient_sk = &g_recip_sk;
    } else { /* selector 6 */
        opt.mode = SG2_MODE_RECIPIENT;
        opt.recipient_sk = &g_recip_sk;
        opt.expected_signer = g_signer_pk.ed_pub;
        opt.allow_legacy_signature = 1;
    }
    inf = make_fd(payload, len, 0);
    outf = make_fd(NULL, 0, 1);
    if (inf < 0 || outf < 0) {
        if (inf >= 0) close(inf);
        if (outf >= 0) close(outf);
        return;
    }
    err[0] = '\0';
    rc = sg2_open_fd(inf, outf, &opt, err, sizeof err);
    check_untouched(outf, err, rc);
    close(inf);
    close(outf);
}

static void run_keyfile(const uint8_t *payload, size_t len) {
    sg2_secret_id sk;
    char err[256];
    size_t n;
    if (len != SG2_KEYFILE_SIZE) return; /* unwrap rejects other lengths before Argon2 */
    /* Clamp attacker-controlled Argon2 parameters so a hostile header cannot
     * make the fuzzer allocate/execute up to 256 MiB per iteration. */
    {
        uint8_t *buf = malloc(len);
        if (!buf) return;
        memcpy(buf, payload, len);
        if (buf[0] == 'A' && buf[1] == 'S' && buf[2] == 'K' && buf[3] == 'E' && buf[4] == 1u) {
            uint32_t m = 8192u, t = 1u, p = 1u;
            memcpy(buf + 5, &m, 4);
            memcpy(buf + 9, &t, 4);
            memcpy(buf + 13, &p, 4);
        }
        err[0] = '\0';
        (void)sg2_keyfile_unwrap(&sk, buf, len, (const uint8_t *)FUZZ_PASS,
                                 FUZZ_PASS_LEN, err, sizeof err);
        free(buf);
    }
    n = 0; (void)n;
}

static void run_identity(const uint8_t *payload, size_t len) {
    sg2_secret_id sk;
    sg2_public_id pk;
    uint8_t sec_out[SG2_ID_SECRET_SIZE];
    uint8_t pub_out[SG2_ID_PUBLIC_SIZE];
    if (sg2_secret_id_decode(&sk, payload, len) == 0) {
        (void)sg2_secret_id_encode(sec_out, &sk);
        if (sk.has_mldsa) {
            sg2_public_id pub;
            if (sg2_id_public_from_secret(&pub, &sk) == 0) {
                uint8_t pbuf[SG2_ID_PUBLIC_SIZE];
                (void)sg2_public_id_encode(pbuf, &pub);
            }
        }
        memset(&sk, 0, sizeof sk);
    }
    if (sg2_public_id_decode(&pk, payload, len) == 0) {
        (void)sg2_public_id_encode(pub_out, &pk);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const uint8_t *payload;
    size_t len;
    unsigned selector;

    if (!data || size == 0) return 0;
    init_keys();
    selector = (unsigned)(data[0] % FUZZ_SELECTORS);
    payload = data + 1;
    len = size - 1;

    if (selector == 4) {
        run_keyfile(payload, len);
    } else if (selector == 5) {
        run_identity(payload, len);
    } else if (selector == 2) {
        /* Copy and clamp seed-mode Argon2id parameters (offset 30..45). */
        if (len >= SG2_SEED_HDR_SIZE &&
            payload[0] == 'A' && payload[1] == 'S' &&
            payload[2] == SG2_VERSION && payload[3] == SG2_SUITE_XCHACHA_POLY1305 &&
            payload[4] == SG2_MODE_SEED) {
            uint8_t *buf = malloc(len);
            if (!buf) return 0;
            memcpy(buf, payload, len);
            {
                uint64_t m = 8192u;
                uint32_t t = 1u, p = 1u;
                memcpy(buf + 30, &m, 8);
                memcpy(buf + 38, &t, 4);
                memcpy(buf + 42, &p, 4);
            }
            run_open(selector, buf, len);
            free(buf);
        } else {
            run_open(selector, payload, len);
        }
    } else {
        run_open(selector, payload, len);
    }
    return 0;
}
