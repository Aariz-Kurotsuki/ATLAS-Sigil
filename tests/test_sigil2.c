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

static int contains_bytes(const uint8_t *hay, size_t n,
                          const uint8_t *needle, size_t m) {
    if (m == 0 || n < m) return 0;
    for (size_t i = 0; i + m <= n; i++)
        if (memcmp(hay + i, needle, m) == 0) return 1;
    return 0;
}

/* --- encrypted private key file tests ("ASKE") --- */
static void test_keyfiles(const sg2_secret_id *sec, const sg2_public_id *pub) {
    static const uint8_t pass[] = "correct horse battery staple";
    static const uint8_t wrong[] = "incorrect horse battery staple";
    static const uint8_t shortpass[] = "too-short";
    const size_t passlen = sizeof pass - 1u, wronglen = sizeof wrong - 1u;
    uint8_t rnd[SG2_KEYFILE_RANDOM_SIZE], rnd2[SG2_KEYFILE_RANDOM_SIZE];
    uint8_t w1[SG2_KEYFILE_SIZE], w2[SG2_KEYFILE_SIZE], tmp[SG2_KEYFILE_SIZE];
    uint8_t longpass[257];
    sg2_secret_id out, v1;
    sg2_public_id derived;
    char err[160];
    size_t i;

    for (i = 0; i < sizeof rnd; i++) {
        rnd[i] = (uint8_t)(0x30 + i);
        rnd2[i] = (uint8_t)(0x70 + i);
    }
    memset(longpass, 'p', sizeof longpass);
    memset(&out, 0x55, sizeof out);
    check(sg2_keyfile_is_encrypted(NULL, 0) == 0, "keyfile NULL not encrypted");
    check(sg2_keyfile_is_encrypted(w1, 0) == 0, "keyfile short not encrypted");
    check(sg2_keyfile_wrap(w1, sec, pass, passlen, 8192u, 1u, 1u, rnd,
                           err, sizeof err) == 0, "keyfile wrap low-cost Argon2id");
    check(sg2_keyfile_is_encrypted(w1, sizeof w1) == 1 &&
          sg2_keyfile_is_encrypted(w1, sizeof w1 - 1u) == 0,
          "keyfile magic/length detection");
    check(w1[0] == 'A' && w1[1] == 'S' && w1[2] == 'K' && w1[3] == 'E' &&
          w1[4] == 1u, "keyfile magic/version bytes");
    check(w1[5] == 0x00 && w1[6] == 0x20 && w1[7] == 0x00 && w1[8] == 0x00 &&
          w1[9] == 1u && w1[13] == 1u, "keyfile header Argon2id fields");
    check(memcmp(w1 + 17, rnd, SG2_SALT_SIZE) == 0 &&
          memcmp(w1 + 33, rnd + SG2_SALT_SIZE, 24u) == 0,
          "keyfile header salt/nonce placement");
    check(!contains_bytes(w1, sizeof w1, sec->ed_seed, 32u) &&
          !contains_bytes(w1, sizeof w1, sec->x_secret, 32u) &&
          !contains_bytes(w1, sizeof w1, sec->mlkem_dk, 64u) &&
          !contains_bytes(w1, sizeof w1, sec->mldsa_seed, 32u),
          "keyfile hides secret seed material");
    check(sg2_keyfile_wrap(w2, sec, pass, passlen, 8192u, 1u, 1u, rnd,
                           err, sizeof err) == 0 &&
          memcmp(w1, w2, sizeof w1) == 0,
          "keyfile wrap deterministic for fixed random");
    check(sg2_keyfile_wrap(w2, sec, pass, passlen, 8192u, 1u, 1u, rnd2,
                           err, sizeof err) == 0 &&
          memcmp(w1, w2, sizeof w1) != 0 &&
          memcmp(w1 + 17, w2 + 17, SG2_KEYFILE_RANDOM_SIZE) != 0,
          "keyfile wrap fresh salt/nonce changes output");

    memset(&out, 0x55, sizeof out);
    check(sg2_keyfile_unwrap(&out, w1, sizeof w1, wrong, wronglen,
                             err, sizeof err) == -1 &&
          out.has_mldsa == 0 && out.ed_seed[0] == 0 &&
          out.mldsa_seed[0] == 0 &&
          strcmp(err, "wrong passphrase or corrupted key file") == 0,
          "keyfile wrong passphrase rejected and zeroed");
    check(sg2_keyfile_unwrap(&out, w1, sizeof w1 - 1u, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "not a valid encrypted key file") == 0,
          "keyfile short input rejected");
    check(sg2_keyfile_unwrap(&out, w1, sizeof w1 + 1u, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "not a valid encrypted key file") == 0,
          "keyfile long input rejected");
    check(sg2_keyfile_unwrap(&out, w1, sizeof w1, shortpass, sizeof shortpass - 1u,
                             err, sizeof err) == -1 &&
          strcmp(err, "passphrase must be 16-256 bytes") == 0,
          "keyfile short passphrase rejected");
    check(sg2_keyfile_unwrap(&out, w1, sizeof w1, longpass, sizeof longpass,
                             err, sizeof err) == -1 &&
          strcmp(err, "passphrase must be 16-256 bytes") == 0,
          "keyfile 257-byte passphrase rejected");

    memcpy(tmp, w1, sizeof tmp); tmp[0] ^= 1u;
    check(sg2_keyfile_unwrap(&out, tmp, sizeof tmp, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "not a valid encrypted key file") == 0,
          "keyfile bad magic rejected");
    memcpy(tmp, w1, sizeof tmp); tmp[4] = 2u;
    check(sg2_keyfile_unwrap(&out, tmp, sizeof tmp, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "unsupported encrypted key file version") == 0,
          "keyfile bad version rejected");
    memcpy(tmp, w1, sizeof tmp); tmp[5] = 0x00; tmp[6] = 0x10; /* 4096 KiB */
    check(sg2_keyfile_unwrap(&out, tmp, sizeof tmp, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "invalid Argon2id parameters in key file") == 0,
          "keyfile low m rejected");
    memcpy(tmp, w1, sizeof tmp); tmp[5] = 0xff; tmp[6] = 0x1f; /* 8191 KiB */
    check(sg2_keyfile_unwrap(&out, tmp, sizeof tmp, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "invalid Argon2id parameters in key file") == 0,
          "keyfile m one below min rejected");
    memcpy(tmp, w1, sizeof tmp); tmp[5] = 0x01; tmp[6] = 0x00; tmp[7] = 0x04;
    tmp[8] = 0x00; /* 262145 KiB */
    check(sg2_keyfile_unwrap(&out, tmp, sizeof tmp, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "invalid Argon2id parameters in key file") == 0,
          "keyfile m above max rejected");
    memcpy(tmp, w1, sizeof tmp); tmp[5] = tmp[6] = tmp[7] = tmp[8] = 0xff;
    check(sg2_keyfile_unwrap(&out, tmp, sizeof tmp, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "invalid Argon2id parameters in key file") == 0,
          "keyfile excessive m rejected");
    memcpy(tmp, w1, sizeof tmp); tmp[9] = 0u;
    check(sg2_keyfile_unwrap(&out, tmp, sizeof tmp, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "invalid Argon2id parameters in key file") == 0,
          "keyfile zero t rejected");
    memcpy(tmp, w1, sizeof tmp); tmp[9] = (uint8_t)(SG2_ARGON_T_MAX + 1u);
    check(sg2_keyfile_unwrap(&out, tmp, sizeof tmp, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "invalid Argon2id parameters in key file") == 0,
          "keyfile t above max rejected");
    memcpy(tmp, w1, sizeof tmp); tmp[13] = 0u;
    check(sg2_keyfile_unwrap(&out, tmp, sizeof tmp, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "invalid Argon2id parameters in key file") == 0,
          "keyfile zero p rejected");
    memcpy(tmp, w1, sizeof tmp); tmp[13] = (uint8_t)(SG2_ARGON_P_MAX + 1u);
    check(sg2_keyfile_unwrap(&out, tmp, sizeof tmp, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "invalid Argon2id parameters in key file") == 0,
          "keyfile p above max rejected");

    memcpy(tmp, w1, sizeof tmp); tmp[17] ^= 1u;
    check(sg2_keyfile_unwrap(&out, tmp, sizeof tmp, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "wrong passphrase or corrupted key file") == 0,
          "keyfile salt tamper rejected");
    memcpy(tmp, w1, sizeof tmp); tmp[33] ^= 1u;
    check(sg2_keyfile_unwrap(&out, tmp, sizeof tmp, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "wrong passphrase or corrupted key file") == 0,
          "keyfile nonce tamper rejected");
    memcpy(tmp, w1, sizeof tmp); tmp[SG2_KEYFILE_HDR_SIZE] ^= 1u;
    check(sg2_keyfile_unwrap(&out, tmp, sizeof tmp, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "wrong passphrase or corrupted key file") == 0,
          "keyfile ciphertext tamper rejected");
    memcpy(tmp, w1, sizeof tmp); tmp[sizeof tmp - 1u] ^= 1u;
    check(sg2_keyfile_unwrap(&out, tmp, sizeof tmp, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "wrong passphrase or corrupted key file") == 0,
          "keyfile tag tamper rejected");

    check(sg2_keyfile_unwrap(&out, w1, sizeof w1, pass, passlen,
                             err, sizeof err) == 0 &&
          memcmp(&out, sec, sizeof out) == 0, "keyfile unwrap roundtrip");
    check(sg2_id_public_from_secret(&derived, &out) == 0 &&
          memcmp(&derived, pub, sizeof derived) == 0,
          "keyfile unwrapped identity derives same public key");

    v1 = *sec;
    v1.has_mldsa = 0;
    memset(v1.mldsa_seed, 0, sizeof v1.mldsa_seed);
    check(sg2_keyfile_wrap(w2, &v1, pass, passlen, 8192u, 1u, 1u, rnd,
                           err, sizeof err) == -1 &&
          strcmp(err, "only v2 identities can be encrypted") == 0,
          "keyfile rejects v1 identity");
    check(sg2_keyfile_wrap(w2, sec, shortpass, sizeof shortpass - 1u,
                           8192u, 1u, 1u, rnd, err, sizeof err) == -1 &&
          strcmp(err, "passphrase must be 16-256 bytes") == 0,
          "keyfile wrap short passphrase rejected");
    check(sg2_keyfile_wrap(w2, sec, longpass, sizeof longpass,
                           8192u, 1u, 1u, rnd, err, sizeof err) == -1 &&
          strcmp(err, "passphrase must be 16-256 bytes") == 0,
          "keyfile wrap 257-byte passphrase rejected");
    check(sg2_keyfile_wrap(w2, sec, pass, passlen, 4096u, 1u, 1u, rnd,
                           err, sizeof err) == -1 &&
          strcmp(err, "invalid Argon2id parameters") == 0,
          "keyfile wrap low m rejected");
    check(sg2_keyfile_wrap(w2, sec, pass, passlen, SG2_ARGON_M_MAX_KIB + 1u,
                           1u, 1u, rnd, err, sizeof err) == -1 &&
          strcmp(err, "invalid Argon2id parameters") == 0,
          "keyfile wrap m above max rejected");
    check(sg2_keyfile_wrap(w2, sec, pass, passlen, 8192u, 0u, 1u, rnd,
                           err, sizeof err) == -1 &&
          strcmp(err, "invalid Argon2id parameters") == 0,
          "keyfile wrap zero t rejected");
    check(sg2_keyfile_wrap(w2, sec, pass, passlen, 8192u, SG2_ARGON_T_MAX + 1u,
                           1u, rnd, err, sizeof err) == -1 &&
          strcmp(err, "invalid Argon2id parameters") == 0,
          "keyfile wrap t above max rejected");
    check(sg2_keyfile_wrap(w2, sec, pass, passlen, 8192u, 1u, 0u, rnd,
                           err, sizeof err) == -1 &&
          strcmp(err, "invalid Argon2id parameters") == 0,
          "keyfile wrap zero p rejected");
    check(sg2_keyfile_wrap(w2, sec, pass, passlen, 8192u, 1u,
                           SG2_ARGON_P_MAX + 1u, rnd, err, sizeof err) == -1 &&
          strcmp(err, "invalid Argon2id parameters") == 0,
          "keyfile wrap p above max rejected");
    check(sg2_keyfile_wrap(NULL, sec, pass, passlen, 8192u, 1u, 1u, rnd,
                           err, sizeof err) == -1 && w2[0] == 0 &&
          strcmp(err, "invalid argument") == 0,
          "keyfile wrap invalid args rejected");
    check(sg2_keyfile_unwrap(NULL, w1, sizeof w1, pass, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "invalid argument") == 0,
          "keyfile unwrap NULL sec rejected");
    check(sg2_keyfile_unwrap(&out, w1, sizeof w1, NULL, passlen,
                             err, sizeof err) == -1 &&
          strcmp(err, "invalid argument") == 0,
          "keyfile unwrap NULL pass rejected");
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
    buf[4] = 3;
    check(sg2_public_id_decode(&decoded_pub, buf, SG2_ID_PUBLIC_SIZE) == -1, "public bad version");
    check(sg2_public_id_decode(&decoded_pub, NULL, SG2_ID_PUBLIC_SIZE) == -1, "public NULL rejected");

    /* legacy v1 identity compatibility: force has_mldsa=0 */
    {
        sg2_secret_id sec_v1 = *sec_a, dec_sec;
        sg2_public_id pub_v1 = *pub_a, dec_pub, derived_v1;
        sec_v1.has_mldsa = 0;
        memset(sec_v1.mldsa_seed, 0, sizeof sec_v1.mldsa_seed);
        pub_v1.has_mldsa = 0;
        memset(pub_v1.mldsa_pk, 0, sizeof pub_v1.mldsa_pk);
        check(sg2_secret_id_encode(buf, &sec_v1) == SG2_ID_SECRET_V1_SIZE, "legacy secret encode size");
        check(buf[0] == 'A' && buf[1] == 'S' && buf[2] == 'K' && buf[3] == '1' &&
              buf[4] == 1u, "legacy secret magic/version");
        memset(&dec_sec, 0x55, sizeof dec_sec);
        check(sg2_secret_id_decode(&dec_sec, buf, SG2_ID_SECRET_V1_SIZE) == 0 &&
              dec_sec.has_mldsa == 0 &&
              memcmp(dec_sec.ed_seed, sec_a->ed_seed, 32) == 0 &&
              memcmp(dec_sec.x_secret, sec_a->x_secret, 32) == 0 &&
              memcmp(dec_sec.mlkem_dk, sec_a->mlkem_dk, SG_MLKEM768_DK_BYTES) == 0 &&
              dec_sec.mldsa_seed[0] == 0 && dec_sec.mldsa_seed[31] == 0,
              "legacy secret decode fields");
        check(sg2_secret_id_decode(&dec_sec, buf, SG2_ID_SECRET_SIZE) == -1,
              "legacy secret at v2 length rejected");
        check(sg2_public_id_encode(buf, &pub_v1) == SG2_ID_PUBLIC_V1_SIZE, "legacy public encode size");
        check(buf[0] == 'A' && buf[1] == 'S' && buf[2] == 'P' && buf[3] == '1' &&
              buf[4] == 1u, "legacy public magic/version");
        memset(&dec_pub, 0x55, sizeof dec_pub);
        check(sg2_public_id_decode(&dec_pub, buf, SG2_ID_PUBLIC_V1_SIZE) == 0 &&
              dec_pub.has_mldsa == 0 &&
              memcmp(dec_pub.ed_pub, pub_a->ed_pub, 32) == 0 &&
              memcmp(dec_pub.x_pub, pub_a->x_pub, 32) == 0 &&
              memcmp(dec_pub.mlkem_ek, pub_a->mlkem_ek, SG_MLKEM768_EK_BYTES) == 0 &&
              dec_pub.mldsa_pk[0] == 0 && dec_pub.mldsa_pk[SG_MLDSA65_PK_BYTES - 1] == 0,
              "legacy public decode fields");
        check(sg2_public_id_decode(&dec_pub, buf, SG2_ID_PUBLIC_SIZE) == -1,
              "legacy public at v2 length rejected");
        check(sg2_id_public_from_secret(&derived_v1, &sec_v1) == 0 &&
              derived_v1.has_mldsa == 0 &&
              memcmp(derived_v1.ed_pub, pub_a->ed_pub, 32) == 0 &&
              memcmp(derived_v1.x_pub, pub_a->x_pub, 32) == 0 &&
              memcmp(derived_v1.mlkem_ek, pub_a->mlkem_ek, SG_MLKEM768_EK_BYTES) == 0 &&
              derived_v1.mldsa_pk[0] == 0, "public derived from legacy secret");
        sec_v1.has_mldsa = 2;
        check(sg2_secret_id_encode(buf, &sec_v1) == 0, "secret encode invalid has_mldsa");
        pub_v1.has_mldsa = 2;
        check(sg2_public_id_encode(buf, &pub_v1) == 0, "public encode invalid has_mldsa");
        /* v2 buffer with wrong version / magic rejected */
        {
            sg2_public_id fresh = *pub_a;
            check(sg2_public_id_encode(buf, &fresh) == SG2_ID_PUBLIC_SIZE, "v2 public re-encode");
            buf[4] = 1u;
            check(sg2_public_id_decode(&dec_pub, buf, SG2_ID_PUBLIC_SIZE) == -1,
                  "v2 public wrong version rejected");
            buf[4] = 2u; buf[3] = '1';
            check(sg2_public_id_decode(&dec_pub, buf, SG2_ID_PUBLIC_SIZE) == -1,
                  "v2 public wrong magic rejected");
            buf[3] = 'P'; buf[4] = 1u;
            check(sg2_public_id_decode(&dec_pub, buf, SG2_ID_PUBLIC_V1_SIZE) == -1,
                  "v2 public at v1 length rejected");
        }
    }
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
    static const uint8_t pq_seed[32] = {
        0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x7b,0x7c,0x7d,0x7e,0x7f,0x80,
        0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,0x90
    };
    uint8_t signer_pub[32], other_pub[32], signer_sk[SG_MLDSA65_SK_BYTES];
    sg2_public_id signer_id, other_id;
    sg2_options opt, oopt;
    uint8_t *ct = NULL, *pt = NULL, *ct2 = NULL;
    size_t ctlen = 0, ptlen = 0, ct2len = 0;
    char err[160];
    static const size_t sizes[] = { 0, 1, 37, CH - 1, CH, CH + 5, 2 * CH + 7 };
    size_t k;

    sg_ed25519_public_key(signer_pub, sign_seed);
    memset(other_pub, 0xAA, sizeof other_pub);
    memset(&signer_id, 0, sizeof signer_id);
    signer_id.has_mldsa = 1;
    memcpy(signer_id.ed_pub, signer_pub, 32);
    if (sg_mldsa65_keygen(signer_id.mldsa_pk, signer_sk, pq_seed) != 0) {
        check(0, "signer ML-DSA keygen");
        return;
    }
    memset(signer_sk, 0, sizeof signer_sk);
    other_id = signer_id;
    memcpy(other_id.ed_pub, other_pub, 32);

    sg2_options_init(&opt);
    opt.mode = SG2_MODE_RECIPIENT;
    opt.recipient = pub_a;
    opt.sign_seed = sign_seed;
    opt.sign_mldsa_seed = pq_seed;
    oopt = opt;
    oopt.recipient = NULL;
    oopt.recipient_sk = sec_a;
    oopt.sign_seed = NULL;
    oopt.sign_mldsa_seed = NULL;
    oopt.expected_signer = signer_pub;
    oopt.expected_hybrid_signer = &signer_id;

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
        opt.sign_mldsa_seed = NULL;
        oopt.expected_signer = NULL;
        oopt.expected_hybrid_signer = NULL;
        snprintf(name, sizeof name, "recipient unsigned roundtrip size %zu", n);
        check(seal_buf(data, n, &opt, rnd, 64, &ct, &ctlen, err, sizeof err) == 0, name);
        check(ct[4] == SG2_MODE_RECIPIENT && ct[5] == 0, "recipient unsigned header");
        check(open_buf(ct, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == 0 &&
              ptlen == n && (n == 0 || memcmp(pt, data, n) == 0), name);
        free(ct); ct = NULL; free(pt); pt = NULL;
        opt.sign_seed = sign_seed;
        opt.sign_mldsa_seed = pq_seed;
        oopt.expected_signer = signer_pub;
        oopt.expected_hybrid_signer = &signer_id;
        free(data);
    }

    /* base signed small payload for tamper tests */
    {
        static const char msg[] = "recipient-mode payload";
        size_t sig_off;
        check(seal_buf((const uint8_t *)msg, sizeof msg - 1, &opt, rnd, 64,
                       &ct, &ctlen, err, sizeof err) == 0, "signed base seal");
        sig_off = ctlen - SG2_SIG_TRAILER_SIZE;
        check(ctlen == SG2_RECIPIENT_HDR_SIZE + 4 + (sizeof msg - 1) + 16 +
               SG2_SIG_TRAILER_SIZE, "hybrid signed envelope size");
        check(ct[sig_off] == 'A' && ct[sig_off + 1] == 'S' && ct[sig_off + 2] == 'G' &&
              ct[sig_off + 3] == '2' && ct[sig_off + 4] == 2 &&
              ct[sig_off + 5] == SG2_SIG_ALG_HYBRID, "hybrid trailer fields");
        check(memcmp(ct + sig_off + SG2_SIG_OFF_ED_PUB, signer_pub, 32) == 0,
              "hybrid trailer Ed25519 pub");
        check(memcmp(ct + sig_off + SG2_SIG_OFF_PQ_PUB, signer_id.mldsa_pk,
                     SG_MLDSA65_PK_BYTES) == 0, "hybrid trailer ML-DSA-65 pub");

        /* wrong recipient */
        {
            sg2_options bad = oopt; bad.recipient_sk = sec_b;
            check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1, "wrong recipient rejected");
        }
        /* expected signer checks */
        {
            sg2_options bad;
            bad = oopt; bad.expected_signer = NULL;
            check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == 0 &&
                  ptlen == sizeof msg - 1 && memcmp(pt, msg, ptlen) == 0,
                  "hybrid open with only expected full identity");
            free(pt); pt = NULL;
            bad = oopt; bad.expected_signer = other_pub;
            check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1,
                  "expected Ed25519 signer mismatch rejected");
            bad = oopt; bad.expected_hybrid_signer = &other_id;
            check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1,
                  "expected hybrid identity mismatch rejected");
            {
                sg2_public_id pqbad = signer_id;
                pqbad.mldsa_pk[0] ^= 0x01;
                bad = oopt; bad.expected_hybrid_signer = &pqbad;
                check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1,
                      "expected ML-DSA-65 pk mismatch rejected");
            }
            {
                sg2_public_id v1_expected = signer_id;
                v1_expected.has_mldsa = 0;
                bad = oopt; bad.expected_hybrid_signer = &v1_expected;
                check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1,
                      "hybrid open with legacy expected identity rejected");
            }
            bad = oopt; bad.expected_signer = other_pub;
            check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1,
                  "inconsistent expected signers rejected");
            bad = oopt; bad.expected_signer = NULL; bad.expected_hybrid_signer = NULL;
            check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1 &&
                  strcmp(err, "signed envelope requires the signer public key") == 0,
                  "signed without expected signer rejected with message");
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
            static const size_t toffs[] = {
                0, 3, 4, 5, 6, 37, 38,
                SG2_SIG_OFF_PQ_PUB + SG_MLDSA65_PK_BYTES - 1,
                SG2_SIG_OFF_ED_SIG, SG2_SIG_OFF_ED_SIG + 63,
                SG2_SIG_OFF_PQ_SIG, SG2_SIG_OFF_PQ_SIG + SG_MLDSA65_SIG_BYTES - 1,
                SG2_SIG_TRAILER_SIZE - 1
            };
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
            /* fail-closed output: nothing remains in a regular output file and
             * nothing reaches a pipe when verification fails after chunks
             * were already decrypted. */
            {
                int in2 = tmp_fd(), of2 = tmp_fd();
                uint8_t *got = NULL; size_t gotlen = 0;
                check(in2 >= 0 && of2 >= 0, "rollback output tmp fds");
                if (in2 >= 0 && of2 >= 0 && ctlen > 0 &&
                    write_full(in2, ct, ctlen - 1) == 0 &&
                    lseek(in2, 0, SEEK_SET) == 0) {
                    check(sg2_open_fd(in2, of2, &oopt, err, sizeof err) == -1,
                          "stripped trailer rejected (regular output)");
                    check(read_all(of2, &got, &gotlen) == 0 && gotlen == 0,
                          "stripped trailer leaves no plaintext in regular output");
                }
                free(got);
                if (in2 >= 0) close(in2);
                if (of2 >= 0) close(of2);
            }
            /* failure must not truncate or overwrite pre-existing output data,
             * even when the failure happens after chunks authenticated
             * (trailing byte after the signature trailer). */
            {
                static const uint8_t pre[] = "PREFIXTAIL";
                int in2 = tmp_fd(), of2 = tmp_fd();
                uint8_t *got = NULL; size_t gotlen = 0;
                if (in2 >= 0 && of2 >= 0 && ctlen > 0) {
                    uint8_t *bad = malloc(ctlen + 1);
                    if (bad) {
                        memcpy(bad, ct, ctlen); bad[ctlen] = 0;
                        check(write_full(of2, pre, sizeof pre - 1u) == 0 &&
                              lseek(of2, 6, SEEK_SET) == 6 &&
                              write_full(in2, bad, ctlen + 1) == 0 &&
                              lseek(in2, 0, SEEK_SET) == 0,
                              "existing-output setup");
                        check(sg2_open_fd(in2, of2, &oopt, err, sizeof err) == -1,
                              "trailing data rejected with existing output");
                        check(lseek(of2, 0, SEEK_CUR) == 6,
                              "existing output offset untouched on failure");
                        check(read_all(of2, &got, &gotlen) == 0 &&
                              gotlen == sizeof pre - 1u &&
                              memcmp(got, pre, sizeof pre - 1u) == 0,
                              "existing output contents preserved on failure");
                        free(bad);
                    }
                }
                free(got);
                if (in2 >= 0) close(in2);
                if (of2 >= 0) close(of2);
            }
            {
                int in2 = tmp_fd(), pfd[2] = {-1, -1};
                uint8_t pbuf[64];
                if (in2 >= 0 && ctlen > 0 &&
                    write_full(in2, ct, ctlen - 1) == 0 &&
                    lseek(in2, 0, SEEK_SET) == 0) {
                    check(pipe(pfd) == 0, "pipe created");
                    if (pfd[0] >= 0) {
                        check(sg2_open_fd(in2, pfd[1], &oopt, err, sizeof err) == -1,
                              "stripped trailer rejected (pipe output)");
                        close(pfd[1]);
                        check(read(pfd[0], pbuf, sizeof pbuf) == 0,
                              "stripped trailer leaves no plaintext in pipe output");
                        close(pfd[0]);
                    }
                }
                if (in2 >= 0) close(in2);
            }
        }
        free(ct); ct = NULL;
    }

    /* unsigned envelope + expected_signer => rejected */
    {
        opt.sign_seed = NULL;
        opt.sign_mldsa_seed = NULL;
        check(seal_buf((const uint8_t *)"x", 1, &opt, rnd, 64, &ct, &ctlen, err, sizeof err) == 0, "unsigned base seal");
        {
            sg2_options bad = oopt; bad.expected_signer = signer_pub;
            check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1 &&
                  strcmp(err, "signature required but envelope is not signed") == 0,
                  "unsigned with expected signer rejected with message");
            bad = oopt; bad.expected_signer = NULL;
            check(open_buf(ct, ctlen, &bad, &pt, &ptlen, err, sizeof err) == -1 &&
                  strcmp(err, "signature required but envelope is not signed") == 0,
                  "unsigned with expected hybrid identity rejected with message");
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
        opt.sign_mldsa_seed = NULL;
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
        bad.sign_seed = NULL; bad.sign_mldsa_seed = pq_seed;
        check(seal_buf((const uint8_t *)"x", 1, &bad, rnd, 16, &ct2, &ct2len, err, sizeof err) == -1,
              "hybrid signing in seed mode rejected");
    }
    /* Signer seed validation and legacy Ed25519-only trailer compatibility. */
    {
        static const char msg[] = "legacy Ed25519 trailer payload";
        sg2_options lopt, lopen, bad;
        uint8_t *lct = NULL, *lpt = NULL;
        size_t lctlen = 0, lptlen = 0, sig_off2, j;
        static const size_t loffs[] = { 0, 3, 4, 5, 6, 37, 38, 101 };

        /* ML-DSA seed without Ed25519 seed is rejected */
        bad = opt;
        bad.sign_seed = NULL;
        bad.sign_mldsa_seed = pq_seed;
        check(seal_buf((const uint8_t *)"x", 1, &bad, rnd, 64,
                       &ct2, &ct2len, err, sizeof err) == -1,
              "hybrid seed without Ed25519 seed rejected");

        /* Ed25519-only signing key writes the 102-byte legacy trailer */
        lopt = opt;
        lopt.sign_seed = sign_seed;
        lopt.sign_mldsa_seed = NULL;
        lopen = oopt;
        lopen.expected_signer = signer_pub;
        lopen.expected_hybrid_signer = NULL;
        check(seal_buf((const uint8_t *)msg, sizeof msg - 1, &lopt, rnd, 64,
                       &lct, &lctlen, err, sizeof err) == 0, "legacy signed seal");
        sig_off2 = lctlen - SG2_SIG_TRAILER_V1_SIZE;
        check(lctlen == SG2_RECIPIENT_HDR_SIZE + 4 + (sizeof msg - 1) + 16 +
               SG2_SIG_TRAILER_V1_SIZE, "legacy signed envelope size");
        check(lct[sig_off2] == 'A' && lct[sig_off2 + 1] == 'S' &&
              lct[sig_off2 + 2] == 'G' && lct[sig_off2 + 3] == '2' &&
              lct[sig_off2 + 4] == 1u && lct[sig_off2 + 5] == 1u, "legacy trailer fields");
        check(memcmp(lct + sig_off2 + SG2_SIG_OFF_ED_PUB, signer_pub, 32) == 0,
              "legacy trailer signer pub");
        check(open_buf(lct, lctlen, &lopen, &lpt, &lptlen, err, sizeof err) == 0 &&
              lptlen == sizeof msg - 1 && memcmp(lpt, msg, lptlen) == 0,
              "legacy trailer open with Ed25519 expected signer");
        free(lpt); lpt = NULL;
        {
            sg2_options onlyhyb = oopt;
            onlyhyb.expected_signer = NULL;
            onlyhyb.expected_hybrid_signer = &signer_id;
            check(open_buf(lct, lctlen, &onlyhyb, &lpt, &lptlen, err, sizeof err) == -1,
                  "legacy trailer refused for v2 expected identity (downgrade)");
            onlyhyb.expected_signer = signer_pub;
            check(open_buf(lct, lctlen, &onlyhyb, &lpt, &lptlen, err, sizeof err) == -1,
                  "legacy trailer refused when both expected signers set (downgrade)");
        }
        bad = lopen; bad.expected_signer = other_pub;
        check(open_buf(lct, lctlen, &bad, &lpt, &lptlen, err, sizeof err) == -1,
              "legacy trailer wrong expected signer rejected");
        bad = lopen;
        {
            sg2_public_id wrongid = signer_id;
            memcpy(wrongid.ed_pub, other_pub, 32);
            bad.expected_signer = NULL; bad.expected_hybrid_signer = &wrongid;
            check(open_buf(lct, lctlen, &bad, &lpt, &lptlen, err, sizeof err) == -1,
                  "legacy trailer wrong v2 expected identity rejected");
        }
        for (j = 0; j < sizeof loffs / sizeof loffs[0]; j++) {
            uint8_t *tbad = malloc(lctlen);
            char name[96];
            if (!tbad) { check(0, "malloc"); break; }
            memcpy(tbad, lct, lctlen);
            tbad[sig_off2 + loffs[j]] ^= 0x01;
            snprintf(name, sizeof name, "legacy trailer tamper at +%zu rejected", loffs[j]);
            check(open_buf(tbad, lctlen, &lopen, &lpt, &lptlen, err, sizeof err) == -1, name);
            free(lpt); lpt = NULL;
            free(tbad);
        }
        check(open_buf(lct, lctlen - 1, &lopen, &lpt, &lptlen, err, sizeof err) == -1,
              "legacy trailer truncated rejected");
        free(lct);
    }
    /* Hedged ML-DSA-65 signing: optional 32-byte randomness; NULL or an
     * all-zero rnd stays deterministic; nonzero rnd changes only the
     * ML-DSA-65 signature bytes. */
    {
        static const char msg[] = "hedged signing payload";
        static const uint8_t zero_rnd[SG_MLDSA65_RND_BYTES] = {0};
        uint8_t hrnd[SG_MLDSA65_RND_BYTES];
        sg2_options hopt, hopen;
        uint8_t *dct = NULL, *zct = NULL, *hct = NULL, *hpt = NULL;
        size_t dlen = 0, zlen = 0, hlen = 0, hptlen = 0;
        size_t i, sigpos;
        const size_t pqsig_bytes = SG_MLDSA65_SIG_BYTES;

        for (i = 0; i < sizeof hrnd; i++) hrnd[i] = (uint8_t)(0xA0 + i);
        hopt = opt;
        hopt.sign_seed = sign_seed;
        hopt.sign_mldsa_seed = pq_seed;
        hopt.sign_mldsa_rnd = NULL;
        hopen = oopt;
        hopen.expected_signer = signer_pub;
        hopen.expected_hybrid_signer = &signer_id;

        check(seal_buf((const uint8_t *)msg, sizeof msg - 1, &hopt, rnd, 64,
                       &dct, &dlen, err, sizeof err) == 0, "deterministic hybrid seal");
        hopt.sign_mldsa_rnd = zero_rnd;
        check(seal_buf((const uint8_t *)msg, sizeof msg - 1, &hopt, rnd, 64,
                       &zct, &zlen, err, sizeof err) == 0, "zero-rnd hybrid seal");
        check(zlen == dlen && memcmp(zct, dct, dlen) == 0,
              "explicit zero rnd equals deterministic");
        hopt.sign_mldsa_rnd = hrnd;
        check(seal_buf((const uint8_t *)msg, sizeof msg - 1, &hopt, rnd, 64,
                       &hct, &hlen, err, sizeof err) == 0, "hedged hybrid seal");
        check(hlen == dlen, "hedged envelope size unchanged");
        sigpos = hlen - SG2_SIG_TRAILER_SIZE;
        check(memcmp(hct, dct, sigpos + SG2_SIG_OFF_PQ_SIG) == 0,
              "hedged changes only ML-DSA-65 signature bytes");
        check(memcmp(hct + sigpos + SG2_SIG_OFF_PQ_SIG,
                     dct + sigpos + SG2_SIG_OFF_PQ_SIG, pqsig_bytes) != 0,
              "hedged ML-DSA-65 signature differs");
        check(open_buf(hct, hlen, &hopen, &hpt, &hptlen, err, sizeof err) == 0 &&
              hptlen == sizeof msg - 1 && memcmp(hpt, msg, hptlen) == 0,
              "hedged hybrid open");
        free(hpt); hpt = NULL;
        {
            sg2_options bad = hopen;
            bad.expected_hybrid_signer = &other_id;
            check(open_buf(hct, hlen, &bad, &hpt, &hptlen, err, sizeof err) == -1,
                  "hedged wrong expected identity rejected");
        }
        {
            sg2_options bad = hopt;
            bad.sign_mldsa_seed = NULL;
            check(seal_buf((const uint8_t *)msg, sizeof msg - 1, &bad, rnd, 64,
                           &ct2, &ct2len, err, sizeof err) == -1 && ct2 == NULL,
                  "ML-DSA rnd without hybrid seed rejected");
        }
        free(dct); free(zct); free(hct);
    }

    /* NULL args */
    {
        check(sg2_seal_fd(-1, -1, NULL, rnd, 64, err, sizeof err) == -1, "seal NULL opt rejected");
        check(sg2_open_fd(-1, -1, NULL, err, sizeof err) == -1, "open NULL opt rejected");
    }
    free(ct); free(pt); free(ct2);
}

/* --- multi-recipient mode tests --- */
static void mk_fixed_hdr(uint8_t out[SG2_FIXED_HDR_SIZE], uint8_t mode,
                         uint8_t flags) {
    memset(out, 0, SG2_FIXED_HDR_SIZE);
    out[0] = 'A';
    out[1] = 'S';
    out[2] = (uint8_t)SG2_VERSION;
    out[3] = (uint8_t)SG2_SUITE_XCHACHA_POLY1305;
    out[4] = mode;
    out[5] = flags;
    out[6] = 0x00; out[7] = 0x00; out[8] = 0x10; out[9] = 0x00; /* 1 MiB */
}

static void mk_seed_hdr(uint8_t out[SG2_SEED_HDR_SIZE], uint64_t m,
                        uint32_t t, uint32_t p) {
    size_t i;
    mk_fixed_hdr(out, SG2_MODE_SEED, 0);
    memset(out + 14, 0, SG2_SALT_SIZE);
    for (i = 0; i < 8; i++) out[30 + i] = (uint8_t)(m >> (8u * i));
    for (i = 0; i < 4; i++) out[38 + i] = (uint8_t)(t >> (8u * i));
    for (i = 0; i < 4; i++) out[42 + i] = (uint8_t)(p >> (8u * i));
}

static void test_header_errors(void) {
    static const uint8_t seed_pw[] = "0123456789abcdef";
    sg2_options opt;
    uint8_t h[SG2_FIXED_HDR_SIZE], *pt = NULL;
    size_t ptlen = 0;
    char err[160];

    sg2_options_init(&opt);
    opt.mode = SG2_MODE_SEED;
    opt.passphrase = seed_pw;
    opt.passphrase_len = sizeof seed_pw - 1;
    memset(err, 0, sizeof err);

    /* Empty and truncated fixed headers. */
    check(open_buf(NULL, 0, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          pt == NULL && strcmp(err, "empty input (not a v2 envelope)") == 0,
          "empty input exact error");
    mk_fixed_hdr(h, SG2_MODE_SEED, 0);
    check(open_buf(h, 5, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "truncated v2 header") == 0,
          "5-byte header truncated error");
    check(open_buf(h, 13, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "truncated v2 header") == 0,
          "13-byte header truncated error");
    check(open_buf(h, 14, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "truncated v2 header") == 0,
          "seed header missing body truncated error");

    /* Seed header one byte short of its full 46 bytes, valid Argon2 params. */
    {
        uint8_t sh[SG2_SEED_HDR_SIZE];
        mk_seed_hdr(sh, SG2_ARGON_M_DEFAULT_KIB, SG2_ARGON_T_DEFAULT,
                    SG2_ARGON_P_DEFAULT);
        check(open_buf(sh, SG2_SEED_HDR_SIZE - 1, &opt, &pt, &ptlen,
                       err, sizeof err) == -1 &&
              strcmp(err, "truncated v2 header") == 0,
              "seed header 45 bytes truncated error");
    }

    /* Seed header Argon2id parameter bounds and passphrase validation. */
    {
        static const uint8_t short_pw[] = "0123456789abcde"; /* 15 bytes */
        static const struct {
            uint64_t m;
            uint32_t t, p;
            const char *name;
        } badp[] = {
            { SG2_ARGON_M_MIN_KIB - 1, 3, 1, "seed header m below min rejected" },
            { SG2_ARGON_M_MAX_KIB + 1, 3, 1, "seed header m above max rejected" },
            { SG2_ARGON_M_DEFAULT_KIB, 0, 1, "seed header t 0 rejected" },
            { SG2_ARGON_M_DEFAULT_KIB, SG2_ARGON_T_MAX + 1u, 1,
              "seed header t above max rejected" },
            { SG2_ARGON_M_DEFAULT_KIB, 3, 0, "seed header p 0 rejected" },
            { SG2_ARGON_M_DEFAULT_KIB, 3, SG2_ARGON_P_MAX + 1u,
              "seed header p above max rejected" },
        };
        uint8_t sh[SG2_SEED_HDR_SIZE], long_pw[257];
        size_t k;
        for (k = 0; k < sizeof badp / sizeof badp[0]; k++) {
            mk_seed_hdr(sh, badp[k].m, badp[k].t, badp[k].p);
            check(open_buf(sh, sizeof sh, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
                  strcmp(err, "invalid Argon2id parameters in header") == 0,
                  badp[k].name);
        }
        /* Minimum accepted bounds must pass header validation and only fail
           later at the missing chunk. */
        mk_seed_hdr(sh, SG2_ARGON_M_MIN_KIB, 1, SG2_ARGON_P_MAX);
        check(open_buf(sh, sizeof sh, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
              strcmp(err, "truncated envelope (missing chunk)") == 0,
              "seed header min m/min t/max p bounds accepted");
        /* Passphrase length bounds checked after header parameters. */
        mk_seed_hdr(sh, SG2_ARGON_M_DEFAULT_KIB, 3, 1);
        {
            sg2_options pbad = opt;
            pbad.passphrase = short_pw;
            pbad.passphrase_len = sizeof short_pw - 1;
            check(open_buf(sh, sizeof sh, &pbad, &pt, &ptlen, err, sizeof err) == -1 &&
                  strcmp(err, "passphrase must be 16-256 bytes") == 0,
                  "open rejects 15-byte passphrase with message");
            memset(long_pw, 'x', sizeof long_pw);
            pbad.passphrase = long_pw;
            pbad.passphrase_len = sizeof long_pw;
            check(open_buf(sh, sizeof sh, &pbad, &pt, &ptlen, err, sizeof err) == -1 &&
                  strcmp(err, "passphrase must be 16-256 bytes") == 0,
                  "open rejects 257-byte passphrase with message");
            pbad.passphrase = NULL;
            pbad.passphrase_len = 0;
            check(open_buf(sh, sizeof sh, &pbad, &pt, &ptlen, err, sizeof err) == -1 &&
                  strcmp(err, "passphrase must be 16-256 bytes") == 0,
                  "open rejects missing passphrase with message");
        }
    }

    /* Recipient header short and one byte short of its full 1134 bytes. */
    mk_fixed_hdr(h, SG2_MODE_RECIPIENT, 0);
    {
        uint8_t r24[24];
        memset(r24, 0, sizeof r24);
        memcpy(r24, h, SG2_FIXED_HDR_SIZE);
        check(open_buf(r24, sizeof r24, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
              strcmp(err, "truncated v2 header") == 0,
              "recipient header short truncated error");
    }
    {
        uint8_t *rb = calloc(SG2_RECIPIENT_HDR_SIZE - 1, 1);
        if (!rb) { check(0, "recipient trunc alloc"); }
        else {
            memcpy(rb, h, SG2_FIXED_HDR_SIZE);
            check(open_buf(rb, SG2_RECIPIENT_HDR_SIZE - 1, &opt, &pt, &ptlen,
                           err, sizeof err) == -1 &&
                  strcmp(err, "truncated v2 header") == 0,
                  "recipient header 1133 bytes truncated error");
            free(rb);
        }
    }

    /* Multi header truncated in the count and in the entry array. */
    mk_fixed_hdr(h, SG2_MODE_MULTI, 0);
    check(open_buf(h, 14, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "truncated v2 header") == 0,
          "multi header missing count truncated error");
    {
        uint8_t m16[16];
        memset(m16, 0, sizeof m16);
        memcpy(m16, h, SG2_FIXED_HDR_SIZE);
        check(open_buf(m16, sizeof m16, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
              strcmp(err, "truncated v2 header") == 0,
              "multi header short count truncated error");
    }
    {
        size_t n = SG2_MULTI_PREFIX_SIZE + SG2_MULTI_ENTRY_SIZE; /* count 2, 1 entry */
        uint8_t *mb = calloc(n, 1);
        if (!mb) { check(0, "multi trunc alloc"); }
        else {
            memcpy(mb, h, SG2_FIXED_HDR_SIZE);
            mb[14] = 2;
            check(open_buf(mb, n, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
                  strcmp(err, "truncated v2 header") == 0,
                  "multi header partial entries truncated error");
            free(mb);
        }
    }

    /* Signed flag validation before decoding the body. */
    mk_fixed_hdr(h, SG2_MODE_SEED, SG2_FLAG_SIGNED);
    check(open_buf(h, 14, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "signed flag invalid in seed mode") == 0,
          "library open rejects signed flag in seed mode");
    mk_fixed_hdr(h, SG2_MODE_RECIPIENT, SG2_FLAG_SIGNED);
    check(open_buf(h, 14, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "signed envelope requires the signer public key") == 0,
          "signed recipient without signer header error");
    mk_fixed_hdr(h, SG2_MODE_MULTI, SG2_FLAG_SIGNED);
    check(open_buf(h, 14, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "signed envelope requires the signer public key") == 0,
          "signed multi without signer header error");

    /* Fixed-header field errors. */
    mk_fixed_hdr(h, SG2_MODE_SEED, 0); h[0] = 'X';
    check(open_buf(h, 14, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "not a v2 envelope (bad magic; legacy text? use decrypt)") == 0,
          "bad magic exact error");
    mk_fixed_hdr(h, SG2_MODE_SEED, 0); h[2] = 0x03;
    check(open_buf(h, 14, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "unsupported envelope version (legacy v0/v0.1? use decrypt)") == 0,
          "bad version exact error");
    mk_fixed_hdr(h, SG2_MODE_SEED, 0); h[3] = 0x02;
    check(open_buf(h, 14, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "unsupported v2 suite") == 0,
          "bad suite exact error");
    mk_fixed_hdr(h, SG2_MODE_SEED, 0); h[4] = 0x04;
    check(open_buf(h, 14, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "unsupported v2 mode") == 0,
          "bad mode exact error");
    mk_fixed_hdr(h, SG2_MODE_SEED, 0); h[5] = 0x02;
    check(open_buf(h, 14, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "unsupported v2 flags") == 0,
          "bad flags exact error");
    mk_fixed_hdr(h, SG2_MODE_SEED, 0); h[6] = 0x01;
    check(open_buf(h, 14, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "invalid v2 header (chunk size/reserved)") == 0,
          "bad chunk size exact error");
    mk_fixed_hdr(h, SG2_MODE_SEED, 0); h[13] = 0x01;
    check(open_buf(h, 14, &opt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "invalid v2 header (chunk size/reserved)") == 0,
          "nonzero reserved exact error");
}

static void test_multi(const sg2_secret_id *sec_a, const sg2_public_id *pub_a,
                       const sg2_secret_id *sec_b, const sg2_public_id *pub_b) {
    uint8_t rnd[32 + 64 * 2];
    uint8_t idrnd[SG2_ID_RANDOM_SIZE];
    uint8_t signer_pub[32], signer_sk[SG_MLDSA65_SK_BYTES];
    static const uint8_t sign_seed[32] = {
        0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f,0x60,
        0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f,0x70
    };
    static const uint8_t pq_seed[32] = {
        0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x7b,0x7c,0x7d,0x7e,0x7f,0x80,
        0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,0x90
    };
    static const char msg[] = "multi-recipient constellation payload";
    const size_t msglen = sizeof msg - 1;
    sg2_secret_id sec_c;
    sg2_public_id pub_c, signer_id;
    sg2_public_id recips[2];
    sg2_options opt, oopt;
    uint8_t *ct = NULL, *pt = NULL, *ct2 = NULL, *bad = NULL;
    size_t ctlen = 0, ptlen = 0, ct2len = 0, i;
    char err[160];

    for (i = 0; i < sizeof rnd; i++) rnd[i] = (uint8_t)(0x11 + i * 7);
    for (i = 0; i < sizeof idrnd; i++) idrnd[i] = (uint8_t)(0x90 + i * 3);
    memset(&sec_c, 0, sizeof sec_c);
    memset(&pub_c, 0, sizeof pub_c);
    if (sg2_id_generate(&sec_c, &pub_c, idrnd) != 0) {
        check(0, "multi third identity keygen");
        return;
    }
    sg_ed25519_public_key(signer_pub, sign_seed);
    memset(&signer_id, 0, sizeof signer_id);
    signer_id.has_mldsa = 1;
    memcpy(signer_id.ed_pub, signer_pub, 32);
    if (sg_mldsa65_keygen(signer_id.mldsa_pk, signer_sk, pq_seed) != 0) {
        check(0, "multi signer ML-DSA keygen");
        return;
    }
    memset(signer_sk, 0, sizeof signer_sk);

    recips[0] = *pub_a;
    recips[1] = *pub_b;
    sg2_options_init(&opt);
    opt.mode = SG2_MODE_MULTI;
    opt.recipients = recips;
    opt.recipient_count = 2;
    oopt = opt;
    oopt.recipients = NULL;
    oopt.recipient_count = 0;
    oopt.recipient_sk = sec_a;

    /* Basic unsigned roundtrip to either recipient. */
    check(seal_buf((const uint8_t *)msg, msglen, &opt, rnd, sizeof rnd,
                   &ct, &ctlen, err, sizeof err) == 0, "multi seal");
    check(ctlen == SG2_MULTI_HDR_SIZE(2) + 4 + msglen + SG2_TAG_SIZE,
          "multi envelope size");
    check(ct && ct[4] == SG2_MODE_MULTI && ct[5] == 0, "multi header mode/flags");
    check(ct && ct[14] == 2 && ct[15] == 0 && ct[16] == 0 && ct[17] == 0,
          "multi header recipient count LE32");
    check(open_buf(ct, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == 0 &&
          ptlen == msglen && memcmp(pt, msg, ptlen) == 0, "multi open recipient A");
    free(pt); pt = NULL;
    oopt.recipient_sk = sec_b;
    check(open_buf(ct, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == 0 &&
          ptlen == msglen && memcmp(pt, msg, ptlen) == 0, "multi open recipient B");
    free(pt); pt = NULL;
    oopt.recipient_sk = &sec_c;
    check(open_buf(ct, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1 &&
          strcmp(err, "recipient private key does not match this envelope") == 0,
          "multi wrong recipient rejected with message");
    oopt.recipient_sk = NULL;
    check(open_buf(ct, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1,
          "multi open without key rejected");
    oopt.recipient_sk = sec_a;

    /* Determinism with fixed randomness and change with fresh randomness. */
    check(seal_buf((const uint8_t *)msg, msglen, &opt, rnd, sizeof rnd,
                   &ct2, &ct2len, err, sizeof err) == 0 &&
          ct2len == ctlen && memcmp(ct2, ct, ctlen) == 0, "multi deterministic seal");
    free(ct2); ct2 = NULL;
    {
        uint8_t rnd2[32 + 64 * 2];
        memcpy(rnd2, rnd, sizeof rnd2);
        rnd2[0] ^= 0x01; /* different content key */
        check(seal_buf((const uint8_t *)msg, msglen, &opt, rnd2, sizeof rnd2,
                       &ct2, &ct2len, err, sizeof err) == 0 &&
              !(ct2len == ctlen && memcmp(ct2, ct, ctlen) == 0),
              "multi fresh randomness changes envelope");
        check(open_buf(ct2, ct2len, &oopt, &pt, &ptlen, err, sizeof err) == 0 &&
              ptlen == msglen && memcmp(pt, msg, ptlen) == 0,
              "multi open fresh-random envelope");
        free(pt); pt = NULL;
        free(ct2); ct2 = NULL;
    }

    /* Reversed recipient order still opens for both and changes the header. */
    {
        sg2_public_id rev[2];
        rev[0] = *pub_b; rev[1] = *pub_a;
        opt.recipients = rev;
        check(seal_buf((const uint8_t *)msg, msglen, &opt, rnd, sizeof rnd,
                       &ct2, &ct2len, err, sizeof err) == 0, "multi seal reversed order");
        opt.recipients = recips;
        check(open_buf(ct2, ct2len, &oopt, &pt, &ptlen, err, sizeof err) == 0 &&
              ptlen == msglen && memcmp(pt, msg, ptlen) == 0,
              "multi reversed order opens for A");
        free(pt); pt = NULL;
        oopt.recipient_sk = sec_b;
        check(open_buf(ct2, ct2len, &oopt, &pt, &ptlen, err, sizeof err) == 0 &&
              ptlen == msglen && memcmp(pt, msg, ptlen) == 0,
              "multi reversed order opens for B");
        free(pt); pt = NULL;
        oopt.recipient_sk = sec_a;
        free(ct2); ct2 = NULL;
    }

    /* Multi-chunk payload across the 1 MiB boundary. */
    {
        uint8_t *data = malloc(CH + 5);
        if (!data) { check(0, "multi malloc"); }
        else {
            fill_pattern(data, CH + 5, 77);
            check(seal_buf(data, CH + 5, &opt, rnd, sizeof rnd,
                           &ct2, &ct2len, err, sizeof err) == 0, "multi seal multi-chunk");
            oopt.recipient_sk = sec_b;
            check(open_buf(ct2, ct2len, &oopt, &pt, &ptlen, err, sizeof err) == 0 &&
                  ptlen == CH + 5 && memcmp(pt, data, CH + 5) == 0,
                  "multi open multi-chunk recipient B");
            free(pt); pt = NULL;
            free(ct2); ct2 = NULL;
            oopt.recipient_sk = sec_a;
            free(data);
        }
    }

    /* Header / entry / ciphertext tamper and truncation fail closed. */
    bad = malloc(ctlen + 1);
    if (!bad) { check(0, "multi tamper malloc"); }
    else {
        memcpy(bad, ct, ctlen);
        bad[14] = 0; bad[15] = 0; bad[16] = 0; bad[17] = 0; /* count 0 */
        check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1 &&
              strcmp(err, "invalid multi-recipient count in header") == 0,
              "multi count 0 rejected with header count error");
        memcpy(bad, ct, ctlen);
        bad[14] = 17; bad[15] = 0; bad[16] = 0; bad[17] = 0; /* count 17 > max */
        check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1 &&
              strcmp(err, "invalid multi-recipient count in header") == 0,
              "multi count over max rejected with header count error");
        memcpy(bad, ct, ctlen);
        bad[SG2_MULTI_PREFIX_SIZE + SG2_MULTI_EPK_OFF] ^= 0x01;
        check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1,
              "multi tampered recipient A epk rejected");
        memcpy(bad, ct, ctlen);
        bad[SG2_MULTI_PREFIX_SIZE + SG2_MULTI_KEM_OFF + 7] ^= 0x01;
        check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1,
              "multi tampered recipient A kemct rejected");
        memcpy(bad, ct, ctlen);
        bad[SG2_MULTI_PREFIX_SIZE + SG2_MULTI_WRAP_OFF + 3] ^= 0x01;
        check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1,
              "multi tampered recipient A wrapped key rejected");
        memcpy(bad, ct, ctlen);
        bad[SG2_MULTI_PREFIX_SIZE + SG2_MULTI_ENTRY_SIZE + SG2_MULTI_WRAP_OFF + 3] ^= 0x01;
        check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1,
              "multi tampered recipient B wrapped key rejected for A");
        oopt.recipient_sk = sec_b;
        check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1,
              "multi tampered recipient B wrapped key rejected for B");
        oopt.recipient_sk = sec_a;
        memcpy(bad, ct, ctlen);
        bad[ctlen - 1] ^= 0x01;
        check(open_buf(bad, ctlen, &oopt, &pt, &ptlen, err, sizeof err) == -1,
              "multi tampered chunk tag rejected");
        memcpy(bad, ct, ctlen);
        bad[ctlen] = 0x00;
        check(open_buf(bad, ctlen + 1, &oopt, &pt, &ptlen, err, sizeof err) == -1,
              "multi trailing byte rejected");
        check(open_buf(ct, ctlen - 1, &oopt, &pt, &ptlen, err, sizeof err) == -1,
              "multi truncated envelope rejected");
        check(open_buf(ct, ctlen - 2, &oopt, &pt, &ptlen, err, sizeof err) == -1,
              "multi short envelope rejected");
        free(bad); bad = NULL;
    }

    /* Option validation. */
    {
        sg2_options badopt = opt;
        badopt.recipients = NULL;
        check(seal_buf((const uint8_t *)msg, msglen, &badopt, rnd, sizeof rnd,
                       &ct2, &ct2len, err, sizeof err) == -1 && ct2 == NULL,
              "multi NULL recipients rejected");
        badopt = opt; badopt.recipient_count = 0;
        check(seal_buf((const uint8_t *)msg, msglen, &badopt, rnd, sizeof rnd,
                       &ct2, &ct2len, err, sizeof err) == -1 && ct2 == NULL,
              "multi zero recipients rejected");
        badopt = opt; badopt.recipient_count = SG2_MULTI_MAX_RECIPIENTS + 1u;
        check(seal_buf((const uint8_t *)msg, msglen, &badopt, rnd, sizeof rnd,
                       &ct2, &ct2len, err, sizeof err) == -1 && ct2 == NULL,
              "multi too many recipients rejected");
        check(seal_buf((const uint8_t *)msg, msglen, &opt, rnd, sizeof rnd - 1,
                       &ct2, &ct2len, err, sizeof err) == -1 && ct2 == NULL,
              "multi short randomness rejected");
        badopt = opt; badopt.sign_mldsa_seed = pq_seed;
        check(seal_buf((const uint8_t *)msg, msglen, &badopt, rnd, sizeof rnd,
                       &ct2, &ct2len, err, sizeof err) == -1 && ct2 == NULL,
              "multi ML-DSA seed without Ed25519 seed rejected");
        badopt = opt; badopt.sign_seed = sign_seed;
        check(seal_buf((const uint8_t *)msg, msglen, &badopt, rnd, sizeof rnd,
                       &ct2, &ct2len, err, sizeof err) == 0, "multi legacy Ed25519 signed seal");
        free(ct2); ct2 = NULL;
    }

    /* Single-recipient multi envelope is accepted, and optional hybrid sign. */
    opt.recipient_count = 1;
    check(seal_buf((const uint8_t *)msg, msglen, &opt, rnd, sizeof rnd,
                   &ct2, &ct2len, err, sizeof err) == 0 &&
          ct2[4] == SG2_MODE_MULTI && ct2[5] == 0,
          "multi count 1 seal");
    check(open_buf(ct2, ct2len, &oopt, &pt, &ptlen, err, sizeof err) == 0 &&
          ptlen == msglen && memcmp(pt, msg, ptlen) == 0, "multi count 1 open");
    free(pt); pt = NULL;
    oopt.recipient_sk = sec_b;
    check(open_buf(ct2, ct2len, &oopt, &pt, &ptlen, err, sizeof err) == -1,
          "multi count 1 non-recipient rejected");
    oopt.recipient_sk = sec_a;
    free(ct2); ct2 = NULL;
    opt.recipient_count = 2;

    opt.sign_seed = sign_seed;
    opt.sign_mldsa_seed = pq_seed;
    oopt.expected_signer = signer_pub;
    oopt.expected_hybrid_signer = &signer_id;
    check(seal_buf((const uint8_t *)msg, msglen, &opt, rnd, sizeof rnd,
                   &ct2, &ct2len, err, sizeof err) == 0 &&
          ct2[4] == SG2_MODE_MULTI && ct2[5] == SG2_FLAG_SIGNED,
          "multi signed seal");
    check(ct2len == ctlen + SG2_SIG_TRAILER_SIZE, "multi signed envelope size");
    check(open_buf(ct2, ct2len, &oopt, &pt, &ptlen, err, sizeof err) == 0 &&
          ptlen == msglen && memcmp(pt, msg, ptlen) == 0,
          "multi signed open with expected hybrid signer");
    free(pt); pt = NULL;
    {
        sg2_options noexp = oopt;
        noexp.expected_signer = NULL;
        noexp.expected_hybrid_signer = NULL;
        check(open_buf(ct2, ct2len, &noexp, &pt, &ptlen, err, sizeof err) == -1 &&
              strcmp(err, "signed envelope requires the signer public key") == 0,
              "multi signed open without expected signer rejected with message");
        {
            sg2_public_id other = signer_id;
            other.ed_pub[0] ^= 0x01;
            noexp.expected_hybrid_signer = &other;
            noexp.expected_signer = other.ed_pub;
            check(open_buf(ct2, ct2len, &noexp, &pt, &ptlen, err, sizeof err) == -1,
                  "multi signed wrong expected signer rejected");
        }
    }
    {
        uint8_t *bad2 = malloc(ct2len);
        if (bad2) {
            memcpy(bad2, ct2, ct2len);
            bad2[ct2len - 1] ^= 0x01;
            check(open_buf(bad2, ct2len, &oopt, &pt, &ptlen, err, sizeof err) == -1,
                  "multi signed tampered trailer rejected");
            free(bad2);
        }
    }
    /* Expected signer on an unsigned multi envelope is rejected. */
    {
        sg2_options uo = oopt;
        uo.recipient_sk = sec_a;
        check(open_buf(ct, ctlen, &uo, &pt, &ptlen, err, sizeof err) == -1 &&
              strcmp(err, "signature required but envelope is not signed") == 0,
              "multi unsigned envelope refuses expected signer with message");
    }

    /* Maximum recipient count (16): header size, first/middle/last slot
       open, non-recipient rejection with exact error, count errors. */
    {
        sg2_public_id *many = calloc(SG2_MULTI_MAX_RECIPIENTS, sizeof *many);
        uint8_t *rnd16 = calloc(32u + 64u * SG2_MULTI_MAX_RECIPIENTS, 1);
        uint8_t *ct16 = NULL, *pt16 = NULL;
        size_t ct16len = 0, pt16len = 0, j;
        sg2_secret_id sec_d;
        sg2_public_id pub_d;
        sg2_options mopt = opt;
        sg2_options mopen;
        memset(&sec_d, 0, sizeof sec_d);
        memset(&pub_d, 0, sizeof pub_d);
        if (!many || !rnd16) {
            check(0, "multi 16 allocation");
        } else {
            for (j = 0; j < sizeof idrnd; j++) idrnd[j] = (uint8_t)(0x40 + j * 5);
            if (sg2_id_generate(&sec_d, &pub_d, idrnd) != 0) {
                check(0, "multi 16 fourth identity keygen");
            } else {
                for (j = 0; j < SG2_MULTI_MAX_RECIPIENTS; j++) {
                    if (j == 14) many[j] = pub_c;
                    else if (j == 15) many[j] = *pub_b;
                    else many[j] = *pub_a;
                }
                for (j = 0; j < 32u + 64u * SG2_MULTI_MAX_RECIPIENTS; j++)
                    rnd16[j] = (uint8_t)(0x23 + j * 11);
                mopt.recipients = many;
                mopt.recipient_count = SG2_MULTI_MAX_RECIPIENTS;
                mopt.sign_seed = NULL;
                mopt.sign_mldsa_seed = NULL;
                mopt.sign_mldsa_rnd = 0;
                mopen = mopt;
                mopen.recipients = NULL;
                mopen.recipient_count = 0;
                check(seal_buf((const uint8_t *)msg, msglen, &mopt, rnd16,
                               32u + 64u * SG2_MULTI_MAX_RECIPIENTS,
                               &ct16, &ct16len, err, sizeof err) == 0 &&
                      ct16len == SG2_MULTI_HDR_SIZE(SG2_MULTI_MAX_RECIPIENTS) +
                                     4u + msglen + SG2_TAG_SIZE,
                      "multi 16 recipients seal size");
                check(ct16 && ct16[4] == SG2_MODE_MULTI && ct16[5] == 0 &&
                      ct16[14] == 16 && ct16[15] == 0 && ct16[16] == 0 &&
                      ct16[17] == 0,
                      "multi 16 recipients header count");
                mopen.recipient_sk = sec_a;
                check(open_buf(ct16, ct16len, &mopen, &pt16, &pt16len,
                               err, sizeof err) == 0 &&
                      pt16len == msglen && memcmp(pt16, msg, pt16len) == 0,
                      "multi 16 open first slot");
                free(pt16); pt16 = NULL;
                mopen.recipient_sk = &sec_c;
                check(open_buf(ct16, ct16len, &mopen, &pt16, &pt16len,
                               err, sizeof err) == 0 &&
                      pt16len == msglen && memcmp(pt16, msg, pt16len) == 0,
                      "multi 16 open middle slot");
                free(pt16); pt16 = NULL;
                mopen.recipient_sk = sec_b;
                check(open_buf(ct16, ct16len, &mopen, &pt16, &pt16len,
                               err, sizeof err) == 0 &&
                      pt16len == msglen && memcmp(pt16, msg, pt16len) == 0,
                      "multi 16 open last slot");
                free(pt16); pt16 = NULL;
                mopen.recipient_sk = &sec_d;
                check(open_buf(ct16, ct16len, &mopen, &pt16, &pt16len,
                               err, sizeof err) == -1 && pt16 == NULL &&
                      strcmp(err,
                             "recipient private key does not match this envelope") == 0,
                      "multi 16 non-recipient rejected with message");
            }
        }
        free(ct16);
        free(pt16);
        free(many);
        free(rnd16);
    }

    free(ct); ct = NULL;
    free(pt); pt = NULL;
    free(ct2); ct2 = NULL;
}

int main(void) {
    sg2_secret_id sec_a, sec_b;
    sg2_public_id pub_a, pub_b;
    memset(&sec_a, 0, sizeof sec_a); memset(&sec_b, 0, sizeof sec_b);
    memset(&pub_a, 0, sizeof pub_a); memset(&pub_b, 0, sizeof pub_b);

    test_identities(&sec_a, &pub_a, &sec_b, &pub_b);
    test_keyfiles(&sec_a, &pub_a);
    test_seed_mode();
    test_recipient_mode(&sec_a, &pub_a, &sec_b);
    test_header_errors();
    test_multi(&sec_a, &pub_a, &sec_b, &pub_b);

    printf("sigil2 tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
