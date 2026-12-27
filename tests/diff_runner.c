/* diff_runner.c — test-only bridge for tests/differential.py.
 * NOT part of the shipped engine.  Computes one primitive/envelope operation
 * with echoed hex arguments; Python cross-checks every result against
 * independent implementations (cryptography / PyNaCl / hashlib). */
#define _POSIX_C_SOURCE 200809L
#include "../src/sigil2.h"
#include "../src/sha2.h"
#include "../src/keccak.h"
#include "../src/chacha.h"
#include "../src/blake2b.h"
#include "../src/argon2.h"
#include "../src/curve25519.h"
#include "../src/mlkem.h"
#include "../src/mldsa.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* "@path" reads raw bytes from a file (for payloads larger than argv allows);
 * otherwise the argument is a hex string. */
static uint8_t *unhex(const char *s, size_t *outlen) {
    if (s[0] == '@') {
        FILE *f = fopen(s + 1, "rb");
        if (!f) return NULL;
        size_t cap = 4096, len = 0;
        uint8_t *b = malloc(cap);
        if (!b) { fclose(f); return NULL; }
        for (;;) {
            if (len == cap) {
                uint8_t *nb;
                cap *= 2u;
                nb = realloc(b, cap);
                if (!nb) { free(b); fclose(f); return NULL; }
                b = nb;
            }
            {
                size_t got = fread(b + len, 1, cap - len, f);
                len += got;
                if (got == 0) {
                    if (ferror(f)) { free(b); fclose(f); return NULL; }
                    break;
                }
            }
        }
        fclose(f);
        *outlen = len;
        return b;
    }
    size_t n = strlen(s);
    if (n % 2u != 0u) return NULL;
    uint8_t *b = malloc(n / 2u + 1u);
    if (!b) return NULL;
    for (size_t i = 0; i < n / 2u; i++) {
        int hi = hexval((unsigned char)s[2u * i]);
        int lo = hexval((unsigned char)s[2u * i + 1u]);
        if (hi < 0 || lo < 0) { free(b); return NULL; }
        b[i] = (uint8_t)((hi << 4) | lo);
    }
    *outlen = n / 2u;
    return b;
}

static void print_hex(const uint8_t *b, size_t n) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        putchar(H[b[i] >> 4]);
        putchar(H[b[i] & 15u]);
    }
}

static int arg_u32(const char *s, uint32_t *out) {
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno || !end || *end || v > 0xffffffffUL) return -1;
    *out = (uint32_t)v;
    return 0;
}

static int tmp_fd(void) {
    const char *dir = getenv("TMPDIR");
    char tmpl[512];
    int fd;
    if (!dir || !*dir) dir = "/tmp";
    if (snprintf(tmpl, sizeof tmpl, "%s/sigildiff.XXXXXX", dir) >= (int)sizeof tmpl) return -1;
    fd = mkstemp(tmpl);
    if (fd < 0) return -1;
    (void)unlink(tmpl);
    return fd;
}

static int write_full(int fd, const uint8_t *b, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, b, n);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        b += (size_t)w; n -= (size_t)w;
    }
    return 0;
}

static int read_all(int fd, uint8_t **out, size_t *outlen) {
    if (lseek(fd, 0, SEEK_SET) == (off_t)-1) return -1;
    size_t cap = 4096, len = 0;
    uint8_t *buf = malloc(cap);
    if (!buf) return -1;
    for (;;) {
        if (len == cap) {
            size_t nc = cap * 2u;
            uint8_t *nb = realloc(buf, nc);
            if (!nb) { free(buf); return -1; }
            buf = nb; cap = nc;
        }
        ssize_t r = read(fd, buf + len, cap - len);
        if (r < 0) { if (errno == EINTR) continue; free(buf); return -1; }
        if (r == 0) break;
        len += (size_t)r;
    }
    *out = buf; *outlen = len;
    return 0;
}

static int seal_buf(const sg2_options *opt, const uint8_t *rnd, size_t rndlen,
                    const uint8_t *pt, size_t ptlen, uint8_t **ct, size_t *ctlen) {
    int inf = tmp_fd(), outf = tmp_fd(), rc = -1;
    char err[256];
    *ct = NULL; *ctlen = 0;
    if (inf < 0 || outf < 0) goto done;
    if (ptlen && write_full(inf, pt, ptlen) != 0) goto done;
    if (lseek(inf, 0, SEEK_SET) == (off_t)-1) goto done;
    if (sg2_seal_fd(inf, outf, opt, rnd, rndlen, err, sizeof err) != 0) {
        fprintf(stderr, "seal: %s\n", err);
        goto done;
    }
    if (read_all(outf, ct, ctlen) != 0) goto done;
    rc = 0;
done:
    if (inf >= 0) close(inf);
    if (outf >= 0) close(outf);
    return rc;
}

static int open_buf(const sg2_options *opt, const uint8_t *ct, size_t ctlen,
                    uint8_t **pt, size_t *ptlen) {
    int inf = tmp_fd(), outf = tmp_fd(), rc = -1;
    char err[256];
    *pt = NULL; *ptlen = 0;
    if (inf < 0 || outf < 0) goto done;
    if (ctlen && write_full(inf, ct, ctlen) != 0) goto done;
    if (lseek(inf, 0, SEEK_SET) == (off_t)-1) goto done;
    if (sg2_open_fd(inf, outf, opt, err, sizeof err) != 0) {
        fprintf(stderr, "open: %s\n", err);
        goto done;
    }
    if (read_all(outf, pt, ptlen) != 0) goto done;
    rc = 0;
done:
    if (inf >= 0) close(inf);
    if (outf >= 0) close(outf);
    return rc;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: diff_runner <op> ...\n"); return 2; }
    const char *op = argv[1];
    int a = argc - 2;
    char **v = argv + 2;

#define NEED(n) do { if (a < (n)) { fprintf(stderr, "%s: need %d args\n", op, n); return 2; } } while (0)

    if (strcmp(op, "sha256") == 0 || strcmp(op, "sha512") == 0 ||
        strcmp(op, "sha3_256") == 0 || strcmp(op, "sha3_512") == 0) {
        NEED(1);
        size_t n; uint8_t *m = unhex(v[0], &n); if (!m) return 2;
        uint8_t out[64];
        if (strcmp(op, "sha256") == 0) sg_sha256(m, n, out);
        else if (strcmp(op, "sha512") == 0) sg_sha512(m, n, out);
        else if (strcmp(op, "sha3_256") == 0) sg_sha3_256(m, n, out);
        else sg_sha3_512(m, n, out);
        size_t on = (strcmp(op, "sha256") == 0 || strcmp(op, "sha3_256") == 0) ? 32u : 64u;
        print_hex(out, on); putchar('\n'); free(m); return 0;
    }
    if (strcmp(op, "shake128") == 0 || strcmp(op, "shake256") == 0) {
        NEED(2);
        size_t n, outlen; uint32_t o;
        uint8_t *m = unhex(v[0], &n); if (!m || arg_u32(v[1], &o) != 0) return 2;
        outlen = o;
        if (outlen > 4096) return 2;
        uint8_t *out = malloc(outlen ? outlen : 1); if (!out) return 1;
        if (strcmp(op, "shake128") == 0) sg_shake128(m, n, out, outlen);
        else sg_shake256(m, n, out, outlen);
        print_hex(out, outlen); putchar('\n'); free(out); free(m); return 0;
    }
    if (strcmp(op, "blake2b") == 0 || strcmp(op, "blake2b_keyed") == 0) {
        NEED(2);
        size_t n, outlen = 64; uint32_t o = 0;
        uint8_t *m = unhex(v[0], &n); if (!m) return 2;
        uint8_t *key = NULL, *out = NULL; size_t keylen = 0;
        if (strcmp(op, "blake2b_keyed") == 0) {
            NEED(3);
            key = unhex(v[1], &keylen); if (!key) { free(m); return 2; }
            if (arg_u32(v[2], &o) != 0) { free(m); free(key); return 2; }
            outlen = o;
        } else {
            if (arg_u32(v[1], &o) != 0) { free(m); return 2; }
            outlen = o;
        }
        out = malloc(outlen ? outlen : 1); if (!out) return 1;
        if (sg_blake2b(out, outlen, m, n, key, keylen) != 0) return 1;
        print_hex(out, outlen); putchar('\n'); free(out); free(m); free(key); return 0;
    }
    if (strcmp(op, "hmac_sha256") == 0 || strcmp(op, "hmac_sha512") == 0) {
        NEED(2);
        size_t kn, mn; uint8_t *k = unhex(v[0], &kn), *m = unhex(v[1], &mn);
        if (!k || !m) return 2;
        uint8_t out[64];
        if (strcmp(op, "hmac_sha256") == 0) { sg_hmac_sha256(k, kn, m, mn, out); print_hex(out, 32); }
        else { sg_hmac_sha512(k, kn, m, mn, out); print_hex(out, 64); }
        putchar('\n'); free(k); free(m); return 0;
    }
    if (strcmp(op, "hkdf_sha256") == 0 || strcmp(op, "hkdf_sha512") == 0) {
        NEED(4);
        size_t sn, in, infon; uint32_t o;
        uint8_t *salt = unhex(v[0], &sn), *ikm = unhex(v[1], &in), *info = unhex(v[2], &infon);
        if (!salt || !ikm || !info || arg_u32(v[3], &o) != 0) return 2;
        size_t outlen = o;
        if (outlen == 0 || outlen > 4096) return 2;
        uint8_t *out = malloc(outlen); if (!out) return 1;
        int rc = (strcmp(op, "hkdf_sha256") == 0)
            ? sg_hkdf_sha256(salt, sn, ikm, in, info, infon, out, outlen)
            : sg_hkdf_sha512(salt, sn, ikm, in, info, infon, out, outlen);
        if (rc != 0) return 1;
        print_hex(out, outlen); putchar('\n'); free(out); free(salt); free(ikm); free(info); return 0;
    }
    if (strcmp(op, "chacha_block") == 0 || strcmp(op, "chacha_xor") == 0) {
        NEED(3);
        size_t kn, nn, dn = 0; uint32_t ctr;
        uint8_t *k = unhex(v[0], &kn), *nonce = unhex(v[2], &nn);
        uint8_t *data = NULL;
        if (!k || !nonce || kn != 32 || nn != 12 || arg_u32(v[1], &ctr) != 0) return 2;
        if (strcmp(op, "chacha_block") == 0) {
            uint8_t out[64]; sg_chacha20_block(k, ctr, nonce, out);
            print_hex(out, 64); putchar('\n');
        } else {
            NEED(4);
            data = unhex(v[3], &dn); if (!data) return 2;
            uint8_t *out = malloc(dn ? dn : 1); if (!out) return 1;
            if (sg_chacha20_xor(k, ctr, nonce, data, out, dn) != 0) return 1;
            print_hex(out, dn); putchar('\n'); free(out);
        }
        free(k); free(nonce); free(data); return 0;
    }
    if (strcmp(op, "hchacha20") == 0) {
        NEED(2);
        size_t kn, nn; uint8_t *k = unhex(v[0], &kn), *n = unhex(v[1], &nn);
        if (!k || !n || kn != 32 || nn != 16) return 2;
        uint8_t out[32]; sg_hchacha20(k, n, out);
        print_hex(out, 32); putchar('\n'); free(k); free(n); return 0;
    }
    if (strcmp(op, "poly1305") == 0) {
        NEED(2);
        size_t kn, mn; uint8_t *k = unhex(v[0], &kn), *m = unhex(v[1], &mn);
        if (!k || !m || kn != 32) return 2;
        uint8_t tag[16]; sg_poly1305(k, m, mn, tag);
        print_hex(tag, 16); putchar('\n'); free(k); free(m); return 0;
    }
    if (strcmp(op, "aead_chacha_seal") == 0 || strcmp(op, "aead_xchacha_seal") == 0) {
        NEED(4);
        size_t kn, nn, an, pn; uint32_t dummy;
        uint8_t *k = unhex(v[0], &kn), *nonce = unhex(v[1], &nn);
        uint8_t *aad = unhex(v[2], &an), *pt = unhex(v[3], &pn);
        (void)dummy;
        if (!k || !nonce || !aad || !pt || kn != 32) return 2;
        int x = strcmp(op, "aead_xchacha_seal") == 0;
        if ((x && nn != 24) || (!x && nn != 12)) return 2;
        uint8_t *ct = malloc(pn ? pn : 1); uint8_t tag[16];
        if (!ct) return 1;
        int rc = x ? sg_xchacha20_poly1305_seal(k, nonce, aad, an, pt, pn, ct, tag)
                   : sg_chacha20_poly1305_seal(k, nonce, aad, an, pt, pn, ct, tag);
        if (rc != 0) return 1;
        print_hex(ct, pn); print_hex(tag, 16); putchar('\n');
        free(ct); free(k); free(nonce); free(aad); free(pt); return 0;
    }
    if (strcmp(op, "argon2id") == 0) {
        NEED(6);
        size_t pn, sn; uint32_t m, t, p, o;
        uint8_t *pass = unhex(v[0], &pn), *salt = unhex(v[1], &sn);
        if (!pass || !salt || arg_u32(v[2], &m) != 0 || arg_u32(v[3], &t) != 0 ||
            arg_u32(v[4], &p) != 0 || arg_u32(v[5], &o) != 0) return 2;
        size_t outlen = o;
        if (m == 0 || m > 262144 || outlen == 0 || outlen > 1024) return 2;
        size_t wb = (size_t)m * 1024u;
        uint8_t *work = malloc(wb); uint8_t *out = malloc(outlen);
        if (!work || !out) { free(work); free(out); return 1; }
        int rc = sg_argon2id(out, outlen, pass, pn, salt, sn, t, m, p, work, wb);
        if (rc != 0) { free(work); free(out); return 1; }
        print_hex(out, outlen); putchar('\n');
        free(work); free(out); free(pass); free(salt); return 0;
    }
    if (strcmp(op, "x25519") == 0 || strcmp(op, "x25519_base") == 0) {
        NEED(1);
        size_t sn, un = 0; uint8_t *s = unhex(v[0], &sn), *u = NULL, out[32];
        if (!s || sn != 32) return 2;
        if (strcmp(op, "x25519_base") == 0) sg_x25519_base(out, s);
        else {
            NEED(2);
            u = unhex(v[1], &un); if (!u || un != 32) return 2;
            sg_x25519(out, s, u);
        }
        print_hex(out, 32); putchar('\n'); free(s); free(u); return 0;
    }
    if (strcmp(op, "ed25519_pub") == 0) {
        NEED(1); size_t sn; uint8_t *s = unhex(v[0], &sn); if (!s || sn != 32) return 2;
        uint8_t pk[32]; sg_ed25519_public_key(pk, s);
        print_hex(pk, 32); putchar('\n'); free(s); return 0;
    }
    if (strcmp(op, "ed25519_sign") == 0) {
        NEED(2); size_t sn, mn; uint8_t *s = unhex(v[0], &sn), *m = unhex(v[1], &mn);
        if (!s || !m || sn != 32) return 2;
        uint8_t sig[64];
        if (sg_ed25519_sign(sig, m, mn, s) != 0) return 1;
        print_hex(sig, 64); putchar('\n'); free(s); free(m); return 0;
    }
    if (strcmp(op, "ed25519_verify") == 0) {
        NEED(3); size_t pn, mn, sgn; uint8_t *p = unhex(v[0], &pn), *m = unhex(v[1], &mn), *s = unhex(v[2], &sgn);
        if (!p || !m || !s || pn != 32 || sgn != 64) return 2;
        int r = sg_ed25519_verify(s, m, mn, p);
        printf("%d\n", r == 1 ? 1 : 0); free(p); free(m); free(s); return 0;
    }
    if (strcmp(op, "mlkem_keygen") == 0) {
        NEED(2); size_t dn, zn; uint8_t *d = unhex(v[0], &dn), *z = unhex(v[1], &zn);
        if (!d || !z || dn != 32 || zn != 32) return 2;
        uint8_t ek[SG_MLKEM768_EK_BYTES], dk[SG_MLKEM768_DK_BYTES];
        if (sg_mlkem768_keygen(ek, dk, d, z) != 0) return 1;
        print_hex(ek, sizeof ek); putchar(' '); print_hex(dk, sizeof dk); putchar('\n');
        free(d); free(z); return 0;
    }
    if (strcmp(op, "mlkem_encaps") == 0) {
        NEED(2); size_t en, mn; uint8_t *ek = unhex(v[0], &en), *m = unhex(v[1], &mn);
        if (!ek || !m || en != SG_MLKEM768_EK_BYTES || mn != 32) return 2;
        uint8_t ct[SG_MLKEM768_CT_BYTES], ss[32];
        if (sg_mlkem768_encaps(ct, ss, ek, m) != 0) return 1;
        print_hex(ct, sizeof ct); putchar(' '); print_hex(ss, 32); putchar('\n');
        free(ek); free(m); return 0;
    }
    if (strcmp(op, "mlkem_decaps") == 0) {
        NEED(2); size_t dn, cn; uint8_t *dk = unhex(v[0], &dn), *ct = unhex(v[1], &cn);
        if (!dk || !ct || dn != SG_MLKEM768_DK_BYTES || cn != SG_MLKEM768_CT_BYTES) return 2;
        uint8_t ss[32];
        if (sg_mlkem768_decaps(ss, ct, dk) != 0) return 1;
        print_hex(ss, 32); putchar('\n'); free(dk); free(ct); return 0;
    }
    if (strcmp(op, "mldsa_keygen") == 0) {
        NEED(1); size_t xn; uint8_t *x = unhex(v[0], &xn); if (!x || xn != 32) return 2;
        uint8_t pk[SG_MLDSA65_PK_BYTES], sk[SG_MLDSA65_SK_BYTES];
        if (sg_mldsa65_keygen(pk, sk, x) != 0) return 1;
        print_hex(pk, sizeof pk); putchar(' '); print_hex(sk, sizeof sk); putchar('\n');
        free(x); return 0;
    }
    if (strcmp(op, "mldsa_sign") == 0) {
        NEED(3); size_t skn, cn, mn; uint8_t zero[32] = {0};
        uint8_t *sk = unhex(v[0], &skn), *ctx = unhex(v[1], &cn), *m = unhex(v[2], &mn);
        if (!sk || !ctx || !m || skn != SG_MLDSA65_SK_BYTES) return 2;
        uint8_t sig[SG_MLDSA65_SIG_BYTES];
        if (sg_mldsa65_sign(sig, sk, m, mn, ctx, cn, zero) != 0) return 1;
        print_hex(sig, sizeof sig); putchar('\n'); free(sk); free(ctx); free(m); return 0;
    }
    if (strcmp(op, "mldsa_verify") == 0) {
        NEED(4); size_t pn, cn, mn, sgn;
        uint8_t *pk = unhex(v[0], &pn), *ctx = unhex(v[1], &cn), *m = unhex(v[2], &mn), *sig = unhex(v[3], &sgn);
        if (!pk || !ctx || !m || !sig || pn != SG_MLDSA65_PK_BYTES || sgn != SG_MLDSA65_SIG_BYTES) return 2;
        int r = sg_mldsa65_verify(pk, m, mn, sig, ctx, cn);
        printf("%d\n", r == 1 ? 1 : 0); free(pk); free(ctx); free(m); free(sig); return 0;
    }
    if (strcmp(op, "id_from_seeds") == 0) {
        NEED(5); size_t l[5];
        uint8_t *ed = unhex(v[0], &l[0]), *xs = unhex(v[1], &l[1]);
        uint8_t *d = unhex(v[2], &l[2]), *z = unhex(v[3], &l[3]), *xi = unhex(v[4], &l[4]);
        if (!ed || !xs || !d || !z || !xi ||
            l[0] != 32 || l[1] != 32 || l[2] != 32 || l[3] != 32 || l[4] != 32) return 2;
        sg2_secret_id sk; sg2_public_id pk;
        uint8_t ek[SG_MLKEM768_EK_BYTES], dk[SG_MLKEM768_DK_BYTES];
        memset(&sk, 0, sizeof sk); memset(&pk, 0, sizeof pk);
        if (sg_mlkem768_keygen(ek, dk, d, z) != 0) return 1;
        memcpy(sk.ed_seed, ed, 32); memcpy(sk.x_secret, xs, 32);
        memcpy(sk.mlkem_dk, dk, sizeof dk); memcpy(sk.mldsa_seed, xi, 32);
        sk.has_mldsa = 1;
        if (sg2_id_public_from_secret(&pk, &sk) != 0) return 1;
        uint8_t ask[SG2_ID_SECRET_SIZE], asp[SG2_ID_PUBLIC_SIZE];
        if (sg2_secret_id_encode(ask, &sk) != SG2_ID_SECRET_SIZE ||
            sg2_public_id_encode(asp, &pk) != SG2_ID_PUBLIC_SIZE) return 1;
        print_hex(ask, sizeof ask); putchar(' '); print_hex(asp, sizeof asp); putchar('\n');
        free(ed); free(xs); free(d); free(z); free(xi); return 0;
    }
    if (strcmp(op, "seal_seed") == 0) {
        NEED(6); size_t pn, sn, ptn; uint32_t m, t, p;
        uint8_t *pass = unhex(v[0], &pn), *salt = unhex(v[1], &sn), *pt = unhex(v[5], &ptn);
        if (!pass || !salt || !pt || sn != 16 || arg_u32(v[2], &m) != 0 ||
            arg_u32(v[3], &t) != 0 || arg_u32(v[4], &p) != 0) return 2;
        sg2_options opt; sg2_options_init(&opt);
        opt.mode = SG2_MODE_SEED; opt.passphrase = pass; opt.passphrase_len = pn;
        opt.argon_m_kib = m; opt.argon_t = t; opt.argon_p = p;
        uint8_t *ct = NULL; size_t ctlen = 0;
        if (seal_buf(&opt, salt, 16, pt, ptn, &ct, &ctlen) != 0) return 1;
        print_hex(ct, ctlen); putchar('\n');
        free(ct); free(pass); free(salt); free(pt); return 0;
    }
    if (strcmp(op, "seal_multi") == 0) {
        NEED(3);
        size_t rn, ptn, n = (size_t)(a - 2);
        if (n < 1u || n > 16u) return 2;
        uint8_t *rnd = unhex(v[0], &rn), *pt = unhex(v[1], &ptn);
        if (!rnd || !pt || rn != 32u + 64u * n) return 2;
        sg2_public_id recipients[16];
        memset(recipients, 0, sizeof recipients);
        for (size_t i = 0; i < n; i++) {
            size_t al;
            uint8_t *asp = unhex(v[2 + i], &al);
            if (!asp || al != SG2_ID_PUBLIC_SIZE ||
                sg2_public_id_decode(&recipients[i], asp, al) != 0) {
                free(asp); free(rnd); free(pt); return 2;
            }
            free(asp);
        }
        sg2_options opt; sg2_options_init(&opt);
        opt.mode = SG2_MODE_MULTI;
        opt.recipients = recipients;
        opt.recipient_count = n;
        uint8_t *ct = NULL; size_t ctlen = 0;
        int rc = seal_buf(&opt, rnd, rn, pt, ptn, &ct, &ctlen);
        if (rc == 0) { print_hex(ct, ctlen); putchar('\n'); }
        free(ct); free(rnd); free(pt); return rc ? 1 : 0;
    }
    if (strcmp(op, "seal_recipient") == 0) {
        NEED(3); size_t aspn, rn, ptn;
        uint8_t *asp = unhex(v[0], &aspn), *rnd = unhex(v[1], &rn), *pt = unhex(v[2], &ptn);
        if (!asp || !rnd || !pt || aspn != SG2_ID_PUBLIC_SIZE || rn != 64) return 2;
        sg2_public_id pub; if (sg2_public_id_decode(&pub, asp, aspn) != 0 || !pub.has_mldsa) return 1;
        sg2_secret_id signer; int has_signer = 0;
        memset(&signer, 0, sizeof signer);
        uint8_t rnd_sign[32] = {0};
        if (a >= 4 && strlen(v[3]) > 0) {
            size_t ssn; uint8_t *ss = unhex(v[3], &ssn);
            if (!ss || ssn != SG2_ID_SECRET_SIZE || sg2_secret_id_decode(&signer, ss, ssn) != 0 || !signer.has_mldsa) return 2;
            has_signer = 1; free(ss);
        }
        sg2_options opt; sg2_options_init(&opt);
        opt.mode = SG2_MODE_RECIPIENT; opt.recipient = &pub;
        if (has_signer) {
            opt.sign_seed = signer.ed_seed;
            opt.sign_mldsa_seed = signer.mldsa_seed;
            if (a >= 5) {
                size_t rsn; uint8_t *rs = unhex(v[4], &rsn);
                if (!rs || rsn != 32) return 2;
                memcpy(rnd_sign, rs, 32); free(rs);
            }
            opt.sign_mldsa_rnd = rnd_sign;
        }
        uint8_t *ct = NULL; size_t ctlen = 0;
        int rc = seal_buf(&opt, rnd, rn, pt, ptn, &ct, &ctlen);
        if (rc == 0) { print_hex(ct, ctlen); putchar('\n'); }
        memset(&signer, 0, sizeof signer);
        free(ct); free(asp); free(rnd); free(pt); return rc ? 1 : 0;
    }
    if (strcmp(op, "open_seed") == 0) {
        NEED(2); size_t pn, cn; uint8_t *pass = unhex(v[0], &pn), *ct = unhex(v[1], &cn);
        if (!pass || !ct) return 2;
        sg2_options opt; sg2_options_init(&opt);
        opt.mode = SG2_MODE_SEED; opt.passphrase = pass; opt.passphrase_len = pn;
        uint8_t *pt = NULL; size_t ptn = 0;
        int rc = open_buf(&opt, ct, cn, &pt, &ptn);
        if (rc == 0) { print_hex(pt, ptn); putchar('\n'); }
        free(pt); free(pass); free(ct); return rc ? 1 : 0;
    }
    if (strcmp(op, "open_recipient") == 0) {
        NEED(2); size_t askn, cn, aspn = 0;
        int allow_legacy = 0;
        uint8_t *ask = unhex(v[0], &askn), *ct = unhex(v[1], &cn);
        if (!ask || !ct || askn != SG2_ID_SECRET_SIZE) return 2;
        sg2_secret_id sk; sg2_public_id exp; int has_exp = 0;
        if (sg2_secret_id_decode(&sk, ask, askn) != 0 || !sk.has_mldsa) return 1;
        if (a >= 3 && strlen(v[2]) > 0) {
            uint8_t *asp = unhex(v[2], &aspn);
            if (!asp || aspn != SG2_ID_PUBLIC_SIZE) return 2;
            if (sg2_public_id_decode(&exp, asp, aspn) != 0 || !exp.has_mldsa) return 1;
            has_exp = 1; free(asp);
        }
        if (a >= 4 && strcmp(v[3], "1") == 0) allow_legacy = 1;
        sg2_options opt; sg2_options_init(&opt);
        opt.mode = SG2_MODE_RECIPIENT; opt.recipient_sk = &sk;
        if (has_exp) { opt.expected_signer = exp.ed_pub; opt.expected_hybrid_signer = &exp; opt.allow_legacy_signature = allow_legacy; }
        uint8_t *pt = NULL; size_t ptn = 0;
        int rc = open_buf(&opt, ct, cn, &pt, &ptn);
        if (rc == 0) { print_hex(pt, ptn); putchar('\n'); }
        memset(&sk, 0, sizeof sk); free(pt); free(ask); free(ct); return rc ? 1 : 0;
    }
    if (strcmp(op, "keyfile_wrap") == 0) {
        NEED(6); size_t askn, pn, rn; uint32_t m, t, p;
        uint8_t *ask = unhex(v[0], &askn), *pass = unhex(v[1], &pn), *rnd = unhex(v[2], &rn);
        if (!ask || !pass || !rnd || askn != SG2_ID_SECRET_SIZE || rn != SG2_KEYFILE_RANDOM_SIZE ||
            arg_u32(v[3], &m) != 0 || arg_u32(v[4], &t) != 0 || arg_u32(v[5], &p) != 0) return 2;
        sg2_secret_id sk; if (sg2_secret_id_decode(&sk, ask, askn) != 0) return 1;
        uint8_t out[SG2_KEYFILE_SIZE]; char err[256];
        if (sg2_keyfile_wrap(out, &sk, pass, pn, m, t, p, rnd, err, sizeof err) != 0) {
            fprintf(stderr, "keyfile_wrap: %s\n", err); return 1;
        }
        print_hex(out, sizeof out); putchar('\n');
        memset(&sk, 0, sizeof sk); free(ask); free(pass); free(rnd); return 0;
    }
    if (strcmp(op, "keyfile_unwrap") == 0) {
        NEED(2); size_t kn, pn; uint8_t *kf = unhex(v[0], &kn), *pass = unhex(v[1], &pn);
        if (!kf || !pass || kn != SG2_KEYFILE_SIZE) return 2;
        sg2_secret_id sk; char err[256];
        if (sg2_keyfile_unwrap(&sk, kf, kn, pass, pn, err, sizeof err) != 0) {
            fprintf(stderr, "keyfile_unwrap: %s\n", err); return 1;
        }
        uint8_t out[SG2_ID_SECRET_SIZE];
        if (sg2_secret_id_encode(out, &sk) != SG2_ID_SECRET_SIZE) return 1;
        print_hex(out, sizeof out); putchar('\n');
        memset(&sk, 0, sizeof sk); free(kf); free(pass); return 0;
    }
    fprintf(stderr, "unknown op '%s'\n", op);
    return 2;
#undef NEED
}
