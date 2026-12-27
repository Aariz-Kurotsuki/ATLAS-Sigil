/* test_mldsa.c — ML-DSA-65 (FIPS 204) tests.
 * Official NIST ACVP sample vectors are read from tests/vectors_mldsa65_acvp.txt
 * (extracted from usnistgov/ACVP-Server ML-DSA-{keyGen,sigGen,sigVer}-FIPS204;
 * see the header of that file for provenance).  Plus roundtrip, determinism,
 * hedged signing, external/internal/externalMu equivalence, context handling,
 * tamper/malformed-hint and argument tests. */
#include "../src/mldsa.h"
#include "../src/keccak.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

static void check(int ok, const char *name) {
    if (ok) g_pass++;
    else { g_fail++; printf("  FAIL %s\n", name); }
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int unhex(const char *s, unsigned char *out, size_t cap, size_t *outlen) {
    size_t n = 0;
    while (*s) {
        int hi, lo;
        while (*s == ' ' || *s == '\n' || *s == '\r' || *s == '\t') s++;
        if (!*s) break;
        hi = hexval((unsigned char)s[0]);
        lo = s[1] ? hexval((unsigned char)s[1]) : -1;
        if (hi < 0 || lo < 0 || n >= cap) return -1;
        out[n++] = (unsigned char)((hi << 4) | lo);
        s += 2;
    }
    *outlen = n;
    return 0;
}

#define VEC_MSG_MAX 16384
typedef struct {
    char kind[16], mode[32], expect[16];
    int tc;
    unsigned char seed[32], pk[SG_MLDSA65_PK_BYTES], sk[SG_MLDSA65_SK_BYTES];
    unsigned char sig[SG_MLDSA65_SIG_BYTES];
    unsigned char msg[VEC_MSG_MAX], ctx[SG_MLDSA65_CTX_MAX + 1], mu[64], rnd[32];
    size_t msglen, ctxlen;
    int have_msg, have_ctx, have_mu, have_rnd;
} vector;

static void run_vector(const vector *v) {
    char name[128];
    if (strcmp(v->kind, "KEYGEN") == 0) {
        unsigned char pk[SG_MLDSA65_PK_BYTES], sk[SG_MLDSA65_SK_BYTES];
        snprintf(name, sizeof(name), "ACVP keygen tc=%d", v->tc);
        check(sg_mldsa65_keygen(pk, sk, v->seed) == 0 &&
              memcmp(pk, v->pk, sizeof(pk)) == 0 &&
              memcmp(sk, v->sk, sizeof(sk)) == 0, name);
    } else if (strcmp(v->kind, "SIGGEN") == 0) {
        unsigned char sig[SG_MLDSA65_SIG_BYTES], zero[32] = {0};
        const unsigned char *rnd = v->have_rnd ? v->rnd : zero;
        int r = -2;
        snprintf(name, sizeof(name), "ACVP siggen tc=%d mode=%s", v->tc, v->mode);
        if (strcmp(v->mode, "external_det") == 0 || strcmp(v->mode, "external_hedged") == 0)
            r = sg_mldsa65_sign(sig, v->sk, v->msg, v->msglen, v->ctx, v->ctxlen, rnd);
        else if (strcmp(v->mode, "internal_mu_det") == 0 || strcmp(v->mode, "internal_mu_hedged") == 0)
            r = sg_mldsa65_sign_mu(sig, v->sk, v->mu, rnd);
        else if (strcmp(v->mode, "internal_det") == 0 || strcmp(v->mode, "internal_hedged") == 0)
            r = sg_mldsa65_sign_internal(sig, v->sk, v->msg, v->msglen, rnd);
        check(r == 0 && memcmp(sig, v->sig, sizeof(sig)) == 0, name);
    } else if (strcmp(v->kind, "SIGVER") == 0) {
        int r = -2, want = strcmp(v->expect, "pass") == 0 ? 1 : 0;
        snprintf(name, sizeof(name), "ACVP sigver tc=%d mode=%s expect=%s", v->tc, v->mode, v->expect);
        if (strcmp(v->mode, "external") == 0)
            r = sg_mldsa65_verify(v->pk, v->msg, v->msglen, v->sig, v->ctx, v->ctxlen);
        else if (strcmp(v->mode, "internal_mu") == 0)
            r = sg_mldsa65_verify_mu(v->pk, v->mu, v->sig);
        else if (strcmp(v->mode, "internal") == 0)
            r = sg_mldsa65_verify_internal(v->pk, v->msg, v->msglen, v->sig);
        check(r == want, name);
    }
}

static int load_vectors(const char *path) {
    FILE *f = fopen(path, "r");
    static char line[40000];
    vector cur;
    int have = 0, count = 0;
    if (!f) { printf("  FAIL cannot open %s\n", path); return -1; }
    memset(&cur, 0, sizeof(cur));
    while (fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);
        unsigned char *dst = NULL;
        size_t cap = 0, need = 0, n = 0;
        const char *val = NULL;
        while (len && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = 0;
        if (line[0] == '#' || line[0] == 0) continue;
        if (strncmp(line, "KEYGEN", 6) == 0 || strncmp(line, "SIGGEN", 6) == 0 ||
            strncmp(line, "SIGVER", 6) == 0) {
            if (have) { run_vector(&cur); count++; }
            memset(&cur, 0, sizeof(cur));
            {
                char hdr[128];
                char *sp, *tok;
                memcpy(hdr, line, sizeof(hdr) - 1);
                hdr[sizeof(hdr) - 1] = 0;
                sp = strchr(hdr, ' ');
                if (!sp) { printf("  FAIL bad vector header: %s\n", hdr); fclose(f); return -1; }
                *sp = 0;
                snprintf(cur.kind, sizeof(cur.kind), "%.15s", hdr);
                tok = strtok(sp + 1, " ");
                while (tok) {
                    if (strncmp(tok, "tc=", 3) == 0) cur.tc = atoi(tok + 3);
                    else if (strncmp(tok, "mode=", 5) == 0) snprintf(cur.mode, sizeof(cur.mode), "%.31s", tok + 5);
                    else if (strncmp(tok, "expect=", 7) == 0) snprintf(cur.expect, sizeof(cur.expect), "%.15s", tok + 7);
                    tok = strtok(NULL, " ");
                }
            }
            have = 1;
            continue;
        }
        if (strncmp(line, "seed=", 5) == 0) { val = line + 5; dst = cur.seed; cap = sizeof(cur.seed); need = 32; }
        else if (strncmp(line, "pk=", 3) == 0) { val = line + 3; dst = cur.pk; cap = sizeof(cur.pk); need = sizeof(cur.pk); }
        else if (strncmp(line, "sk=", 3) == 0) { val = line + 3; dst = cur.sk; cap = sizeof(cur.sk); need = sizeof(cur.sk); }
        else if (strncmp(line, "sig=", 4) == 0) { val = line + 4; dst = cur.sig; cap = sizeof(cur.sig); need = sizeof(cur.sig); }
        else if (strncmp(line, "msg=", 4) == 0) { val = line + 4; dst = cur.msg; cap = sizeof(cur.msg); cur.have_msg = 1; }
        else if (strncmp(line, "ctx=", 4) == 0) { val = line + 4; dst = cur.ctx; cap = sizeof(cur.ctx); cur.have_ctx = 1; }
        else if (strncmp(line, "mu=", 3) == 0) { val = line + 3; dst = cur.mu; cap = sizeof(cur.mu); need = 64; cur.have_mu = 1; }
        else if (strncmp(line, "rnd=", 4) == 0) { val = line + 4; dst = cur.rnd; cap = sizeof(cur.rnd); need = 32; cur.have_rnd = 1; }
        else { printf("  FAIL unknown vector line\n"); fclose(f); return -1; }
        if (unhex(val, dst, cap, &n) != 0) { printf("  FAIL bad hex in vector\n"); fclose(f); return -1; }
        if (need != 0 && n != need) { printf("  FAIL bad field length\n"); fclose(f); return -1; }
        if (dst == cur.msg) cur.msglen = n;
        else if (dst == cur.ctx) cur.ctxlen = n;
    }
    if (have) { run_vector(&cur); count++; }
    fclose(f);
    return count;
}

static void hash64(const void *a, size_t alen, const void *b, size_t blen,
                   uint8_t out[64]) {
    sg_keccak k;
    sg_keccak_init(&k, SG_SHAKE256_RATE);
    if (alen) sg_keccak_absorb(&k, a, alen);
    if (blen) sg_keccak_absorb(&k, b, blen);
    sg_keccak_finalize(&k, SG_SHAKE_DOMAIN);
    sg_keccak_squeeze(&k, out, 64);
}

int main(void) {
    const char *path = "tests/vectors_mldsa65_acvp.txt";
    FILE *probe = fopen(path, "r");
    unsigned char xi[32], xi2[32], rnd[32], rnd2[32], zero[32] = {0};
    unsigned char pk[SG_MLDSA65_PK_BYTES], pk2[SG_MLDSA65_PK_BYTES];
    unsigned char sk[SG_MLDSA65_SK_BYTES], sk2[SG_MLDSA65_SK_BYTES];
    unsigned char sig[SG_MLDSA65_SIG_BYTES], sig2[SG_MLDSA65_SIG_BYTES];
    unsigned char bad[SG_MLDSA65_SIG_BYTES], badpk[SG_MLDSA65_PK_BYTES];
    unsigned char msg[300], ctx[256], bigctx[256], tr[64], mu[64], mu2[64];
    unsigned char mprime[400], mp_alt[6];
    int i, nvec;
    if (!probe) path = "vectors_mldsa65_acvp.txt";
    else fclose(probe);
    nvec = load_vectors(path);
    if (nvec < 17) { printf("  FAIL expected >= 17 official vectors, loaded %d\n", nvec); g_fail++; }
    else g_pass++;

    for (i = 0; i < 32; i++) { xi[i] = (unsigned char)(i * 3 + 1); rnd[i] = (unsigned char)(i * 7 + 5); }
    memcpy(xi2, xi, 32); xi2[0] ^= 0x80;
    memcpy(rnd2, rnd, 32); rnd2[0] ^= 0x40;
    for (i = 0; i < 300; i++) msg[i] = (unsigned char)(i * 11 + 3);
    for (i = 0; i < 256; i++) { ctx[i] = (unsigned char)i; bigctx[i] = (unsigned char)(i ^ 0x5a); }

    check(sg_mldsa65_keygen(pk, sk, xi) == 0, "keygen");
    check(sg_mldsa65_keygen(pk2, sk2, xi) == 0 && memcmp(pk, pk2, sizeof(pk)) == 0 &&
          memcmp(sk, sk2, sizeof(sk)) == 0, "keygen deterministic");
    check(sg_mldsa65_keygen(pk2, sk2, xi2) == 0 && memcmp(pk, pk2, sizeof(pk)) != 0, "keygen different seed");

    /* Deterministic roundtrip, empty context. */
    check(sg_mldsa65_sign(sig, sk, msg, sizeof(msg), NULL, 0, zero) == 0, "sign det empty ctx");
    check(sg_mldsa65_verify(pk, msg, sizeof(msg), sig, NULL, 0) == 1, "verify det empty ctx");
    check(sg_mldsa65_sign(sig2, sk, msg, sizeof(msg), NULL, 0, zero) == 0 &&
          memcmp(sig, sig2, sizeof(sig)) == 0, "sign deterministic");
    check(sg_mldsa65_verify(pk2, msg, sizeof(msg), sig, NULL, 0) == 0, "verify wrong pk");

    /* Hedged signing: different output, still verifies. */
    check(sg_mldsa65_sign(sig2, sk, msg, sizeof(msg), NULL, 0, rnd) == 0 &&
          memcmp(sig, sig2, sizeof(sig)) != 0 &&
          sg_mldsa65_verify(pk, msg, sizeof(msg), sig2, NULL, 0) == 1, "hedged sign differs and verifies");

    /* Context handling. */
    check(sg_mldsa65_sign(sig2, sk, msg, sizeof(msg), ctx, 5, zero) == 0 &&
          sg_mldsa65_verify(pk, msg, sizeof(msg), sig2, ctx, 5) == 1, "sign/verify ctx");
    check(sg_mldsa65_verify(pk, msg, sizeof(msg), sig2, NULL, 0) == 0 &&
          sg_mldsa65_verify(pk, msg, sizeof(msg), sig, ctx, 5) == 0, "ctx mismatch rejected");
    check(sg_mldsa65_sign(sig2, sk, msg, sizeof(msg), bigctx, 255, zero) == 0 &&
          sg_mldsa65_verify(pk, msg, sizeof(msg), sig2, bigctx, 255) == 1, "ctx max 255");
    check(sg_mldsa65_sign(sig2, sk, msg, sizeof(msg), bigctx, 256, zero) == -1 &&
          sg_mldsa65_verify(pk, msg, sizeof(msg), sig, bigctx, 256) == -1, "ctx 256 rejected");

    /* External vs internal interface and externalMu equivalence. */
    mprime[0] = 0x00; mprime[1] = 0x00;
    memcpy(mprime + 2, msg, sizeof(msg));
    check(sg_mldsa65_sign_internal(sig2, sk, mprime, sizeof(msg) + 2, zero) == 0 &&
          memcmp(sig, sig2, sizeof(sig)) == 0, "external == internal with M'=00 00 || msg");
    check(sg_mldsa65_verify_internal(pk, mprime, sizeof(msg) + 2, sig) == 1,
          "verify_internal cross");
    sg_shake256(pk, sizeof(pk), tr, 64);
    hash64(tr, 64, mprime, sizeof(msg) + 2, mu);
    check(sg_mldsa65_sign_mu(sig2, sk, mu, zero) == 0 &&
          memcmp(sig, sig2, sizeof(sig)) == 0, "sign_mu matches internal");
    check(sg_mldsa65_verify_mu(pk, mu, sig) == 1, "verify_mu valid");
    memcpy(mu2, mu, 64); mu2[63] ^= 0x01;
    check(sg_mldsa65_verify_mu(pk, mu2, sig) == 0, "verify_mu wrong mu rejected");

    /* Message tampering. */
    memcpy(bad, msg, sizeof(msg)); bad[17] ^= 0x01;
    check(sg_mldsa65_verify(pk, bad, sizeof(msg), sig, NULL, 0) == 0, "modified message rejected");
    check(sg_mldsa65_verify(pk, msg, sizeof(msg) - 1, sig, NULL, 0) == 0, "truncated message rejected");
    mp_alt[0] = 0x01; mp_alt[1] = 0x00; mp_alt[2] = 'a'; mp_alt[3] = 'b'; mp_alt[4] = 'c'; mp_alt[5] = 'd';
    check(sg_mldsa65_verify_internal(pk, mp_alt, 6, sig) == 0, "domain-separated M' rejected");

    /* Signature tampering. */
    memcpy(bad, sig, sizeof(sig)); bad[0] ^= 0x80;
    check(sg_mldsa65_verify(pk, msg, sizeof(msg), bad, NULL, 0) == 0, "tampered ctilde rejected");
    memcpy(bad, sig, sizeof(sig)); bad[100] ^= 0x01;
    check(sg_mldsa65_verify(pk, msg, sizeof(msg), bad, NULL, 0) == 0, "tampered z rejected");
    /* z coefficient 0 forced to decode as gamma1 (out of range, >= gamma1-beta). */
    memcpy(bad, sig, sizeof(sig)); bad[48] = 0; bad[49] = 0; bad[50] &= 0xf0;
    check(sg_mldsa65_verify(pk, msg, sizeof(msg), bad, NULL, 0) == 0, "z out of range rejected");

    /* Malformed hints: size 61 at SIG_H_OFF = 3248. */
    memcpy(bad, sig, sizeof(sig));
    bad[3248 + 55] = 0xff;
    check(sg_mldsa65_verify(pk, msg, sizeof(msg), bad, NULL, 0) == 0, "hint count > omega rejected");
    memcpy(bad, sig, sizeof(sig));
    memset(bad + 3248, 0, 61);
    bad[3248] = 5; bad[3248 + 1] = 3; bad[3248 + 55] = 2;
    check(sg_mldsa65_verify(pk, msg, sizeof(msg), bad, NULL, 0) == 0, "hint non-monotonic rejected");
    memcpy(bad, sig, sizeof(sig));
    memset(bad + 3248, 0, 61);
    bad[3248 + 10] = 1; bad[3248 + 55] = 0;
    check(sg_mldsa65_verify(pk, msg, sizeof(msg), bad, NULL, 0) == 0, "hint leftover bytes rejected");

    /* Public key tamper. */
    memcpy(badpk, pk, sizeof(pk)); badpk[40] ^= 0x01;
    check(sg_mldsa65_verify(badpk, msg, sizeof(msg), sig, NULL, 0) == 0, "tampered pk rejected");

    /* Bad arguments. */
    check(sg_mldsa65_keygen(NULL, sk, xi) == -1, "keygen NULL pk");
    check(sg_mldsa65_keygen(pk, NULL, xi) == -1, "keygen NULL sk");
    check(sg_mldsa65_keygen(pk, sk, NULL) == -1, "keygen NULL xi");
    check(sg_mldsa65_sign(NULL, sk, msg, sizeof(msg), NULL, 0, zero) == -1, "sign NULL sig");
    check(sg_mldsa65_sign(sig, NULL, msg, sizeof(msg), NULL, 0, zero) == -1, "sign NULL sk");
    check(sg_mldsa65_sign(sig, sk, msg, sizeof(msg), NULL, 0, NULL) == -1, "sign NULL rnd");
    check(sg_mldsa65_sign(sig, sk, NULL, 7, NULL, 0, zero) == -1, "sign NULL msg len>0");
    check(sg_mldsa65_sign(sig, sk, msg, sizeof(msg), NULL, 3, zero) == -1, "sign NULL ctx len>0");
    check(sg_mldsa65_sign_internal(NULL, sk, mprime, 4, zero) == -1, "sign_internal NULL sig");
    check(sg_mldsa65_sign_internal(sig, sk, NULL, 1, zero) == -1, "sign_internal NULL M'");
    check(sg_mldsa65_sign_mu(sig, sk, NULL, zero) == -1, "sign_mu NULL mu");
    check(sg_mldsa65_sign_mu(sig, sk, mu, NULL) == -1, "sign_mu NULL rnd");
    check(sg_mldsa65_verify(NULL, msg, sizeof(msg), sig, NULL, 0) == -1, "verify NULL pk");
    check(sg_mldsa65_verify(pk, NULL, 1, sig, NULL, 0) == -1, "verify NULL msg len>0");
    check(sg_mldsa65_verify(pk, msg, sizeof(msg), NULL, NULL, 0) == -1, "verify NULL sig");
    check(sg_mldsa65_verify(pk, msg, sizeof(msg), sig, NULL, 1) == -1, "verify NULL ctx len>0");
    check(sg_mldsa65_verify_internal(NULL, mprime, 4, sig) == -1, "verify_internal NULL pk");
    check(sg_mldsa65_verify_internal(pk, NULL, 1, sig) == -1, "verify_internal NULL M'");
    check(sg_mldsa65_verify_internal(pk, mprime, 4, NULL) == -1, "verify_internal NULL sig");
    check(sg_mldsa65_verify_mu(pk, NULL, sig) == -1, "verify_mu NULL mu");
    check(sg_mldsa65_verify_mu(pk, mu, NULL) == -1, "verify_mu NULL sig");
    /* NULL pointers with zero lengths are allowed (nothing to read). */
    check(sg_mldsa65_sign(sig, sk, NULL, 0, NULL, 0, zero) == 0 &&
          sg_mldsa65_verify(pk, NULL, 0, sig, NULL, 0) == 1, "empty message sign/verify");

    printf("mldsa65 tests: %d passed, %d failed (official ACVP vectors: %d)\n", g_pass, g_fail, nvec);
    return g_fail ? 1 : 0;
}
