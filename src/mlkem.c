/* mlkem.c — ML-KEM-768 (FIPS 203) from scratch, using src/keccak.h. */
#include "mlkem.h"
#include "keccak.h"
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

#define Q 3329u
#define N 256u
/* ceil(2^48 / Q): exact Barrett quotient for all values below 2^48/Q. */
#define BARRETT_Q48 ((((uint64_t)1u << 48) + Q - 1u) / Q)
#define K 3u
#define ETA1 2u
#define ETA2 2u
#define DU 10u
#define DV 4u
#define INV128 3303u

/* zetas[k] = 17^bitrev7(k) mod q (k = 0..127); zinv are their inverses. */
static const uint16_t ZETA[128] = {
    1u, 1729u, 2580u, 3289u, 2642u, 630u, 1897u, 848u, 1062u, 1919u, 193u, 797u,
    2786u, 3260u, 569u, 1746u, 296u, 2447u, 1339u, 1476u, 3046u, 56u, 2240u, 1333u,
    1426u, 2094u, 535u, 2882u, 2393u, 2879u, 1974u, 821u, 289u, 331u, 3253u, 1756u,
    1197u, 2304u, 2277u, 2055u, 650u, 1977u, 2513u, 632u, 2865u, 33u, 1320u, 1915u,
    2319u, 1435u, 807u, 452u, 1438u, 2868u, 1534u, 2402u, 2647u, 2617u, 1481u, 648u,
    2474u, 3110u, 1227u, 910u, 17u, 2761u, 583u, 2649u, 1637u, 723u, 2288u, 1100u,
    1409u, 2662u, 3281u, 233u, 756u, 2156u, 3015u, 3050u, 1703u, 1651u, 2789u, 1789u,
    1847u, 952u, 1461u, 2687u, 939u, 2308u, 2437u, 2388u, 733u, 2337u, 268u, 641u,
    1584u, 2298u, 2037u, 3220u, 375u, 2549u, 2090u, 1645u, 1063u, 319u, 2773u, 757u,
    2099u, 561u, 2466u, 2594u, 2804u, 1092u, 403u, 1026u, 1143u, 2150u, 2775u, 886u,
    1722u, 1212u, 1874u, 1029u, 2110u, 2935u, 885u, 2154u
};
static const uint16_t ZINV[128] = {
    1u, 1600u, 40u, 749u, 2481u, 1432u, 2699u, 687u, 1583u, 2760u, 69u, 543u,
    2532u, 3136u, 1410u, 2267u, 2508u, 1355u, 450u, 936u, 447u, 2794u, 1235u, 1903u,
    1996u, 1089u, 3273u, 283u, 1853u, 1990u, 882u, 3033u, 2419u, 2102u, 219u, 855u,
    2681u, 1848u, 712u, 682u, 927u, 1795u, 461u, 1891u, 2877u, 2522u, 1894u, 1010u,
    1414u, 2009u, 3296u, 464u, 2697u, 816u, 1352u, 2679u, 1274u, 1052u, 1025u, 2132u,
    1573u, 76u, 2998u, 3040u, 1175u, 2444u, 394u, 1219u, 2300u, 1455u, 2117u, 1607u,
    2443u, 554u, 1179u, 2186u, 2303u, 2926u, 2237u, 525u, 735u, 863u, 2768u, 1230u,
    2572u, 556u, 3010u, 2266u, 1684u, 1239u, 780u, 2954u, 109u, 1292u, 1031u, 1745u,
    2688u, 3061u, 992u, 2596u, 941u, 892u, 1021u, 2390u, 642u, 1868u, 2377u, 1482u,
    1540u, 540u, 1678u, 1626u, 279u, 314u, 1173u, 2573u, 3096u, 48u, 667u, 1920u,
    2229u, 1041u, 2606u, 1692u, 680u, 2746u, 568u, 3312u
};

typedef struct { uint16_t c[N]; } poly;

/* Branchless modular helpers (KyberSlash-style timing leaks avoided). */
static uint16_t addq(uint16_t a, uint16_t b) {
    uint16_t t = (uint16_t)((uint16_t)(a + b) - Q);
    return (uint16_t)(t + (Q & (uint16_t)(0u - (t >> 15))));
}
static uint16_t subq(uint16_t a, uint16_t b) {
    uint16_t t = (uint16_t)(a - b);
    return (uint16_t)(t + (Q & (uint16_t)(0u - (t >> 15))));
}
static uint16_t mulq(uint16_t a, uint16_t b) {
    uint32_t x = (uint32_t)a * b;
    uint32_t q = (uint32_t)(((uint64_t)x * BARRETT_Q48) >> 48);
    return (uint16_t)(x - q * Q);
}

/* ── NTT (linear transform without scaling; 7 layers) ───────────────────── */
static void ntt(poly *f) {
    int len, start, j, k = 1;
    for (len = 128; len >= 2; len >>= 1) {
        for (start = 0; start < (int)N; start += 2 * len) {
            uint16_t z = ZETA[k++];
            for (j = start; j < start + len; j++) {
                uint16_t t = mulq(z, f->c[j + len]);
                f->c[j + len] = subq(f->c[j], t);
                f->c[j] = addq(f->c[j], t);
            }
        }
    }
}

static void invntt(poly *f) {
    int len, start, j;
    for (len = 2; len <= 128; len <<= 1) {
        int k = 128 / len;
        for (start = 0; start < (int)N; start += 2 * len) {
            uint16_t z = ZINV[k++];
            for (j = start; j < start + len; j++) {
                uint16_t t = f->c[j], a = f->c[j + len];
                f->c[j] = addq(t, a);
                f->c[j + len] = mulq(z, subq(t, a));
            }
        }
    }
    for (j = 0; j < (int)N; j++) f->c[j] = mulq(f->c[j], INV128);
}

static void basemul(poly *out, const poly *a, const poly *b) {
    int p;
    for (p = 0; p < 128; p++) {
        uint16_t z = ZETA[64 + (p >> 1)];
        uint16_t a0 = a->c[2 * p], a1 = a->c[2 * p + 1];
        uint16_t b0 = b->c[2 * p], b1 = b->c[2 * p + 1];
        uint16_t r0, r1;
        if (p & 1) z = (uint16_t)(Q - z);
        r0 = addq(mulq(a0, b0), mulq(z, mulq(a1, b1)));
        r1 = addq(mulq(a0, b1), mulq(a1, b0));
        out->c[2 * p] = r0;
        out->c[2 * p + 1] = r1;
    }
}

static void poly_addto(poly *acc, const poly *b) {
    int i;
    for (i = 0; i < (int)N; i++) acc->c[i] = addq(acc->c[i], b->c[i]);
}

/* ── Byte encoding / decoding (FIPS 203 Alg. 5/6) ───────────────────────── */
static void byte_encode(uint8_t *out, const poly *f, unsigned d) {
    unsigned i, j, bit = 0;
    memset(out, 0, (size_t)32u * d);
    for (i = 0; i < N; i++) {
        for (j = 0; j < d; j++) {
            out[bit >> 3] |= (uint8_t)(((f->c[i] >> j) & 1u) << (bit & 7u));
            bit++;
        }
    }
}

static void byte_decode(poly *f, const uint8_t *in, unsigned d) {
    unsigned i, j, bit = 0;
    for (i = 0; i < N; i++) {
        uint32_t v = 0;
        for (j = 0; j < d; j++) {
            v |= (uint32_t)((in[bit >> 3] >> (bit & 7u)) & 1u) << j;
            bit++;
        }
        if (d == 12u) v %= Q;
        f->c[i] = (uint16_t)v;
    }
}

/* Raw 12-bit coefficient read without modular reduction (for the FIPS 203
 * encapsulation-key modulus check). */
static int check_12bit_canonical(const uint8_t *in, size_t ncoeff) {
    size_t i;
    unsigned bit = 0;
    for (i = 0; i < ncoeff; i++) {
        uint32_t v = 0;
        unsigned j;
        for (j = 0; j < 12u; j++) {
            v |= (uint32_t)((in[bit >> 3] >> (bit & 7u)) & 1u) << j;
            bit++;
        }
        if (v >= Q) return 0;
    }
    return 1;
}

static uint16_t compress_d(uint16_t x, unsigned d) {
    uint32_t num = ((uint32_t)x << d) + (Q / 2u);
    uint32_t q = (uint32_t)(((uint64_t)num * BARRETT_Q48) >> 48);
    return (uint16_t)(q & ((1u << d) - 1u));
}
static uint16_t decompress_d(uint16_t y, unsigned d) {
    return (uint16_t)(((uint32_t)y * Q + (1u << (d - 1u))) >> d);
}

/* ── Sampling ────────────────────────────────────────────────────────────── */
static void sample_ntt(poly *out, const uint8_t rho[32], uint8_t a, uint8_t b) {
    uint8_t seed[34], buf[3];
    sg_keccak xof;
    int j = 0;
    memcpy(seed, rho, 32u);
    seed[32] = a;
    seed[33] = b;
    sg_keccak_init(&xof, SG_SHAKE128_RATE);
    sg_keccak_absorb(&xof, seed, 34u);
    sg_keccak_finalize(&xof, SG_SHAKE_DOMAIN);
    while (j < (int)N) {
        uint16_t d1, d2;
        sg_keccak_squeeze(&xof, buf, 3u);
        d1 = (uint16_t)(buf[0] | ((uint16_t)(buf[1] & 0x0fu) << 8));
        d2 = (uint16_t)((buf[1] >> 4) | ((uint16_t)buf[2] << 4));
        if (d1 < Q) out->c[j++] = d1;
        if (d2 < Q && j < (int)N) out->c[j++] = d2;
    }
}

static void sample_cbd(poly *out, unsigned eta, const uint8_t seed[32], uint8_t nonce) {
    uint8_t in[33], buf[192];
    unsigned i, j, bit = 0;
    size_t need = 64u * eta;
    memcpy(in, seed, 32u);
    in[32] = nonce;
    sg_shake256(in, 33u, buf, need);
    for (i = 0; i < N; i++) {
        int x = 0, y = 0;
        for (j = 0; j < eta; j++) {
            x += (buf[bit >> 3] >> (bit & 7u)) & 1u;
            bit++;
        }
        for (j = 0; j < eta; j++) {
            y += (buf[bit >> 3] >> (bit & 7u)) & 1u;
            bit++;
        }
        out->c[i] = (uint16_t)((x - y + (int)Q) % (int)Q);
    }
}

/* ── K-PKE encrypt / decrypt (keygen is inlined in the public API) ─────── */

static void pke_encrypt(uint8_t ct[SG_MLKEM768_CT_BYTES],
                        const uint8_t ek[SG_MLKEM768_EK_BYTES],
                        const uint8_t m[32], const uint8_t r[32]) {
    poly t_hat[K], y[K], e1[K], u[K], v, e2, tmp, mu, at;
    uint8_t rho[32], nonce = 0;
    int i, j;
    for (i = 0; i < (int)K; i++) {
        byte_decode(&t_hat[i], ek + (size_t)i * 384u, 12u);
        sample_cbd(&y[i], ETA1, r, nonce++);
    }
    memcpy(rho, ek + 384u * K, 32u);
    for (i = 0; i < (int)K; i++) sample_cbd(&e1[i], ETA2, r, nonce++);
    sample_cbd(&e2, ETA2, r, nonce++);
    for (i = 0; i < (int)K; i++) ntt(&y[i]);

    for (i = 0; i < (int)K; i++) {
        memset(&u[i], 0, sizeof(u[i]));
        for (j = 0; j < (int)K; j++) {
            sample_ntt(&at, rho, (uint8_t)i, (uint8_t)j);   /* A^T[i][j] = A[j][i] */
            basemul(&tmp, &at, &y[j]);
            poly_addto(&u[i], &tmp);
        }
        invntt(&u[i]);
        poly_addto(&u[i], &e1[i]);
    }
    memset(&v, 0, sizeof(v));
    for (i = 0; i < (int)K; i++) {
        basemul(&tmp, &t_hat[i], &y[i]);
        poly_addto(&v, &tmp);
    }
    invntt(&v);
    poly_addto(&v, &e2);
    byte_decode(&mu, m, 1u);
    for (i = 0; i < (int)N; i++) mu.c[i] = decompress_d(mu.c[i], 1u);
    poly_addto(&v, &mu);

    for (i = 0; i < (int)K; i++) {
        for (j = 0; j < (int)N; j++) u[i].c[j] = compress_d(u[i].c[j], DU);
        byte_encode(ct + (size_t)i * 320u, &u[i], DU);
    }
    for (j = 0; j < (int)N; j++) v.c[j] = compress_d(v.c[j], DV);
    byte_encode(ct + 320u * K, &v, DV);
    wipe(t_hat, sizeof(t_hat)); wipe(y, sizeof(y)); wipe(e1, sizeof(e1));
    wipe(u, sizeof(u)); wipe(&v, sizeof(v)); wipe(&e2, sizeof(e2));
    wipe(&tmp, sizeof(tmp)); wipe(&mu, sizeof(mu)); wipe(&at, sizeof(at));
    wipe(rho, sizeof(rho));
}

static void pke_decrypt(uint8_t m[32], const uint8_t dk_pke[384u * K],
                        const uint8_t ct[SG_MLKEM768_CT_BYTES]) {
    poly u[K], s_hat[K], v, w, tmp;
    int i, j;
    for (i = 0; i < (int)K; i++) {
        byte_decode(&u[i], ct + (size_t)i * 320u, DU);
        for (j = 0; j < (int)N; j++) u[i].c[j] = decompress_d(u[i].c[j], DU);
        ntt(&u[i]);
        byte_decode(&s_hat[i], dk_pke + (size_t)i * 384u, 12u);
    }
    byte_decode(&v, ct + 320u * K, DV);
    for (j = 0; j < (int)N; j++) v.c[j] = decompress_d(v.c[j], DV);
    memset(&w, 0, sizeof(w));
    for (i = 0; i < (int)K; i++) {
        basemul(&tmp, &s_hat[i], &u[i]);
        poly_addto(&w, &tmp);
    }
    invntt(&w);
    for (j = 0; j < (int)N; j++) w.c[j] = subq(v.c[j], w.c[j]);
    for (j = 0; j < (int)N; j++) w.c[j] = compress_d(w.c[j], 1u);
    byte_encode(m, &w, 1u);
    wipe(u, sizeof(u)); wipe(s_hat, sizeof(s_hat)); wipe(&v, sizeof(v));
    wipe(&w, sizeof(w)); wipe(&tmp, sizeof(tmp));
}

/* ── Public API ──────────────────────────────────────────────────────────── */
int sg_mlkem768_keygen(uint8_t ek[SG_MLKEM768_EK_BYTES],
                       uint8_t dk[SG_MLKEM768_DK_BYTES],
                       const uint8_t d[32], const uint8_t z[32]) {
    uint8_t gin[33], gout[64], rho[32], sigma[32];
    poly A[K][K], s[K], e[K], t[K], tmp;
    int i, j;
    if (!ek || !dk || !d || !z) return -1;
    memcpy(gin, d, 32u);
    gin[32] = (uint8_t)K;
    sg_sha3_512(gin, 33u, gout);
    memcpy(rho, gout, 32u);
    memcpy(sigma, gout + 32, 32u);
    for (i = 0; i < (int)K; i++)
        for (j = 0; j < (int)K; j++)
            sample_ntt(&A[i][j], rho, (uint8_t)j, (uint8_t)i);
    {
        uint8_t nonce = 0;
        for (i = 0; i < (int)K; i++) sample_cbd(&s[i], ETA1, sigma, nonce++);
        for (i = 0; i < (int)K; i++) sample_cbd(&e[i], ETA1, sigma, nonce++);
    }
    for (i = 0; i < (int)K; i++) { ntt(&s[i]); ntt(&e[i]); }
    for (i = 0; i < (int)K; i++) {
        t[i] = e[i];
        for (j = 0; j < (int)K; j++) {
            basemul(&tmp, &A[i][j], &s[j]);
            poly_addto(&t[i], &tmp);
        }
        byte_encode(ek + (size_t)i * 384u, &t[i], 12u);
        byte_encode(dk + (size_t)i * 384u, &s[i], 12u);
    }
    memcpy(ek + 384u * K, rho, 32u);
    memcpy(dk + 384u * K, ek, SG_MLKEM768_EK_BYTES);
    sg_sha3_256(ek, SG_MLKEM768_EK_BYTES, dk + 384u * K + SG_MLKEM768_EK_BYTES);
    memcpy(dk + 384u * K + SG_MLKEM768_EK_BYTES + 32u, z, 32u);
    wipe(gin, sizeof(gin)); wipe(gout, sizeof(gout)); wipe(rho, sizeof(rho));
    wipe(sigma, sizeof(sigma)); wipe(A, sizeof(A)); wipe(s, sizeof(s));
    wipe(e, sizeof(e)); wipe(t, sizeof(t)); wipe(&tmp, sizeof(tmp));
    return 0;
}

int sg_mlkem768_encaps(uint8_t ct[SG_MLKEM768_CT_BYTES],
                       uint8_t ss[SG_MLKEM768_SS_BYTES],
                       const uint8_t ek[SG_MLKEM768_EK_BYTES],
                       const uint8_t m[32]) {
    uint8_t gin[64], gout[64], h_ek[32], m_copy[32];
    if (!ct || !ss || !ek || !m) return -1;
    /* FIPS 203 encapsulation key modulus check (raw 12-bit coefficients). */
    if (!check_12bit_canonical(ek, (size_t)N * K)) return -1;
    memcpy(m_copy, m, 32u);
    sg_sha3_256(ek, SG_MLKEM768_EK_BYTES, h_ek);
    memcpy(gin, m_copy, 32u);
    memcpy(gin + 32, h_ek, 32u);
    sg_sha3_512(gin, 64u, gout);
    memcpy(ss, gout, 32u);
    pke_encrypt(ct, ek, m_copy, gout + 32);
    wipe(gin, sizeof(gin)); wipe(gout, sizeof(gout)); wipe(h_ek, sizeof(h_ek));
    wipe(m_copy, sizeof(m_copy));
    return 0;
}

int sg_mlkem768_decaps(uint8_t ss[SG_MLKEM768_SS_BYTES],
                       const uint8_t ct[SG_MLKEM768_CT_BYTES],
                       const uint8_t dk[SG_MLKEM768_DK_BYTES]) {
    const uint8_t *dk_pke, *ek, *h, *z;
    uint8_t m[32], gin[64], gout[64], ct2[SG_MLKEM768_CT_BYTES];
    uint8_t jbuf[32 + SG_MLKEM768_CT_BYTES], kbar[32];
    uint32_t diff = 0, is_nonzero = 0;
    uint8_t mask = 0, keep = 0;
    int i;
    if (!ss || !ct || !dk) return -1;
    dk_pke = dk;
    ek = dk + 384u * K;
    h = dk + 384u * K + SG_MLKEM768_EK_BYTES;
    z = h + 32u;
    pke_decrypt(m, dk_pke, ct);
    memcpy(gin, m, 32u);
    memcpy(gin + 32, h, 32u);
    sg_sha3_512(gin, 64u, gout);
    memcpy(jbuf, z, 32u);
    memcpy(jbuf + 32, ct, SG_MLKEM768_CT_BYTES);
    sg_shake256(jbuf, sizeof(jbuf), kbar, 32u);
    pke_encrypt(ct2, ek, m, gout + 32);
    for (i = 0; i < (int)SG_MLKEM768_CT_BYTES; i++) diff |= (uint32_t)(ct[i] ^ ct2[i]);
    is_nonzero = (diff | (0u - diff)) >> 31; /* 1 if ct != ct2 */
    mask = (uint8_t)(0u - is_nonzero);       /* 0xff on mismatch */
    keep = (uint8_t)~mask;
    for (i = 0; i < 32; i++)
        ss[i] = (uint8_t)((gout[i] & keep) | (kbar[i] & mask));
    wipe(m, sizeof(m)); wipe(gin, sizeof(gin)); wipe(gout, sizeof(gout));
    wipe(ct2, sizeof(ct2)); wipe(jbuf, sizeof(jbuf)); wipe(kbar, sizeof(kbar));
    /* FIPS 203 requires destroying the implicit-rejection comparison flag and
     * its selection masks before returning. */
    wipe(&diff, sizeof(diff)); wipe(&is_nonzero, sizeof(is_nonzero));
    wipe(&mask, sizeof(mask)); wipe(&keep, sizeof(keep));
    return 0;
}
