/* mldsa.c — from-scratch ML-DSA-65 (FIPS 204), using src/keccak.h.
 * C99, no malloc, no external crypto.  Deterministic core: key generation
 * takes a 32-byte seed xi, signing takes a 32-byte per-message random value
 * rnd (all-zero = deterministic variant).  Plain modular arithmetic (no
 * Montgomery form).  Best-effort zeroization of secret intermediates.
 * NOT audited, no formal verification, no side-channel proof. */
#include "mldsa.h"
#include "keccak.h"
#include <string.h>

#define Q 8380417
#define N 256
#define K 6
#define L 5
#define ETA 4
#define TAU 49
#define BETA 196
#define GAMMA1 (1 << 19)
#define GAMMA2 ((Q - 1) / 32)       /* 261888 */
#define OMEGA 55
#define CTILDE_BYTES 48
#define D 13
#define TWO_D (1 << D)              /* 8192 */
#define CF_BITS 10                  /* bitlen(q-1) - d = 23 - 13 */
#define PK_T1_BYTES 320             /* 32 * CF_BITS */
#define SK_S1_BYTES 128             /* 32 * bitlen(2*eta) = 32 * 4 */
#define SK_T0_BYTES 416             /* 32 * bitlen(2^(d-1)-1 + 2^(d-1)) = 32 * 13 */
#define SK_S1_OFF 128
#define SK_S2_OFF (SK_S1_OFF + L * SK_S1_BYTES)
#define SK_T0_OFF (SK_S2_OFF + K * SK_S1_BYTES)
#define SIG_Z_BYTES 640             /* 32 * 20 */
#define SIG_H_OFF (CTILDE_BYTES + L * SIG_Z_BYTES) /* 3248 */
#define HINT_BYTES (OMEGA + K)      /* 61 */
#define W1_PACK_BYTES 128           /* 32 * 4 */
#define W1_ALL_BYTES (K * W1_PACK_BYTES) /* 768 */

/* Compile-time size checks. */
typedef char sg_mldsa_check_pk[(SG_MLDSA65_PK_BYTES == 32u + K * PK_T1_BYTES) ? 1 : -1];
typedef char sg_mldsa_check_sk[(SG_MLDSA65_SK_BYTES == 128u + L * SK_S1_BYTES + K * SK_S1_BYTES + K * SK_T0_BYTES) ? 1 : -1];
typedef char sg_mldsa_check_sig[(SG_MLDSA65_SIG_BYTES == CTILDE_BYTES + L * SIG_Z_BYTES + HINT_BYTES) ? 1 : -1];

typedef struct { int32_t c[N]; } poly;

/* ---- modular arithmetic ------------------------------------------------- */

static int32_t modq(int64_t x) {
    x %= Q;
    if (x < 0) x += Q;
    return (int32_t)x;
}
static int32_t addq(int32_t a, int32_t b) {
    int32_t r = a + b;
    if (r >= Q) r -= Q;
    return r;
}
static int32_t subq(int32_t a, int32_t b) {
    int32_t r = a - b;
    if (r < 0) r += Q;
    return r;
}
static int32_t mulq(int32_t a, int32_t b) {
    return (int32_t)(((int64_t)a * (int64_t)b) % Q);
}
static int32_t center(int32_t a) {           /* a in [0,q) -> mod± q */
    return a > (Q - 1) / 2 ? a - Q : a;
}
static int32_t abs32(int32_t x) { return x < 0 ? -x : x; }
static int32_t signed_mod(int32_t x) {      /* signed small int -> [0,q) */
    int32_t r = x % Q;
    return r < 0 ? r + Q : r;
}

static void wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

/* zetas[m] = 1753^BitRev8(m) mod q, m = 1..255 (FIPS 204 Appendix B,
 * plain rather than Montgomery form). */
static const int32_t ZETAS[256] = {
    0, 4808194, 3765607, 3761513, 5178923, 5496691, 5234739, 5178987,
    7778734, 3542485, 2682288, 2129892, 3764867, 7375178, 557458, 7159240,
    5010068, 4317364, 2663378, 6705802, 4855975, 7946292, 676590, 7044481,
    5152541, 1714295, 2453983, 1460718, 7737789, 4795319, 2815639, 2283733,
    3602218, 3182878, 2740543, 4793971, 5269599, 2101410, 3704823, 1159875,
    394148, 928749, 1095468, 4874037, 2071829, 4361428, 3241972, 2156050,
    3415069, 1759347, 7562881, 4805951, 3756790, 6444618, 6663429, 4430364,
    5483103, 3192354, 556856, 3870317, 2917338, 1853806, 3345963, 1858416,
    3073009, 1277625, 5744944, 3852015, 4183372, 5157610, 5258977, 8106357,
    2508980, 2028118, 1937570, 4564692, 2811291, 5396636, 7270901, 4158088,
    1528066, 482649, 1148858, 5418153, 7814814, 169688, 2462444, 5046034,
    4213992, 4892034, 1987814, 5183169, 1736313, 235407, 5130263, 3258457,
    5801164, 1787943, 5989328, 6125690, 3482206, 4197502, 7080401, 6018354,
    7062739, 2461387, 3035980, 621164, 3901472, 7153756, 2925816, 3374250,
    1356448, 5604662, 2683270, 5601629, 4912752, 2312838, 7727142, 7921254,
    348812, 8052569, 1011223, 6026202, 4561790, 6458164, 6143691, 1744507,
    1753, 6444997, 5720892, 6924527, 2660408, 6600190, 8321269, 2772600,
    1182243, 87208, 636927, 4415111, 4423672, 6084020, 5095502, 4663471,
    8352605, 822541, 1009365, 5926272, 6400920, 1596822, 4423473, 4620952,
    6695264, 4969849, 2678278, 4611469, 4829411, 635956, 8129971, 5925040,
    4234153, 6607829, 2192938, 6653329, 2387513, 4768667, 8111961, 5199961,
    3747250, 2296099, 1239911, 4541938, 3195676, 2642980, 1254190, 8368000,
    2998219, 141835, 8291116, 2513018, 7025525, 613238, 7070156, 6161950,
    7921677, 6458423, 4040196, 4908348, 2039144, 6500539, 7561656, 6201452,
    6757063, 2105286, 6006015, 6346610, 586241, 7200804, 527981, 5637006,
    6903432, 1994046, 2491325, 6987258, 507927, 7192532, 7655613, 6545891,
    5346675, 8041997, 2647994, 3009748, 5767564, 4148469, 749577, 4357667,
    3980599, 2569011, 6764887, 1723229, 1665318, 2028038, 1163598, 5011144,
    3994671, 8368538, 7009900, 3020393, 3363542, 214880, 545376, 7609976,
    3105558, 7277073, 508145, 7826699, 860144, 3430436, 140244, 6866265,
    6195333, 3123762, 2358373, 6187330, 5365997, 6663603, 2926054, 7987710,
    8077412, 3531229, 4405932, 4606686, 1900052, 7598542, 1054478, 7648983
};

/* ---- NTT (FIPS 204 Algorithms 41, 42) ----------------------------------- */

static void ntt(poly *p) {
    int32_t *w = p->c;
    int m = 0, len, start, j;
    for (len = 128; len >= 1; len >>= 1) {
        for (start = 0; start < N; start += 2 * len) {
            int32_t z = ZETAS[++m];
            for (j = start; j < start + len; j++) {
                int32_t t = mulq(z, w[j + len]);
                w[j + len] = subq(w[j], t);
                w[j] = addq(w[j], t);
            }
        }
    }
}

static void invntt(poly *p) {
    int32_t *w = p->c;
    int m = 256, len, start, j;
    for (len = 1; len < N; len <<= 1) {
        for (start = 0; start < N; start += 2 * len) {
            int32_t z = Q - ZETAS[--m];
            for (j = start; j < start + len; j++) {
                int32_t t = w[j];
                w[j] = addq(t, w[j + len]);
                w[j + len] = mulq(z, subq(t, w[j + len]));
            }
        }
    }
    for (j = 0; j < N; j++) w[j] = mulq(w[j], 8347681); /* 256^-1 mod q */
}

/* ---- bit packing (Algorithms 16..19) ------------------------------------ */

/* Pack 256 coefficients into 32*bits bytes, little-endian bit order.
 * simple=1: SimpleBitPack (value = w); simple=0: BitPack (value = b - w). */
static void pack_poly(uint8_t *out, const int32_t w[N], unsigned bits,
                      int32_t b, int simple) {
    uint64_t acc = 0;
    unsigned nbits = 0;
    size_t idx = 0;
    uint32_t mask = (1u << bits) - 1u;
    int i;
    for (i = 0; i < N; i++) {
        uint32_t v = simple ? (uint32_t)w[i] : (uint32_t)(b - w[i]);
        acc |= (uint64_t)(v & mask) << nbits;
        nbits += bits;
        while (nbits >= 8u) {
            out[idx++] = (uint8_t)(acc & 0xffu);
            acc >>= 8;
            nbits -= 8u;
        }
    }
}

static void unpack_poly(int32_t w[N], const uint8_t *in, unsigned bits,
                        int32_t b, int simple) {
    uint64_t acc = 0;
    unsigned nbits = 0;
    size_t idx = 0;
    uint32_t mask = (1u << bits) - 1u;
    int i;
    for (i = 0; i < N; i++) {
        while (nbits < bits) {
            acc |= (uint64_t)in[idx++] << nbits;
            nbits += 8u;
        }
        uint32_t v = (uint32_t)(acc & mask);
        acc >>= bits;
        nbits -= bits;
        w[i] = simple ? (int32_t)v : (int32_t)((int64_t)b - (int64_t)v);
    }
}

/* ---- hints (Algorithms 20, 21) ------------------------------------------ */

static void hint_pack(uint8_t out[HINT_BYTES], const poly h[K]) {
    size_t idx = 0;
    int i, j;
    memset(out, 0, HINT_BYTES);
    for (i = 0; i < K; i++) {
        for (j = 0; j < N; j++) {
            if (h[i].c[j] != 0) out[idx++] = (uint8_t)j;
        }
        out[OMEGA + i] = (uint8_t)idx;
    }
}

static int hint_unpack(poly h[K], const uint8_t y[HINT_BYTES]) {
    size_t idx = 0;
    int i;
    memset(h, 0, sizeof(poly) * K);
    for (i = 0; i < K; i++) {
        size_t limit = y[OMEGA + i];
        if (limit < idx || limit > OMEGA) return -1;
        size_t first = idx;
        while (idx < limit) {
            if (idx > first && y[idx - 1] >= y[idx]) return -1;
            h[i].c[y[idx]] = 1;
            idx++;
        }
    }
    for (i = (int)idx; i < OMEGA; i++) {
        if (y[i] != 0) return -1;
    }
    return 0;
}

/* ---- sampling (Algorithms 29..34) --------------------------------------- */

static const int32_t REJ = 127;

static int32_t coeff_half_byte(uint8_t b) { /* eta = 4 */
    if (b < 9) return 4 - (int32_t)b;
    return REJ;
}

static void rej_ntt_poly(poly *out, const uint8_t seed[34]) {
    sg_keccak x;
    uint8_t s[3];
    int j = 0;
    sg_keccak_init(&x, SG_SHAKE128_RATE);
    sg_keccak_absorb(&x, seed, 34);
    sg_keccak_finalize(&x, SG_SHAKE_DOMAIN);
    while (j < N) {
        sg_keccak_squeeze(&x, s, 3);
        uint32_t z = ((uint32_t)(s[2] & 0x7fu) << 16) |
                     ((uint32_t)s[1] << 8) | (uint32_t)s[0];
        if (z < (uint32_t)Q) out->c[j++] = (int32_t)z;
    }
}

static void rej_bounded_poly(poly *out, const uint8_t seed[66]) {
    sg_keccak x;
    uint8_t z;
    int j = 0;
    sg_keccak_init(&x, SG_SHAKE256_RATE);
    sg_keccak_absorb(&x, seed, 66);
    sg_keccak_finalize(&x, SG_SHAKE_DOMAIN);
    while (j < N) {
        sg_keccak_squeeze(&x, &z, 1);
        int32_t z0 = coeff_half_byte((uint8_t)(z & 0x0fu));
        int32_t z1 = coeff_half_byte((uint8_t)(z >> 4));
        if (z0 != REJ) out->c[j++] = z0;
        if (z1 != REJ && j < N) out->c[j++] = z1;
    }
}

static void expand_a(const uint8_t rho[32], poly A[K][L]) {
    uint8_t seed[34];
    int r, s;
    memcpy(seed, rho, 32);
    for (r = 0; r < K; r++) {
        for (s = 0; s < L; s++) {
            seed[32] = (uint8_t)s;
            seed[33] = (uint8_t)r;
            rej_ntt_poly(&A[r][s], seed);
        }
    }
    wipe(seed, sizeof(seed));
}

static void expand_s(const uint8_t rhoprime[64], poly s1[L], poly s2[K]) {
    uint8_t seed[66];
    int r;
    memcpy(seed, rhoprime, 64);
    for (r = 0; r < L; r++) {
        seed[64] = (uint8_t)r;
        seed[65] = 0;
        rej_bounded_poly(&s1[r], seed);
    }
    for (r = 0; r < K; r++) {
        unsigned v = (unsigned)(r + L);
        seed[64] = (uint8_t)(v & 0xffu);
        seed[65] = (uint8_t)((v >> 8) & 0xffu);
        rej_bounded_poly(&s2[r], seed);
    }
    wipe(seed, sizeof(seed));
}

static void expand_mask(const uint8_t rhoprime[64], uint32_t kappa, poly y[L]) {
    uint8_t seed[66];
    uint8_t v[SIG_Z_BYTES];
    int r;
    memcpy(seed, rhoprime, 64);
    for (r = 0; r < L; r++) {
        uint32_t vv = kappa + (uint32_t)r;
        seed[64] = (uint8_t)(vv & 0xffu);
        seed[65] = (uint8_t)((vv >> 8) & 0xffu);
        sg_shake256(seed, 66, v, SIG_Z_BYTES);
        unpack_poly(y[r].c, v, 20, GAMMA1, 0);
    }
    wipe(seed, sizeof(seed));
    wipe(v, sizeof(v));
}

static void sample_in_ball(const uint8_t ctilde[CTILDE_BYTES], poly *c) {
    sg_keccak x;
    uint8_t s[8], j;
    int i;
    memset(c, 0, sizeof(*c));
    sg_keccak_init(&x, SG_SHAKE256_RATE);
    sg_keccak_absorb(&x, ctilde, CTILDE_BYTES);
    sg_keccak_finalize(&x, SG_SHAKE_DOMAIN);
    sg_keccak_squeeze(&x, s, 8);
    for (i = N - TAU; i < N; i++) {
        sg_keccak_squeeze(&x, &j, 1);
        while (j > i) sg_keccak_squeeze(&x, &j, 1);
        c->c[i] = c->c[j];
        unsigned hbit = (unsigned)(i + TAU - N);
        unsigned sign = (unsigned)((s[hbit >> 3] >> (hbit & 7u)) & 1u);
        c->c[j] = sign ? Q - 1 : 1;
    }
    wipe(s, sizeof(s));
}

/* ---- rounding and hints (Algorithms 35..40) ----------------------------- */

static void power2round(int32_t r, int32_t *r1, int32_t *r0) {
    int32_t rp = modq(r);
    int32_t raw = rp & (TWO_D - 1);       /* rp mod 2^d */
    int32_t lo = raw > TWO_D / 2 ? raw - TWO_D : raw;
    *r1 = (rp - lo) / TWO_D;
    *r0 = lo;
}

static void decompose(int32_t r, int32_t *r1, int32_t *r0) {
    int32_t rp = modq(r);
    const int32_t alpha = 2 * GAMMA2;
    int32_t raw = rp % alpha;
    int32_t lo = raw > GAMMA2 ? raw - alpha : raw;
    if (rp - lo == Q - 1) {
        *r1 = 0;
        *r0 = lo - 1;
    } else {
        *r1 = (rp - lo) / alpha;
        *r0 = lo;
    }
}

static int32_t high_bits(int32_t r) {
    int32_t r1, r0;
    decompose(r, &r1, &r0);
    return r1;
}

static int make_hint(int32_t z, int32_t r) {
    int32_t r1 = high_bits(r);
    int32_t v1 = high_bits(addq(modq(r), modq(z)));
    return r1 != v1 ? 1 : 0;
}

static int32_t use_hint(int h, int32_t r) {
    const int32_t m = (Q - 1) / (2 * GAMMA2); /* 16 */
    int32_t r1, r0;
    decompose(r, &r1, &r0);
    if (h == 1) {
        if (r0 > 0) return (r1 + 1) % m;
        return (r1 + m - 1) % m;
    }
    return r1;
}

/* ---- hashing helpers ----------------------------------------------------- */

static void hash_mu(uint8_t mu[64], const uint8_t tr[64],
                    const uint8_t *m, size_t mlen) {
    sg_keccak k;
    sg_keccak_init(&k, SG_SHAKE256_RATE);
    sg_keccak_absorb(&k, tr, 64);
    if (mlen > 0) sg_keccak_absorb(&k, m, mlen);
    sg_keccak_finalize(&k, SG_SHAKE_DOMAIN);
    sg_keccak_squeeze(&k, mu, 64);
}

static void hash_mu_external(uint8_t mu[64], const uint8_t tr[64],
                             const uint8_t *msg, size_t msglen,
                             const uint8_t *ctx, size_t ctxlen) {
    sg_keccak k;
    uint8_t pre[2];
    pre[0] = 0;
    pre[1] = (uint8_t)ctxlen;
    sg_keccak_init(&k, SG_SHAKE256_RATE);
    sg_keccak_absorb(&k, tr, 64);
    sg_keccak_absorb(&k, pre, 2);
    if (ctxlen > 0) sg_keccak_absorb(&k, ctx, ctxlen);
    if (msglen > 0) sg_keccak_absorb(&k, msg, msglen);
    sg_keccak_finalize(&k, SG_SHAKE_DOMAIN);
    sg_keccak_squeeze(&k, mu, 64);
}

static void hash_rhoprime2(uint8_t rp2[64], const uint8_t Kseed[32],
                           const uint8_t rnd[32], const uint8_t mu[64]) {
    sg_keccak k;
    sg_keccak_init(&k, SG_SHAKE256_RATE);
    sg_keccak_absorb(&k, Kseed, 32);
    sg_keccak_absorb(&k, rnd, 32);
    sg_keccak_absorb(&k, mu, 64);
    sg_keccak_finalize(&k, SG_SHAKE_DOMAIN);
    sg_keccak_squeeze(&k, rp2, 64);
}

static void hash_ctilde(uint8_t ct[CTILDE_BYTES], const uint8_t mu[64],
                        const poly w1[K]) {
    uint8_t enc[W1_ALL_BYTES];
    sg_keccak k;
    int i;
    for (i = 0; i < K; i++) {
        pack_poly(enc + (size_t)i * W1_PACK_BYTES, w1[i].c, 4, 15, 1);
    }
    sg_keccak_init(&k, SG_SHAKE256_RATE);
    sg_keccak_absorb(&k, mu, 64);
    sg_keccak_absorb(&k, enc, W1_ALL_BYTES);
    sg_keccak_finalize(&k, SG_SHAKE_DOMAIN);
    sg_keccak_squeeze(&k, ct, CTILDE_BYTES);
}

/* ---- key decoding -------------------------------------------------------- */

static void sk_decode(const uint8_t sk[SG_MLDSA65_SK_BYTES], uint8_t rho[32],
                      uint8_t Kseed[32], uint8_t tr[64], poly s1[L],
                      poly s2[K], poly t0[K]) {
    size_t off = 128;
    int i;
    memcpy(rho, sk, 32);
    memcpy(Kseed, sk + 32, 32);
    memcpy(tr, sk + 64, 64);
    for (i = 0; i < L; i++) {
        unpack_poly(s1[i].c, sk + off, 4, ETA, 0);
        off += SK_S1_BYTES;
    }
    for (i = 0; i < K; i++) {
        unpack_poly(s2[i].c, sk + off, 4, ETA, 0);
        off += SK_S1_BYTES;
    }
    for (i = 0; i < K; i++) {
        unpack_poly(t0[i].c, sk + off, D, TWO_D / 2, 0);
        off += SK_T0_BYTES;
    }
}

static void pk_decode(const uint8_t pk[SG_MLDSA65_PK_BYTES], uint8_t rho[32],
                      poly t1[K]) {
    int i;
    memcpy(rho, pk, 32);
    for (i = 0; i < K; i++) {
        unpack_poly(t1[i].c, pk + 32 + (size_t)i * PK_T1_BYTES,
                    CF_BITS, (1 << CF_BITS) - 1, 1);
    }
}

/* ---- ML-DSA.KeyGen_internal (Algorithm 6) -------------------------------- */

int sg_mldsa65_keygen(uint8_t pk[SG_MLDSA65_PK_BYTES],
                      uint8_t sk[SG_MLDSA65_SK_BYTES],
                      const uint8_t xi[32]) {
    uint8_t seed_in[34], expanded[128], tr[64];
    const uint8_t *rho, *rhoprime, *Kseed;
    poly A[K][L], s1[L], s2[K], s1hat[L], t[K], t1[K], t0[K];
    size_t off;
    int i, j, k;

    if (!pk || !sk || !xi) return -1;
    memcpy(seed_in, xi, 32);
    seed_in[32] = (uint8_t)K;
    seed_in[33] = (uint8_t)L;
    sg_shake256(seed_in, 34, expanded, sizeof(expanded));
    rho = expanded;
    rhoprime = expanded + 32;
    Kseed = expanded + 96;

    expand_a(rho, A);
    expand_s(rhoprime, s1, s2);

    for (j = 0; j < L; j++) {
        for (k = 0; k < N; k++) s1hat[j].c[k] = signed_mod(s1[j].c[k]);
        ntt(&s1hat[j]);
    }

    for (i = 0; i < K; i++) {
        poly acc, prod;
        memset(&acc, 0, sizeof(acc));
        for (j = 0; j < L; j++) {
            for (k = 0; k < N; k++) {
                prod.c[k] = mulq(A[i][j].c[k], s1hat[j].c[k]);
                acc.c[k] = addq(acc.c[k], prod.c[k]);
            }
        }
        invntt(&acc);
        for (k = 0; k < N; k++) {
            int32_t s2v = signed_mod(s2[i].c[k]);
            t[i].c[k] = addq(acc.c[k], s2v);
        }
    }

    for (i = 0; i < K; i++) {
        for (k = 0; k < N; k++) {
            int32_t r1, r0;
            power2round(t[i].c[k], &r1, &r0);
            t1[i].c[k] = r1;
            t0[i].c[k] = r0;
        }
    }

    memcpy(pk, rho, 32);
    for (i = 0; i < K; i++) {
        pack_poly(pk + 32 + (size_t)i * PK_T1_BYTES, t1[i].c,
                  CF_BITS, (1 << CF_BITS) - 1, 1);
    }
    sg_shake256(pk, SG_MLDSA65_PK_BYTES, tr, 64);

    memcpy(sk, rho, 32);
    memcpy(sk + 32, Kseed, 32);
    memcpy(sk + 64, tr, 64);
    off = 128;
    for (j = 0; j < L; j++) {
        pack_poly(sk + off, s1[j].c, 4, ETA, 0);
        off += SK_S1_BYTES;
    }
    for (i = 0; i < K; i++) {
        pack_poly(sk + off, s2[i].c, 4, ETA, 0);
        off += SK_S1_BYTES;
    }
    for (i = 0; i < K; i++) {
        pack_poly(sk + off, t0[i].c, D, TWO_D / 2, 0);
        off += SK_T0_BYTES;
    }

    wipe(seed_in, sizeof(seed_in));
    wipe(expanded, sizeof(expanded));
    wipe(s1, sizeof(s1));
    wipe(s2, sizeof(s2));
    wipe(s1hat, sizeof(s1hat));
    wipe(t, sizeof(t));
    wipe(t0, sizeof(t0));
    wipe(tr, sizeof(tr));
    return 0;
}

/* ---- ML-DSA.Sign_internal core (Algorithm 7) ----------------------------- */

static int sign_core(uint8_t sig[SG_MLDSA65_SIG_BYTES],
                     const uint8_t sk[SG_MLDSA65_SK_BYTES],
                     const uint8_t mu[64], const uint8_t rnd[32]) {
    uint8_t rho[32], Kseed[32], tr[64], rp2[64], ctilde[CTILDE_BYTES];
    poly s1[L], s2[K], t0[K], s1hat[L], s2hat[K], t0hat[K];
    poly A[K][L], y[L], w[K], w1[K], c, chat, cs1[L], cs2[K], z[L], r0[K];
    poly ct0[K], h[K], yhat[L], acc, prod;
    uint32_t kappa = 0;
    int ok = 0, i, j, k;

    sk_decode(sk, rho, Kseed, tr, s1, s2, t0);
    for (j = 0; j < L; j++) {
        for (k = 0; k < N; k++) s1hat[j].c[k] = signed_mod(s1[j].c[k]);
        ntt(&s1hat[j]);
    }
    for (i = 0; i < K; i++) {
        for (k = 0; k < N; k++) s2hat[i].c[k] = signed_mod(s2[i].c[k]);
        ntt(&s2hat[i]);
        for (k = 0; k < N; k++) t0hat[i].c[k] = signed_mod(t0[i].c[k]);
        ntt(&t0hat[i]);
    }
    expand_a(rho, A);
    hash_rhoprime2(rp2, Kseed, rnd, mu);

    while (!ok) {
        int reject = 0;

        expand_mask(rp2, kappa, y);
        for (j = 0; j < L; j++) {
            yhat[j] = y[j];
            ntt(&yhat[j]);
        }
        for (i = 0; i < K; i++) {
            memset(&acc, 0, sizeof(acc));
            for (j = 0; j < L; j++) {
                for (k = 0; k < N; k++) {
                    acc.c[k] = addq(acc.c[k], mulq(A[i][j].c[k], yhat[j].c[k]));
                }
            }
            invntt(&acc);
            w[i] = acc;
            for (k = 0; k < N; k++) w1[i].c[k] = high_bits(w[i].c[k]);
        }
        hash_ctilde(ctilde, mu, w1);
        sample_in_ball(ctilde, &c);
        chat = c;
        ntt(&chat);

        for (j = 0; j < L; j++) {
            for (k = 0; k < N; k++) prod.c[k] = mulq(chat.c[k], s1hat[j].c[k]);
            invntt(&prod);
            cs1[j] = prod;
        }
        for (i = 0; i < K; i++) {
            for (k = 0; k < N; k++) prod.c[k] = mulq(chat.c[k], s2hat[i].c[k]);
            invntt(&prod);
            cs2[i] = prod;
        }

        for (j = 0; j < L; j++) {
            for (k = 0; k < N; k++) {
                int32_t zv = addq(y[j].c[k], cs1[j].c[k]);
                z[j].c[k] = zv;
                if (abs32(center(zv)) >= GAMMA1 - BETA) reject = 1;
            }
        }
        for (i = 0; i < K; i++) {
            for (k = 0; k < N; k++) {
                int32_t r1tmp;
                int32_t diff = subq(w[i].c[k], cs2[i].c[k]);
                decompose(diff, &r1tmp, &r0[i].c[k]);
                if (abs32(r0[i].c[k]) >= GAMMA2 - BETA) reject = 1;
            }
        }

        if (!reject) {
            for (i = 0; i < K; i++) {
                for (k = 0; k < N; k++)
                    prod.c[k] = mulq(chat.c[k], t0hat[i].c[k]);
                invntt(&prod);
                ct0[i] = prod;
                for (k = 0; k < N; k++) {
                    if (abs32(center(ct0[i].c[k])) >= GAMMA2) reject = 1;
                }
            }
        }
        if (!reject) {
            size_t ones = 0;
            for (i = 0; i < K; i++) {
                for (k = 0; k < N; k++) {
                    int32_t zarg = ct0[i].c[k] ? Q - ct0[i].c[k] : 0;
                    int32_t rarg = addq(subq(w[i].c[k], cs2[i].c[k]),
                                        ct0[i].c[k]);
                    h[i].c[k] = make_hint(zarg, rarg);
                    ones += (size_t)h[i].c[k];
                }
            }
            if (ones > (size_t)OMEGA) reject = 1;
        }
        if (!reject) ok = 1;
        else kappa += (uint32_t)L;
    }

    memcpy(sig, ctilde, CTILDE_BYTES);
    for (j = 0; j < L; j++) {
        poly zc;
        for (k = 0; k < N; k++) zc.c[k] = center(z[j].c[k]);
        pack_poly(sig + CTILDE_BYTES + (size_t)j * SIG_Z_BYTES, zc.c,
                  20, GAMMA1, 0);
        wipe(&zc, sizeof(zc));
    }
    hint_pack(sig + SIG_H_OFF, h);

    wipe(rho, sizeof(rho));
    wipe(Kseed, sizeof(Kseed));
    wipe(tr, sizeof(tr));
    wipe(rp2, sizeof(rp2));
    wipe(s1, sizeof(s1));
    wipe(s2, sizeof(s2));
    wipe(t0, sizeof(t0));
    wipe(s1hat, sizeof(s1hat));
    wipe(s2hat, sizeof(s2hat));
    wipe(t0hat, sizeof(t0hat));
    wipe(y, sizeof(y));
    wipe(w, sizeof(w));
    wipe(w1, sizeof(w1));
    wipe(&c, sizeof(c));
    wipe(&chat, sizeof(chat));
    wipe(cs1, sizeof(cs1));
    wipe(cs2, sizeof(cs2));
    wipe(z, sizeof(z));
    wipe(r0, sizeof(r0));
    wipe(ct0, sizeof(ct0));
    wipe(h, sizeof(h));
    wipe(yhat, sizeof(yhat));
    wipe(&acc, sizeof(acc));
    wipe(&prod, sizeof(prod));
    return 0;
}

/* ---- ML-DSA.Verify_internal core (Algorithm 8) --------------------------- */

static int verify_core(const uint8_t pk[SG_MLDSA65_PK_BYTES],
                       const uint8_t mu[64],
                       const uint8_t sig[SG_MLDSA65_SIG_BYTES]) {
    uint8_t rho[32], ctilde[CTILDE_BYTES], cprime[CTILDE_BYTES];
    poly t1[K], z[L], h[K], A[K][L], c, chat, zhat[L], t1hat[K];
    poly w1[K];
    uint8_t diff = 0;
    int i, j, k, valid = 1;

    pk_decode(pk, rho, t1);
    if (hint_unpack(h, sig + SIG_H_OFF) != 0) return 0;
    memcpy(ctilde, sig, CTILDE_BYTES);
    for (j = 0; j < L; j++) {
        unpack_poly(z[j].c, sig + CTILDE_BYTES + (size_t)j * SIG_Z_BYTES,
                    20, GAMMA1, 0);
        for (k = 0; k < N; k++) {
            if (abs32(center(modq(z[j].c[k]))) >= GAMMA1 - BETA) return 0;
        }
    }

    expand_a(rho, A);
    sample_in_ball(ctilde, &c);
    chat = c;
    ntt(&chat);
    for (j = 0; j < L; j++) {
        for (k = 0; k < N; k++) zhat[j].c[k] = modq(z[j].c[k]);
        ntt(&zhat[j]);
    }
    for (i = 0; i < K; i++) {
        for (k = 0; k < N; k++)
            t1hat[i].c[k] = mulq(modq(t1[i].c[k]), TWO_D);
        ntt(&t1hat[i]);
    }
    for (i = 0; i < K; i++) {
        poly acc;
        memset(&acc, 0, sizeof(acc));
        for (j = 0; j < L; j++) {
            for (k = 0; k < N; k++) {
                acc.c[k] = addq(acc.c[k], mulq(A[i][j].c[k], zhat[j].c[k]));
            }
        }
        for (k = 0; k < N; k++) {
            acc.c[k] = subq(acc.c[k], mulq(chat.c[k], t1hat[i].c[k]));
        }
        invntt(&acc);
        for (k = 0; k < N; k++) {
            w1[i].c[k] = use_hint(h[i].c[k], acc.c[k]);
        }
    }
    /* c' = H(mu || w1Encode(w1'), lambda/4) */
    {
        uint8_t enc[W1_ALL_BYTES];
        sg_keccak hk;
        for (i = 0; i < K; i++) {
            pack_poly(enc + (size_t)i * W1_PACK_BYTES, w1[i].c, 4, 15, 1);
        }
        sg_keccak_init(&hk, SG_SHAKE256_RATE);
        sg_keccak_absorb(&hk, mu, 64);
        sg_keccak_absorb(&hk, enc, W1_ALL_BYTES);
        sg_keccak_finalize(&hk, SG_SHAKE_DOMAIN);
        sg_keccak_squeeze(&hk, cprime, CTILDE_BYTES);
    }
    for (i = 0; i < CTILDE_BYTES; i++) diff |= (uint8_t)(ctilde[i] ^ cprime[i]);
    if (diff != 0) valid = 0;
    return valid;
}

/* ---- public signing / verification wrappers ------------------------------ */

int sg_mldsa65_sign_internal(uint8_t sig[SG_MLDSA65_SIG_BYTES],
                             const uint8_t sk[SG_MLDSA65_SK_BYTES],
                             const uint8_t *mprime, size_t mplen,
                             const uint8_t rnd[32]) {
    uint8_t tr[64], mu[64];
    int r;
    if (!sig || !sk || !rnd || (!mprime && mplen > 0)) return -1;
    memcpy(tr, sk + 64, 64);
    hash_mu(mu, tr, mprime, mplen);
    r = sign_core(sig, sk, mu, rnd);
    wipe(tr, sizeof(tr));
    wipe(mu, sizeof(mu));
    return r;
}

int sg_mldsa65_sign(uint8_t sig[SG_MLDSA65_SIG_BYTES],
                    const uint8_t sk[SG_MLDSA65_SK_BYTES],
                    const uint8_t *msg, size_t msglen,
                    const uint8_t *ctx, size_t ctxlen,
                    const uint8_t rnd[32]) {
    uint8_t tr[64], mu[64];
    int r;
    if (!sig || !sk || !rnd || (!msg && msglen > 0) || (!ctx && ctxlen > 0))
        return -1;
    if (ctxlen > SG_MLDSA65_CTX_MAX) return -1;
    memcpy(tr, sk + 64, 64);
    hash_mu_external(mu, tr, msg, msglen, ctx, ctxlen);
    r = sign_core(sig, sk, mu, rnd);
    wipe(tr, sizeof(tr));
    wipe(mu, sizeof(mu));
    return r;
}

int sg_mldsa65_sign_mu(uint8_t sig[SG_MLDSA65_SIG_BYTES],
                       const uint8_t sk[SG_MLDSA65_SK_BYTES],
                       const uint8_t mu[SG_MLDSA65_MU_BYTES],
                       const uint8_t rnd[32]) {
    if (!sig || !sk || !mu || !rnd) return -1;
    return sign_core(sig, sk, mu, rnd);
}

int sg_mldsa65_verify_internal(const uint8_t pk[SG_MLDSA65_PK_BYTES],
                               const uint8_t *mprime, size_t mplen,
                               const uint8_t sig[SG_MLDSA65_SIG_BYTES]) {
    uint8_t tr[64], mu[64];
    int r;
    if (!pk || !sig || (!mprime && mplen > 0)) return -1;
    sg_shake256(pk, SG_MLDSA65_PK_BYTES, tr, 64);
    hash_mu(mu, tr, mprime, mplen);
    r = verify_core(pk, mu, sig);
    wipe(tr, sizeof(tr));
    wipe(mu, sizeof(mu));
    return r;
}

int sg_mldsa65_verify(const uint8_t pk[SG_MLDSA65_PK_BYTES],
                      const uint8_t *msg, size_t msglen,
                      const uint8_t sig[SG_MLDSA65_SIG_BYTES],
                      const uint8_t *ctx, size_t ctxlen) {
    uint8_t tr[64], mu[64];
    int r;
    if (!pk || !sig || (!msg && msglen > 0) || (!ctx && ctxlen > 0)) return -1;
    if (ctxlen > SG_MLDSA65_CTX_MAX) return -1;
    sg_shake256(pk, SG_MLDSA65_PK_BYTES, tr, 64);
    hash_mu_external(mu, tr, msg, msglen, ctx, ctxlen);
    r = verify_core(pk, mu, sig);
    wipe(tr, sizeof(tr));
    wipe(mu, sizeof(mu));
    return r;
}

int sg_mldsa65_verify_mu(const uint8_t pk[SG_MLDSA65_PK_BYTES],
                         const uint8_t mu[SG_MLDSA65_MU_BYTES],
                         const uint8_t sig[SG_MLDSA65_SIG_BYTES]) {
    if (!pk || !mu || !sig) return -1;
    return verify_core(pk, mu, sig);
}
