/* curve25519.c — from-scratch X25519 (RFC 7748) and Ed25519 (RFC 8032).
 *
 * Field: GF(2^255 - 19), radix 2^51, 5 uint64_t limbs (fe).  Products are
 * accumulated in 128-bit integers (unsigned __int128, supported by GCC and
 * Clang on x86-64/arm64; C99 + libc only at the source level).
 * Scalars mod L = 2^252 + 27742317777372353535851937790883648493:
 * 4x64-bit limbs, constant-time 512-bit long division reduction, and
 * schoolbook 256x256->512 multiply-add.  No heap, no lookup tables.
 * X25519 uses a constant-time Montgomery ladder with conditional swaps;
 * Ed25519 uses extended twisted-Edwards coordinates with a constant-time
 * double-and-add scalar multiplication.  SHA-512 is sg_sha512 from sha2.h. */
#include "curve25519.h"
#include "sha2.h"
#include <string.h>

typedef unsigned __int128 u128;

#define FE_MASK ((uint64_t)1 << 51) - 1

typedef struct { uint64_t v[5]; } fe;

/* ---- little-endian helpers (endianness/alignment safe) ---- */
static uint64_t load64le(const uint8_t *s) {
    uint64_t r = 0;
    int i;
    for (i = 7; i >= 0; i--) r = (r << 8) | s[i];
    return r;
}
static void store64le(uint8_t *s, uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) { s[i] = (uint8_t)v; v >>= 8; }
}
static uint64_t sub_borrow(uint64_t a, uint64_t b, uint64_t *borrow) {
    u128 bb = (u128)b + *borrow;
    uint64_t r = (uint64_t)((u128)a - bb);
    *borrow = ((u128)a < bb) ? 1u : 0u;
    return r;
}

/* ---- field arithmetic ---- */

/* Two fixed carry passes.  Inputs up to ~2^60 in v[0] settle to limbs
 * < 2^51 with v[0] at most 2^51 + 18; all later operations tolerate that. */
static void fe_carry(fe *h) {
    int pass, i;
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < 5; i++) {
            uint64_t c = h->v[i] >> 51;
            h->v[i] &= FE_MASK;
            if (i < 4) h->v[i + 1] += c;
            else h->v[0] += c * 19u;
        }
    }
}

static void fe_zero(fe *h) { memset(h, 0, sizeof(*h)); }
static void fe_one(fe *h) { memset(h, 0, sizeof(*h)); h->v[0] = 1; }

static void fe_add(fe *h, const fe *f, const fe *g) {
    int i;
    for (i = 0; i < 5; i++) h->v[i] = f->v[i] + g->v[i];
    fe_carry(h);
}
static void fe_sub(fe *h, const fe *f, const fe *g) {
    /* add 2p to keep every limb non-negative:
     * 2p limbs = [2*(2^51-19), 2*(2^51-1), ...] */
    uint64_t t0 = f->v[0] + 2u * (((uint64_t)1 << 51) - 19u) - g->v[0];
    uint64_t t1 = f->v[1] + 2u * FE_MASK - g->v[1];
    uint64_t t2 = f->v[2] + 2u * FE_MASK - g->v[2];
    uint64_t t3 = f->v[3] + 2u * FE_MASK - g->v[3];
    uint64_t t4 = f->v[4] + 2u * FE_MASK - g->v[4];
    h->v[0] = t0; h->v[1] = t1; h->v[2] = t2; h->v[3] = t3; h->v[4] = t4;
    fe_carry(h);
}
static void fe_neg(fe *h, const fe *f) {
    fe z;
    fe_zero(&z);
    fe_sub(h, &z, f);
}

/* h = f * g mod 2^255-19.  19*f_i*g_j terms fold the top 2^255. */
static void fe_mul(fe *h, const fe *f, const fe *g) {
    const uint64_t *a = f->v, *b = g->v;
    u128 t0, t1, t2, t3, t4, c;
    uint64_t r0, r1, r2, r3, r4;

    t0 = (u128)a[0] * b[0]
       + 19u * ((u128)a[1] * b[4] + (u128)a[2] * b[3]
              + (u128)a[3] * b[2] + (u128)a[4] * b[1]);
    t1 = (u128)a[0] * b[1] + (u128)a[1] * b[0]
       + 19u * ((u128)a[2] * b[4] + (u128)a[3] * b[3] + (u128)a[4] * b[2]);
    t2 = (u128)a[0] * b[2] + (u128)a[1] * b[1] + (u128)a[2] * b[0]
       + 19u * ((u128)a[3] * b[4] + (u128)a[4] * b[3]);
    t3 = (u128)a[0] * b[3] + (u128)a[1] * b[2] + (u128)a[2] * b[1]
       + (u128)a[3] * b[0] + 19u * ((u128)a[4] * b[4]);
    t4 = (u128)a[0] * b[4] + (u128)a[1] * b[3] + (u128)a[2] * b[2]
       + (u128)a[3] * b[1] + (u128)a[4] * b[0];

    c = t0 >> 51; r0 = (uint64_t)t0 & FE_MASK; t1 += c;
    c = t1 >> 51; r1 = (uint64_t)t1 & FE_MASK; t2 += c;
    c = t2 >> 51; r2 = (uint64_t)t2 & FE_MASK; t3 += c;
    c = t3 >> 51; r3 = (uint64_t)t3 & FE_MASK; t4 += c;
    c = t4 >> 51; r4 = (uint64_t)t4 & FE_MASK; r0 += (uint64_t)c * 19u;

    h->v[0] = r0; h->v[1] = r1; h->v[2] = r2; h->v[3] = r3; h->v[4] = r4;
    fe_carry(h);
}
static void fe_sq(fe *h, const fe *f) { fe_mul(h, f, f); }

static void fe_frombytes(fe *h, const uint8_t s[32]) {
    /* Reads the low 255 bits; bit 255 is ignored (RFC 7748 / RFC 8032). */
    uint64_t w0 = load64le(s), w1 = load64le(s + 8);
    uint64_t w2 = load64le(s + 16), w3 = load64le(s + 24);
    h->v[0] = w0 & FE_MASK;
    h->v[1] = ((w0 >> 51) | (w1 << 13)) & FE_MASK;
    h->v[2] = ((w1 >> 38) | (w2 << 26)) & FE_MASK;
    h->v[3] = ((w2 >> 25) | (w3 << 39)) & FE_MASK;
    h->v[4] = (w3 >> 12) & FE_MASK;
}

static void fe_tobytes(uint8_t s[32], const fe *f) {
    /* Normalize limbs, then conditionally subtract p so the output is the
     * unique canonical representative in [0, p).  Branchless selection. */
    static const uint64_t P[5] = {
        ((uint64_t)1 << 51) - 19u, FE_MASK, FE_MASK, FE_MASK, FE_MASK
    };
    uint64_t v[5], d[5], borrow, mask;
    int i;

    v[0] = f->v[0]; v[1] = f->v[1]; v[2] = f->v[2];
    v[3] = f->v[3]; v[4] = f->v[4];
    for (i = 0; i < 2; i++) {
        uint64_t c = v[0] >> 51; v[0] &= FE_MASK; v[1] += c;
        c = v[1] >> 51; v[1] &= FE_MASK; v[2] += c;
        c = v[2] >> 51; v[2] &= FE_MASK; v[3] += c;
        c = v[3] >> 51; v[3] &= FE_MASK; v[4] += c;
        c = v[4] >> 51; v[4] &= FE_MASK; v[0] += c * 19u;
    }
    borrow = 0;
    for (i = 0; i < 5; i++) d[i] = sub_borrow(v[i], P[i], &borrow);
    mask = 0u - (1u - borrow); /* borrow == 0 -> take v - p */
    for (i = 0; i < 5; i++) v[i] = (d[i] & mask) | (v[i] & ~mask);

    /* Pack 5x51 bits into 32 little-endian bytes. */
    {
        uint64_t w0 = v[0] | (v[1] << 51);
        uint64_t w1 = (v[1] >> 13) | (v[2] << 38);
        uint64_t w2 = (v[2] >> 26) | (v[3] << 25);
        uint64_t w3 = (v[3] >> 39) | (v[4] << 12);
        store64le(s, w0);
        store64le(s + 8, w1);
        store64le(s + 16, w2);
        store64le(s + 24, w3);
    }
}

/* out = base^exp mod p.  exp is a public constant (little-endian 255-bit). */
static void fe_pow(fe *out, const fe *base, const uint8_t exp[32]) {
    fe acc, b;
    int i;
    fe_one(&acc);
    b = *base;
    for (i = 254; i >= 0; i--) {
        fe_sq(&acc, &acc);
        if ((exp[i >> 3] >> (i & 7)) & 1u) fe_mul(&acc, &acc, &b);
    }
    *out = acc;
}

static void fe_invert(fe *out, const fe *z) {
    /* p - 2 = 2^255 - 21 */
    static const uint8_t EXP[32] = {
        0xeb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
    };
    fe_pow(out, z, EXP);
}

/* h = f if mask == all-ones, h unchanged if mask == 0 (constant time). */
static void fe_cmov(fe *h, const fe *f, uint64_t mask) {
    int i;
    for (i = 0; i < 5; i++) h->v[i] ^= (h->v[i] ^ f->v[i]) & mask;
}
static void fe_cswap(fe *a, fe *b, uint64_t mask) {
    int i;
    for (i = 0; i < 5; i++) {
        uint64_t t = (a->v[i] ^ b->v[i]) & mask;
        a->v[i] ^= t;
        b->v[i] ^= t;
    }
}
static void fe_cswap_pair(fe *a0, fe *a1, fe *b0, fe *b1, uint64_t mask) {
    fe_cswap(a0, a1, mask);
    fe_cswap(b0, b1, mask);
}

/* Returns 1 if a == b as field elements (canonical bytes), else 0. */
static int fe_eq(const fe *a, const fe *b) {
    uint8_t x[32], y[32];
    fe_tobytes(x, a);
    fe_tobytes(y, b);
    return memcmp(x, y, 32) == 0;
}
static int fe_isnegative(const fe *f) {
    uint8_t t[32];
    fe_tobytes(t, f);
    return t[0] & 1;
}

/* ---- Ed25519 constants (public, verified against RFC 8032 §5.1) ---- */
static const fe FE_ZERO = {{ 0, 0, 0, 0, 0 }};
static const fe FE_ONE = {{ 1, 0, 0, 0, 0 }};
static const fe FE_D = {{
    0x34dca135978a3ULL, 0x1a8283b156ebdULL, 0x5e7a26001c029ULL,
    0x739c663a03cbbULL, 0x52036cee2b6ffULL
}};
static const fe FE_2D = {{
    0x69b9426b2f159ULL, 0x35050762add7aULL, 0x3cf44c0038052ULL,
    0x6738cc7407977ULL, 0x2406d9dc56dffULL
}};
static const fe FE_SQRTM1 = {{
    0x61b274a0ea0b0ULL, 0x0d5a5fc8f189dULL, 0x7ef5e9cbd0c60ULL,
    0x78595a6804c9eULL, 0x2b8324804fc1dULL
}};
static const fe FE_BX = {{
    0x62d608f25d51aULL, 0x412a4b4f6592aULL, 0x75b7171a4b31dULL,
    0x1ff60527118feULL, 0x216936d3cd6e5ULL
}};
static const fe FE_BY = {{
    0x6666666666658ULL, 0x4ccccccccccccULL, 0x1999999999999ULL,
    0x3333333333333ULL, 0x6666666666666ULL
}};
static const fe FE_BT = {{
    0x68ab3a5b7dda3ULL, 0x00eea2a5eadbbULL, 0x2af8df483c27eULL,
    0x332b375274732ULL, 0x67875f0fd78b7ULL
}};

/* ---- X25519 (RFC 7748 §5) ---- */
static void x25519_scalarmult(uint8_t out[32], const uint8_t scalar[32],
                              const uint8_t u[32]) {
    uint8_t k[32];
    fe x1, x2, z2, x3, z3, a, aa, b, bb, e, c, d, da, cb, t;
    uint64_t swap = 0;
    int i;

    memcpy(k, scalar, 32);
    k[0] &= 248; k[31] &= 127; k[31] |= 64; /* clamp (RFC 7748 §5) */

    fe_frombytes(&x1, u);
    fe_one(&x2);
    fe_zero(&z2);
    x3 = x1;
    fe_one(&z3);

    for (i = 254; i >= 0; i--) {
        uint64_t kt = (uint64_t)((k[i >> 3] >> (i & 7)) & 1u);
        uint64_t mask;

        swap ^= kt;
        mask = 0u - swap;
        fe_cswap_pair(&x2, &x3, &z2, &z3, mask);
        swap = kt;

        fe_add(&a, &x2, &z2);
        fe_sq(&aa, &a);
        fe_sub(&b, &x2, &z2);
        fe_sq(&bb, &b);
        fe_sub(&e, &aa, &bb);
        fe_add(&c, &x3, &z3);
        fe_sub(&d, &x3, &z3);
        fe_mul(&da, &d, &a);
        fe_mul(&cb, &c, &b);
        fe_add(&t, &da, &cb);
        fe_sq(&x3, &t);
        fe_sub(&t, &da, &cb);
        fe_sq(&t, &t);
        fe_mul(&z3, &x1, &t);
        fe_mul(&x2, &aa, &bb);
        /* z2 = E * (AA + a24 * E), a24 = 121665 */
        {
            fe a24e;
            /* multiply e by 121665 via small scalar multiplication */
            static const fe A24 = {{ 121665, 0, 0, 0, 0 }};
            fe_mul(&a24e, &e, &A24);
            fe_add(&t, &aa, &a24e);
            fe_mul(&z2, &e, &t);
        }
    }
    {
        uint64_t mask = 0u - swap;
        fe_cswap_pair(&x2, &x3, &z2, &z3, mask);
    }
    fe_invert(&t, &z2);
    fe_mul(&x2, &x2, &t);
    fe_tobytes(out, &x2);
    /* wipe scalar copy */
    {
        volatile uint8_t *p = k;
        size_t j;
        for (j = 0; j < 32; j++) p[j] = 0;
    }
}

void sg_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32]) {
    if (!out || !scalar || !u) return;
    x25519_scalarmult(out, scalar, u);
}

void sg_x25519_base(uint8_t out[32], const uint8_t scalar[32]) {
    static const uint8_t BASE[32] = { 9 };
    if (!out || !scalar) return;
    x25519_scalarmult(out, scalar, BASE);
}

int sg_x25519_shared(uint8_t out[32], const uint8_t scalar[32],
                     const uint8_t peer[32]) {
    uint8_t acc = 0;
    int i;
    if (!out || !scalar || !peer) return -1;
    x25519_scalarmult(out, scalar, peer);
    for (i = 0; i < 32; i++) acc |= out[i];
    if (acc == 0) return -1;
    return 0;
}

/* ---- Ed25519 scalar arithmetic mod L ---- */
static const uint64_t SC_L[4] = {
    0x5812631a5cf5d3edULL, 0x14def9dea2f79cd6ULL,
    0x0000000000000000ULL, 0x1000000000000000ULL
};

static void sc_reduce(uint64_t r[4], const uint64_t in[8]) {
    /* Constant-time binary long division: 512 iterations, shift remainder,
     * conditionally subtract L.  rem stays < L after each step. */
    uint64_t rem[4] = { 0, 0, 0, 0 };
    int bit, i;
    for (bit = 511; bit >= 0; bit--) {
        uint64_t carry = (in[bit >> 6] >> (bit & 63)) & 1u;
        uint64_t borrow = 0, mask, d[4];
        for (i = 0; i < 4; i++) {
            uint64_t next = rem[i] >> 63;
            rem[i] = (rem[i] << 1) | carry;
            carry = next;
        }
        for (i = 0; i < 4; i++) d[i] = sub_borrow(rem[i], SC_L[i], &borrow);
        mask = 0u - (1u - borrow); /* borrow == 0 -> rem >= L -> take d */
        for (i = 0; i < 4; i++) rem[i] = (d[i] & mask) | (rem[i] & ~mask);
    }
    for (i = 0; i < 4; i++) r[i] = rem[i];
}

static void sc_frombytes(uint64_t x[4], const uint8_t b[32]) {
    int i;
    for (i = 0; i < 4; i++) x[i] = load64le(b + 8 * i);
}
static void sc_tobytes(uint8_t b[32], const uint64_t x[4]) {
    int i;
    for (i = 0; i < 4; i++) store64le(b + 8 * i, x[i]);
}
static int sc_below_L(const uint8_t s[32]) {
    /* returns 1 iff s < L (little-endian) */
    uint64_t x[4];
    int i;
    sc_frombytes(x, s);
    for (i = 3; i >= 0; i--) {
        if (x[i] < SC_L[i]) return 1;
        if (x[i] > SC_L[i]) return 0;
    }
    return 0; /* equal to L is not < L */
}

/* out = (a*b + c) mod L, all 32-byte little-endian. */
static void sc_muladd(uint8_t out[32], const uint8_t a[32], const uint8_t b[32],
                      const uint8_t c[32]) {
    uint64_t A[4], B[4], C[4], p[8];
    uint64_t r[4];
    u128 carry, t;
    int i, j;

    sc_frombytes(A, a);
    sc_frombytes(B, b);
    sc_frombytes(C, c);
    memset(p, 0, sizeof(p));
    for (i = 0; i < 4; i++) {
        carry = 0;
        for (j = 0; j < 4; j++) {
            t = (u128)A[i] * B[j] + p[i + j] + carry;
            p[i + j] = (uint64_t)t;
            carry = t >> 64;
        }
        p[i + 4] = (uint64_t)carry;
    }
    /* add c to low 256 bits */
    carry = 0;
    for (i = 0; i < 4; i++) {
        t = (u128)p[i] + C[i] + carry;
        p[i] = (uint64_t)t;
        carry = t >> 64;
    }
    for (i = 4; i < 8 && carry; i++) {
        t = (u128)p[i] + carry;
        p[i] = (uint64_t)t;
        carry = t >> 64;
    }
    sc_reduce(r, p);
    sc_tobytes(out, r);
}

/* reduce 64-byte little-endian hash modulo L -> 32 LE bytes */
static void sc_reduce64(uint8_t out[32], const uint8_t h[64]) {
    uint64_t in[8], r[4];
    int i;
    for (i = 0; i < 8; i++) in[i] = load64le(h + 8 * i);
    sc_reduce(r, in);
    sc_tobytes(out, r);
}

/* ---- Ed25519 points (extended coordinates X:Y:Z:T) ---- */
typedef struct { fe X, Y, Z, T; } ge;

static void ge_identity(ge *p) {
    fe_zero(&p->X);
    fe_one(&p->Y);
    fe_one(&p->Z);
    fe_zero(&p->T);
}
static void ge_base(ge *p) {
    p->X = FE_BX;
    p->Y = FE_BY;
    p->Z = FE_ONE;
    p->T = FE_BT;
}

/* Unified complete addition for a = -1 twisted Edwards:
 * A=(Y1-X1)(Y2-X2), B=(Y1+X1)(Y2+X2), C=T1*2d*T2, D=Z1*2*Z2,
 * E=B-A, F=D-C, G=D+C, H=B+A;
 * X3=E*F, Y3=G*H, T3=E*H, Z3=F*G.  Safe for P == Q and identity. */
static void ge_add(ge *r, const ge *p, const ge *q) {
    fe a, b, cc, d, e, f, g, h, t1, t2;
    fe_sub(&t1, &p->Y, &p->X);
    fe_sub(&t2, &q->Y, &q->X);
    fe_mul(&a, &t1, &t2);
    fe_add(&t1, &p->Y, &p->X);
    fe_add(&t2, &q->Y, &q->X);
    fe_mul(&b, &t1, &t2);
    fe_mul(&t1, &p->T, &q->T);
    fe_mul(&cc, &t1, &FE_2D);
    fe_add(&t1, &p->Z, &p->Z);
    fe_add(&t2, &q->Z, &q->Z);
    fe_mul(&d, &t1, &t2);
    fe_sub(&e, &b, &a);
    fe_sub(&f, &d, &cc);
    fe_add(&g, &d, &cc);
    fe_add(&h, &b, &a);
    fe_mul(&r->X, &e, &f);
    fe_mul(&r->Y, &g, &h);
    fe_mul(&r->T, &e, &h);
    fe_mul(&r->Z, &f, &g);
}
static void ge_double(ge *r, const ge *p) {
    ge_add(r, p, p);
}
static void ge_cswap(ge *p, ge *q, uint64_t mask) {
    fe_cswap(&p->X, &q->X, mask);
    fe_cswap(&p->Y, &q->Y, mask);
    fe_cswap(&p->Z, &q->Z, mask);
    fe_cswap(&p->T, &q->T, mask);
}

/* Constant-time double-and-add over all 256 bits (LSB..MSB processed
 * MSB-first with conditional swaps on the accumulator pair). */
static void ge_scalarmult(ge *r, const uint8_t scalar[32], const ge *A) {
    ge r0, r1, sum, dbl;
    int i;
    ge_identity(&r0);
    r1 = *A;
    for (i = 255; i >= 0; i--) {
        uint64_t bit = (uint64_t)((scalar[i >> 3] >> (i & 7)) & 1u);
        uint64_t mask = 0u - bit;
        ge_cswap(&r0, &r1, mask);
        ge_add(&sum, &r0, &r1);
        ge_double(&dbl, &r0);
        r0 = sum;
        r1 = dbl;
        ge_cswap(&r0, &r1, mask);
    }
    *r = r0;
}

static void ge_encode(uint8_t out[32], const ge *p) {
    fe zinv, x, y;
    uint8_t xs[32];
    fe_invert(&zinv, &p->Z);
    fe_mul(&x, &p->X, &zinv);
    fe_mul(&y, &p->Y, &zinv);
    fe_tobytes(out, &y);
    fe_tobytes(xs, &x);
    out[31] |= (uint8_t)((xs[0] & 1u) << 7);
}

/* Returns 0 if y (low 255 bits of s) is < p, -1 otherwise. */
static int ed_y_canonical(const uint8_t s[32]) {
    static const uint8_t P_BYTES[32] = {
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
    };
    uint8_t y[32];
    int i;
    memcpy(y, s, 32);
    y[31] &= 0x7fu;
    for (i = 31; i >= 0; i--) {
        if (y[i] < P_BYTES[i]) return 0;
        if (y[i] > P_BYTES[i]) return -1;
    }
    return -1; /* y == p is not canonical */
}

/* Decode a compressed point per RFC 8032 §5.1.3.  Returns 0 ok, -1 fail. */
static int ge_decode(ge *r, const uint8_t s[32]) {
    fe y, y2, u, v, vinv, x, check, negu;
    uint8_t xb[32];
    static const uint8_t EXP_P3_8[32] = {
        0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f
    };
    int x0;

    if (!r || !s) return -1;
    if (ed_y_canonical(s) != 0) return -1;
    x0 = (s[31] >> 7) & 1;
    fe_frombytes(&y, s);

    fe_sq(&y2, &y);
    fe_sub(&u, &y2, &FE_ONE);          /* u = y^2 - 1 */
    fe_mul(&v, &y2, &FE_D);
    fe_add(&v, &v, &FE_ONE);           /* v = d*y^2 + 1 */

    /* x = (u/v)^((p+3)/8) */
    fe_invert(&vinv, &v);
    fe_mul(&x, &u, &vinv);
    fe_pow(&x, &x, EXP_P3_8);

    fe_sq(&check, &x);
    fe_mul(&check, &check, &v);        /* v*x^2 should be u or -u */
    if (!fe_eq(&check, &u)) {
        fe_neg(&negu, &u);
        if (!fe_eq(&check, &negu)) return -1;
        fe_mul(&x, &x, &FE_SQRTM1);
        fe_sq(&check, &x);
        fe_mul(&check, &check, &v);
        if (!fe_eq(&check, &u)) return -1;
    }
    if (fe_isnegative(&x) != x0) fe_neg(&x, &x);
    fe_tobytes(xb, &x);
    if ((int)(xb[0] & 1u) != x0) return -1; /* x == 0 with sign bit 1 */

    r->X = x;
    r->Y = y;
    r->Z = FE_ONE;
    fe_mul(&r->T, &x, &y);
    return 0;
}

/* ---- Ed25519 key derivation / signing / verification ---- */

/* Wipe n bytes through a volatile pointer. */
static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

void sg_ed25519_public_key(uint8_t pk[32], const uint8_t seed[32]) {
    uint8_t h[64], a[32];
    ge A;
    if (!pk || !seed) return;
    sg_sha512(seed, 32, h);
    memcpy(a, h, 32);
    a[0] &= 248; a[31] &= 63; a[31] |= 64; /* clamp (RFC 8032 §5.1.5) */
    ge_scalarmult(&A, a, &(ge){ FE_BX, FE_BY, FE_ONE, FE_BT });
    ge_encode(pk, &A);
    wipe(h, sizeof(h));
    wipe(a, sizeof(a));
}

int sg_ed25519_sign(uint8_t sig[64], const void *msg, size_t msglen,
                    const uint8_t seed[32]) {
    sg_sha512_ctx ctx;
    uint8_t h[64], a[32], prefix[32], rh[64], r[32], Renc[32], kh[64], k[32];
    uint8_t Aenc[32], S[32];
    ge A, R;

    if (!sig || !seed || !msg) return -2; /* NULL args are bad args */

    sg_sha512(seed, 32, h);
    memcpy(a, h, 32);
    a[0] &= 248; a[31] &= 63; a[31] |= 64;
    memcpy(prefix, h + 32, 32);

    /* A = [a]B */
    ge_base(&A);
    ge_scalarmult(&A, a, &A);
    ge_encode(Aenc, &A);

    /* r = SHA-512(prefix || msg) mod L */
    sg_sha512_init(&ctx);
    sg_sha512_update(&ctx, prefix, 32);
    sg_sha512_update(&ctx, msg, msglen);
    sg_sha512_final(&ctx, rh);
    sc_reduce64(r, rh);

    /* R = [r]B */
    ge_base(&R);
    ge_scalarmult(&R, r, &R);
    ge_encode(Renc, &R);

    /* k = SHA-512(R || A || msg) mod L */
    sg_sha512_init(&ctx);
    sg_sha512_update(&ctx, Renc, 32);
    sg_sha512_update(&ctx, Aenc, 32);
    sg_sha512_update(&ctx, msg, msglen);
    sg_sha512_final(&ctx, kh);
    sc_reduce64(k, kh);

    /* S = (r + k*a) mod L */
    sc_muladd(S, k, a, r);

    memcpy(sig, Renc, 32);
    memcpy(sig + 32, S, 32);
    wipe(h, sizeof(h));
    wipe(a, sizeof(a));
    wipe(prefix, sizeof(prefix));
    wipe(rh, sizeof(rh));
    wipe(r, sizeof(r));
    wipe(kh, sizeof(kh));
    wipe(k, sizeof(k));
    return 0;
}

int sg_ed25519_verify(const uint8_t sig[64], const void *msg, size_t msglen,
                      const uint8_t pk[32]) {
    sg_sha512_ctx ctx;
    uint8_t kh[64], k[32];
    uint8_t enc1[32], enc2[32];
    ge A, R, kA, SB, rhs;
    uint32_t diff;
    int i;

    if (!sig || !pk || !msg) return -1;
    if (!sc_below_L(sig + 32)) return -1;
    if (ge_decode(&A, pk) != 0) return -1;
    if (ge_decode(&R, sig) != 0) return -1;

    /* k = SHA-512(R || A || msg) mod L */
    sg_sha512_init(&ctx);
    sg_sha512_update(&ctx, sig, 32);
    sg_sha512_update(&ctx, pk, 32);
    sg_sha512_update(&ctx, msg, msglen);
    sg_sha512_final(&ctx, kh);
    sc_reduce64(k, kh);

    ge_scalarmult(&SB, sig + 32, &(ge){ FE_BX, FE_BY, FE_ONE, FE_BT });
    ge_scalarmult(&kA, k, &A);
    ge_add(&rhs, &R, &kA);

    ge_encode(enc1, &SB);
    ge_encode(enc2, &rhs);
    diff = 0;
    for (i = 0; i < 32; i++) diff |= (uint32_t)(enc1[i] ^ enc2[i]);
    return diff == 0 ? 1 : 0;
}
