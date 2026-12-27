/* curve25519.c — from-scratch X25519 (RFC 7748) and Ed25519 (RFC 8032).
 *
 * Field: GF(2^255 - 19), radix 2^51, 5 uint64_t limbs (fe).  Products are
 * accumulated in 128-bit integers: native unsigned __int128 when the compiler
 * provides it (GCC/Clang on x86-64/arm64), otherwise a portable two-limb
 * fallback so 32-bit targets without __int128 still build and run.
 * Scalars mod L = 2^252 + 27742317777372353535851937790883648493:
 * 4x64-bit limbs, constant-time 512-bit long division reduction, and
 * schoolbook 256x256->512 multiply-add.  No heap, no lookup tables.
 * X25519 uses a constant-time Montgomery ladder with conditional swaps;
 * Ed25519 uses extended twisted-Edwards coordinates with a constant-time
 * double-and-add scalar multiplication.  SHA-512 is sg_sha512 from sha2.h. */
#include "curve25519.h"
#include "sha2.h"
#include <string.h>

/* Wipe n bytes through a volatile pointer. */
static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

#if defined(__SIZEOF_INT128__)
typedef unsigned __int128 u128;
#define SG_HAVE_U128 1
#else
/* Portable fallback for targets without 128-bit integers (e.g. i386). */
typedef struct { uint64_t lo, hi; } u128;
#define SG_HAVE_U128 0
static u128 u128_from(uint64_t v) {
    u128 r;
    r.lo = v; r.hi = 0;
    return r;
}
static u128 u128_add(u128 a, u128 b) {
    u128 r;
    r.lo = a.lo + b.lo;
    r.hi = a.hi + b.hi + (r.lo < a.lo ? 1u : 0u);
    return r;
}
static u128 u128_mul(uint64_t a, uint64_t b) {
    uint64_t a0 = (uint32_t)a, a1 = a >> 32;
    uint64_t b0 = (uint32_t)b, b1 = b >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    u128 r;
    r.lo = (p00 & 0xffffffffu) | (mid << 32);
    r.hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return r;
}
static u128 u128_mul_small(u128 a, uint64_t k) {
    u128 p = u128_mul(a.lo, k), r;
    r.lo = p.lo;
    r.hi = p.hi + a.hi * k;
    return r;
}
/* Only used on fe_mul totals, whose high word is below 2^51. */
static uint64_t u128_shr51(u128 a) {
    return (a.hi << 13) | (a.lo >> 51);
}
#endif

#define FE_MASK ((((uint64_t)1) << 51) - 1)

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
    uint64_t bb = b + *borrow;
    uint64_t br = ((bb < b) || (a < bb)) ? 1u : 0u;
    *borrow = br;
    return a - bb;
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
    uint64_t r0, r1, r2, r3, r4;
#if SG_HAVE_U128
    u128 t0, t1, t2, t3, t4, c;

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
#else
    u128 t0, t1, t2, t3, t4;
    uint64_t c;

    t0 = u128_add(u128_mul(a[0], b[0]),
         u128_mul_small(u128_add(
             u128_add(u128_mul(a[1], b[4]), u128_mul(a[2], b[3])),
             u128_add(u128_mul(a[3], b[2]), u128_mul(a[4], b[1]))), 19u));
    t1 = u128_add(u128_add(u128_mul(a[0], b[1]), u128_mul(a[1], b[0])),
         u128_mul_small(u128_add(
             u128_add(u128_mul(a[2], b[4]), u128_mul(a[3], b[3])),
             u128_mul(a[4], b[2])), 19u));
    t2 = u128_add(
         u128_add(u128_add(u128_mul(a[0], b[2]), u128_mul(a[1], b[1])),
                  u128_mul(a[2], b[0])),
         u128_mul_small(u128_add(u128_mul(a[3], b[4]), u128_mul(a[4], b[3])), 19u));
    t3 = u128_add(
         u128_add(u128_add(u128_add(u128_mul(a[0], b[3]), u128_mul(a[1], b[2])),
                           u128_mul(a[2], b[1])),
                  u128_mul(a[3], b[0])),
         u128_mul_small(u128_mul(a[4], b[4]), 19u));
    t4 = u128_add(
         u128_add(u128_add(u128_add(u128_mul(a[0], b[4]), u128_mul(a[1], b[3])),
                           u128_mul(a[2], b[2])),
                  u128_mul(a[3], b[1])),
         u128_mul(a[4], b[0]));

    c = u128_shr51(t0); r0 = t0.lo & FE_MASK; t1 = u128_add(t1, u128_from(c));
    c = u128_shr51(t1); r1 = t1.lo & FE_MASK; t2 = u128_add(t2, u128_from(c));
    c = u128_shr51(t2); r2 = t2.lo & FE_MASK; t3 = u128_add(t3, u128_from(c));
    c = u128_shr51(t3); r3 = t3.lo & FE_MASK; t4 = u128_add(t4, u128_from(c));
    c = u128_shr51(t4); r4 = t4.lo & FE_MASK; r0 += c * 19u;
#endif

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
    /* Normalize limbs, then conditionally subtract p via the classic
     * "add 19, carry out of bit 255" test.  Branchless throughout. */
    fe hf = *f;
    uint64_t h0, h1, h2, h3, h4, c, q;
    fe_carry(&hf);
    h0 = hf.v[0]; h1 = hf.v[1]; h2 = hf.v[2]; h3 = hf.v[3]; h4 = hf.v[4];
    /* propagate so every limb is < 2^51 (v[0] <= 2^51 + 18 before this) */
    c = h0 >> 51; h0 &= FE_MASK; h1 += c;
    c = h1 >> 51; h1 &= FE_MASK; h2 += c;
    c = h2 >> 51; h2 &= FE_MASK; h3 += c;
    c = h3 >> 51; h3 &= FE_MASK; h4 += c;
    c = h4 >> 51; h4 &= FE_MASK; h0 += c * 19u;
    /* q = 1 iff the value is >= p */
    q = (h0 + 19u) >> 51;
    q = (h1 + q) >> 51;
    q = (h2 + q) >> 51;
    q = (h3 + q) >> 51;
    q = (h4 + q) >> 51;
    h0 += 19u * q;
    c = h0 >> 51; h0 &= FE_MASK; h1 += c;
    c = h1 >> 51; h1 &= FE_MASK; h2 += c;
    c = h2 >> 51; h2 &= FE_MASK; h3 += c;
    c = h3 >> 51; h3 &= FE_MASK; h4 += c;
    h4 &= FE_MASK; /* any carry out is the 2^255 we subtracted */
    /* Pack 5x51 bits into 32 little-endian bytes. */
    {
        uint64_t w0 = h0 | (h1 << 51);
        uint64_t w1 = (h1 >> 13) | (h2 << 38);
        uint64_t w2 = (h2 >> 26) | (h3 << 25);
        uint64_t w3 = (h3 >> 39) | (h4 << 12);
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
            wipe(&a24e, sizeof(a24e));
        }
    }
    {
        uint64_t mask = 0u - swap;
        fe_cswap_pair(&x2, &x3, &z2, &z3, mask);
    }
    fe_invert(&t, &z2);
    fe_mul(&x2, &x2, &t);
    fe_tobytes(out, &x2);
    /* wipe scalar copy and secret-derived field intermediates */
    wipe(k, sizeof(k));
    wipe(&x1, sizeof(x1)); wipe(&x2, sizeof(x2)); wipe(&z2, sizeof(z2));
    wipe(&x3, sizeof(x3)); wipe(&z3, sizeof(z3)); wipe(&a, sizeof(a));
    wipe(&aa, sizeof(aa)); wipe(&b, sizeof(b)); wipe(&bb, sizeof(bb));
    wipe(&e, sizeof(e)); wipe(&c, sizeof(c)); wipe(&d, sizeof(d));
    wipe(&da, sizeof(da)); wipe(&cb, sizeof(cb)); wipe(&t, sizeof(t));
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
    wipe(rem, sizeof(rem));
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
#if SG_HAVE_U128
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
    /* Always run all four iterations: the loop must not depend on the
     * secret carry value. */
    for (i = 4; i < 8; i++) {
        t = (u128)p[i] + carry;
        p[i] = (uint64_t)t;
        carry = t >> 64;
    }
#else
    for (i = 0; i < 4; i++) {
        carry = u128_from(0);
        for (j = 0; j < 4; j++) {
            t = u128_add(u128_add(u128_mul(A[i], B[j]), u128_from(p[i + j])),
                         carry);
            p[i + j] = t.lo;
            carry = u128_from(t.hi);
        }
        p[i + 4] = carry.lo;
    }
    /* add c to low 256 bits */
    carry = u128_from(0);
    for (i = 0; i < 4; i++) {
        t = u128_add(u128_add(u128_from(p[i]), u128_from(C[i])), carry);
        p[i] = t.lo;
        carry = u128_from(t.hi);
    }
    /* Always run all four iterations: the loop must not depend on the
     * secret carry value. */
    for (i = 4; i < 8; i++) {
        t = u128_add(u128_from(p[i]), carry);
        p[i] = t.lo;
        carry = u128_from(t.hi);
    }
#endif
    sc_reduce(r, p);
    sc_tobytes(out, r);
    wipe(A, sizeof(A)); wipe(B, sizeof(B)); wipe(C, sizeof(C));
    wipe(p, sizeof(p)); wipe(r, sizeof(r));
}

/* reduce 64-byte little-endian hash modulo L -> 32 LE bytes */
static void sc_reduce64(uint8_t out[32], const uint8_t h[64]) {
    uint64_t in[8], r[4];
    int i;
    for (i = 0; i < 8; i++) in[i] = load64le(h + 8 * i);
    sc_reduce(r, in);
    sc_tobytes(out, r);
    wipe(in, sizeof(in)); wipe(r, sizeof(r));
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
    fe_add(&t1, &p->Z, &p->Z);   /* 2*Z1 */
    fe_mul(&d, &t1, &q->Z);      /* D = 2*Z1*Z2 */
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
        r0 = dbl;
        r1 = sum;
        ge_cswap(&r0, &r1, mask);
    }
    *r = r0;
    wipe(&r0, sizeof(r0)); wipe(&r1, sizeof(r1));
    wipe(&sum, sizeof(sum)); wipe(&dbl, sizeof(dbl));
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
    wipe(&zinv, sizeof(zinv)); wipe(&x, sizeof(x)); wipe(&y, sizeof(y));
    wipe(xs, sizeof(xs));
}

/* True when [8]P is the identity, i.e. P has small order (including the
 * identity itself).  Verification rejects such A and R values so the
 * trivial identity-key/identity-R/S=0 signature is not accepted. */
static int ge_is_small_order(const ge *p) {
    static const uint8_t IDENT[32] = { 1 };
    ge q;
    uint8_t enc[32];
    int i, same;
    q = *p;
    for (i = 0; i < 3; i++) ge_double(&q, &q);
    ge_encode(enc, &q);
    same = (memcmp(enc, IDENT, sizeof enc) == 0);
    wipe(&q, sizeof(q)); wipe(enc, sizeof(enc));
    return same;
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

void sg_ed25519_public_key(uint8_t pk[32], const uint8_t seed[32]) {
    uint8_t h[64], a[32];
    ge A;
    if (!pk || !seed) return;
    sg_sha512(seed, 32, h);
    memcpy(a, h, 32);
    a[0] &= 248; a[31] &= 63; a[31] |= 64; /* clamp (RFC 8032 §5.1.5) */
    ge_scalarmult(&A, a, &(ge){ FE_BX, FE_BY, FE_ONE, FE_BT });
    ge_encode(pk, &A);
    wipe(&A, sizeof(A));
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
    wipe(&ctx, sizeof(ctx));
    wipe(&A, sizeof(A));
    wipe(&R, sizeof(R));
    wipe(Aenc, sizeof(Aenc));
    wipe(Renc, sizeof(Renc));
    wipe(S, sizeof(S));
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
    if (ge_is_small_order(&A) || ge_is_small_order(&R)) return -1;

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
