/* chacha.c — see chacha.h.  All arithmetic is portable C99 (uint32/uint64). */
#include "chacha.h"
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

#define ROTL32(v, n) ((uint32_t)(((v) << (n)) | ((v) >> (32 - (n)))))
#define ROTL64(v, n) ((uint64_t)(((v) << (n)) | ((v) >> (64 - (n)))))

static uint32_t load32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}
static void store32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}
static void store64le(uint8_t *p, uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) p[i] = (uint8_t)((v >> (8 * i)) & 0xffu);
}
#define QUARTERROUND(a, b, c, d) \
    do { \
        a += b; d ^= a; d = ROTL32(d, 16); \
        c += d; b ^= c; b = ROTL32(b, 12); \
        a += b; d ^= a; d = ROTL32(d, 8); \
        c += d; b ^= c; b = ROTL32(b, 7); \
    } while (0)

static void rounds20(uint32_t x[16]) {
    int i;
    for (i = 0; i < 10; i++) {
        QUARTERROUND(x[0], x[4], x[8],  x[12]);
        QUARTERROUND(x[1], x[5], x[9],  x[13]);
        QUARTERROUND(x[2], x[6], x[10], x[14]);
        QUARTERROUND(x[3], x[7], x[11], x[15]);
        QUARTERROUND(x[0], x[5], x[10], x[15]);
        QUARTERROUND(x[1], x[6], x[11], x[12]);
        QUARTERROUND(x[2], x[7], x[8],  x[13]);
        QUARTERROUND(x[3], x[4], x[9],  x[14]);
    }
}

static void chacha_core(uint32_t x[16], const uint8_t key[32],
                        uint32_t counter, const uint8_t nonce[12]) {
    int i;
    x[0] = 0x61707865u; x[1] = 0x3320646eu; x[2] = 0x79622d32u; x[3] = 0x6b206574u;
    for (i = 0; i < 8; i++) x[4 + i] = load32le(key + 4 * i);
    x[12] = counter;
    x[13] = load32le(nonce);
    x[14] = load32le(nonce + 4);
    x[15] = load32le(nonce + 8);
}

void sg_chacha20_block(const uint8_t key[32], uint32_t counter,
                       const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t x[16];
    int i;
    if (!key || !nonce || !out) return;
    chacha_core(x, key, counter, nonce);
    {
        uint32_t w[16];
        memcpy(w, x, sizeof(w));
        rounds20(w);
        for (i = 0; i < 16; i++) store32le(out + 4 * i, w[i] + x[i]);
        wipe(w, sizeof(w));
    }
    wipe(x, sizeof(x));
}

int sg_chacha20_xor(const uint8_t key[32], uint32_t counter,
                    const uint8_t nonce[12], const uint8_t *in, uint8_t *out,
                    size_t len) {
    uint8_t block[64];
    size_t off = 0;
    if (!key || !nonce) return -2;
    if (len == 0) return 0;
    if (!in || !out) return -2;
    /* reject calls whose block count would wrap the 32-bit counter */
    {
        uint64_t blocks = (uint64_t)(0xffffffffu - counter) + 1u;
        uint64_t need = (uint64_t)(len / 64u) + ((len % 64u) ? 1u : 0u);
        if (need > blocks) return -1;
    }
    while (off < len) {
        size_t n = len - off;
        size_t i;
        if (n > 64u) n = 64u;
        sg_chacha20_block(key, counter, nonce, block);
        for (i = 0; i < n; i++) out[off + i] = (uint8_t)(in[off + i] ^ block[i]);
        off += n;
        counter++;
    }
    wipe(block, sizeof(block));
    return 0;
}

void sg_hchacha20(const uint8_t key[32], const uint8_t nonce[16], uint8_t out[32]) {
    uint32_t x[16];
    int i;
    if (!key || !nonce || !out) return;
    x[0] = 0x61707865u; x[1] = 0x3320646eu; x[2] = 0x79622d32u; x[3] = 0x6b206574u;
    for (i = 0; i < 8; i++) x[4 + i] = load32le(key + 4 * i);
    for (i = 0; i < 4; i++) x[12 + i] = load32le(nonce + 4 * i);
    rounds20(x);
    for (i = 0; i < 4; i++) store32le(out + 4 * i, x[i]);
    for (i = 0; i < 4; i++) store32le(out + 16 + 4 * i, x[12 + i]);
    wipe(x, sizeof(x));
}

/* ── Poly1305 (5 x 26-bit limb arithmetic) ─────────────────────────────── */

typedef struct {
    uint32_t r[5], h[5], pad[4];
    uint8_t buf[16];
    size_t left;
} poly1305_state;

static void poly_init(poly1305_state *st, const uint8_t key[32]) {
    uint32_t t0 = load32le(key), t1 = load32le(key + 4), t2 = load32le(key + 8),
             t3 = load32le(key + 12);
    st->r[0] = (t0) & 0x3ffffffu;
    st->r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03u;
    st->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ffu;
    st->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fffu;
    st->r[4] = (t3 >> 8) & 0x00fffffu;
    st->h[0] = st->h[1] = st->h[2] = st->h[3] = st->h[4] = 0;
    st->pad[0] = load32le(key + 16); st->pad[1] = load32le(key + 20);
    st->pad[2] = load32le(key + 24); st->pad[3] = load32le(key + 28);
    st->left = 0;
}

static void poly_blocks(poly1305_state *st, const uint8_t *m, size_t bytes,
                        uint32_t hibit) {
    const uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    while (bytes >= 16u) {
        uint32_t t0 = load32le(m), t1 = load32le(m + 4), t2 = load32le(m + 8),
                 t3 = load32le(m + 12);
        uint64_t d0, d1, d2, d3, d4;
        uint32_t c;
        h0 += t0 & 0x3ffffffu;
        h1 += ((t0 >> 26) | (t1 << 6)) & 0x3ffffffu;
        h2 += ((t1 >> 20) | (t2 << 12)) & 0x3ffffffu;
        h3 += ((t2 >> 14) | (t3 << 18)) & 0x3ffffffu;
        h4 += (t3 >> 8) | hibit;
        d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffu;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffu;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffu;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffu;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffu;
        h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu;
        h1 += c;
        m += 16;
        bytes -= 16u;
    }
    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void poly_update(poly1305_state *st, const uint8_t *m, size_t bytes) {
    if (bytes == 0) return;
    if (st->left) {
        size_t want = 16u - st->left;
        if (want > bytes) want = bytes;
        memcpy(st->buf + st->left, m, want);
        st->left += want;
        m += want;
        bytes -= want;
        if (st->left < 16u) return;
        poly_blocks(st, st->buf, 16u, (uint32_t)1u << 24);
        st->left = 0;
    }
    if (bytes >= 16u) {
        size_t full = bytes & ~(size_t)15u;
        poly_blocks(st, m, full, (uint32_t)1u << 24);
        m += full;
        bytes -= full;
    }
    if (bytes) {
        memcpy(st->buf, m, bytes);
        st->left = bytes;
    }
}

static void poly_finish(poly1305_state *st, uint8_t mac[16]) {
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t g0, g1, g2, g3, g4, c, mask;
    uint64_t f, carry = 0;
    if (st->left) {
        st->buf[st->left] = 1;
        if (st->left + 1 < 16u) memset(st->buf + st->left + 1, 0, 16u - st->left - 1);
        poly_blocks(st, st->buf, 16u, 0);
        h0 = st->h[0]; h1 = st->h[1]; h2 = st->h[2]; h3 = st->h[3]; h4 = st->h[4];
    }
    c = h1 >> 26; h1 &= 0x3ffffffu;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
    h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu;
    h1 += c;

    /* compute h + 5 - 2^130; select it only when non-negative (i.e. h >= p) */
    g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
    g4 = h4 + c - ((uint32_t)1u << 26);
    mask = (g4 >> 31) - 1u;            /* all ones when no borrow */
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    f = (uint64_t)((h0 | (h1 << 26)) & 0xffffffffu) + st->pad[0];
    store32le(mac, (uint32_t)f); carry = f >> 32;
    f = (uint64_t)(((h1 >> 6) | (h2 << 20)) & 0xffffffffu) + st->pad[1] + carry;
    store32le(mac + 4, (uint32_t)f); carry = f >> 32;
    f = (uint64_t)(((h2 >> 12) | (h3 << 14)) & 0xffffffffu) + st->pad[2] + carry;
    store32le(mac + 8, (uint32_t)f); carry = f >> 32;
    f = (uint64_t)(((h3 >> 18) | (h4 << 8)) & 0xffffffffu) + st->pad[3] + carry;
    store32le(mac + 12, (uint32_t)f);
}

void sg_poly1305(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t tag[16]) {
    poly1305_state st;
    if (!key || !tag) return;
    poly_init(&st, key);
    if (msg && len) poly_update(&st, msg, len);
    poly_finish(&st, tag);
    wipe(&st, sizeof(st));
}

static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    /* volatile accumulator keeps the compare branch-free and prevents the
     * compiler from substituting an early-exit memcmp(). */
    volatile unsigned char d = 0;
    size_t i;
    for (i = 0; i < n; i++) d = (unsigned char)(d | (a[i] ^ b[i]));
    return d == 0;
}

int sg_poly1305_verify(const uint8_t key[32], const uint8_t *msg, size_t len,
                       const uint8_t tag[16]) {
    uint8_t want[16];
    int rc;
    if (!key || !tag) return -1;
    sg_poly1305(key, msg, len, want);
    rc = ct_equal(want, tag, 16u) ? 0 : -1;
    wipe(want, sizeof(want));
    return rc;
}

/* ── AEAD ──────────────────────────────────────────────────────────────── */

static void pad16_update(poly1305_state *st, size_t n) {
    static const uint8_t zeros[16] = { 0 };
    size_t r = n & 15u;
    if (r) poly_update(st, zeros, 16u - r);
}

static void aead_tag(const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *aad, size_t aadlen,
                     const uint8_t *ct, size_t ctlen, uint8_t tag[16]) {
    uint8_t otk[64], lens[16];
    poly1305_state st;
    sg_chacha20_block(key, 0u, nonce, otk);
    poly_init(&st, otk);
    if (aad && aadlen) poly_update(&st, aad, aadlen);
    pad16_update(&st, aadlen);
    if (ct && ctlen) poly_update(&st, ct, ctlen);
    pad16_update(&st, ctlen);
    store64le(lens, (uint64_t)aadlen);
    store64le(lens + 8, (uint64_t)ctlen);
    poly_update(&st, lens, 16u);
    poly_finish(&st, tag);
    wipe(otk, sizeof(otk));
    wipe(lens, sizeof(lens));
    wipe(&st, sizeof(st));
}

int sg_chacha20_poly1305_seal(const uint8_t key[32], const uint8_t nonce[12],
                              const uint8_t *aad, size_t aadlen,
                              const uint8_t *pt, size_t ptlen,
                              uint8_t *ct, uint8_t tag[16]) {
    if (!key || !nonce || !tag) return -2;
    if ((aadlen && !aad) || (ptlen && (!pt || !ct))) return -2;
    if (ptlen) {
        if (sg_chacha20_xor(key, 1u, nonce, pt, ct, ptlen) != 0) return -2;
    }
    aead_tag(key, nonce, aad, aadlen, ct, ptlen, tag);
    return 0;
}

int sg_chacha20_poly1305_open(const uint8_t key[32], const uint8_t nonce[12],
                              const uint8_t *aad, size_t aadlen,
                              const uint8_t *ct, size_t ctlen,
                              const uint8_t tag[16], uint8_t *pt) {
    uint8_t want[16];
    if (!key || !nonce || !tag) return -2;
    if ((aadlen && !aad) || (ctlen && (!ct || !pt))) return -2;
    aead_tag(key, nonce, aad, aadlen, ct, ctlen, want);
    if (!ct_equal(want, tag, 16u)) {                /* fail closed, pt untouched */
        wipe(want, sizeof(want));
        return -1;
    }
    wipe(want, sizeof(want));
    if (ctlen) {
        if (sg_chacha20_xor(key, 1u, nonce, ct, pt, ctlen) != 0) return -2;
    }
    return 0;
}

static void xnonce(const uint8_t nonce[24], uint8_t n12[12]) {
    memset(n12, 0, 4);
    memcpy(n12 + 4, nonce + 16, 8);
}

int sg_xchacha20_poly1305_seal(const uint8_t key[32], const uint8_t nonce[24],
                               const uint8_t *aad, size_t aadlen,
                               const uint8_t *pt, size_t ptlen,
                               uint8_t *ct, uint8_t tag[16]) {
    uint8_t sub[32], n12[12];
    int rc;
    if (!key || !nonce || !tag) return -2;
    sg_hchacha20(key, nonce, sub);
    xnonce(nonce, n12);
    rc = sg_chacha20_poly1305_seal(sub, n12, aad, aadlen, pt, ptlen, ct, tag);
    wipe(sub, sizeof(sub));
    wipe(n12, sizeof(n12));
    return rc;
}

int sg_xchacha20_poly1305_open(const uint8_t key[32], const uint8_t nonce[24],
                               const uint8_t *aad, size_t aadlen,
                               const uint8_t *ct, size_t ctlen,
                               const uint8_t tag[16], uint8_t *pt) {
    uint8_t sub[32], n12[12];
    int rc;
    if (!key || !nonce || !tag) return -2;
    sg_hchacha20(key, nonce, sub);
    xnonce(nonce, n12);
    rc = sg_chacha20_poly1305_open(sub, n12, aad, aadlen, ct, ctlen, tag, pt);
    wipe(sub, sizeof(sub));
    wipe(n12, sizeof(n12));
    return rc;
}
