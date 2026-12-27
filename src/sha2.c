/* sha2.c — SHA-256 / SHA-512 (FIPS 180-4), HMAC (RFC 2104), HKDF (RFC 5869). */
#include "sha2.h"
#include <string.h>

/* Volatile wipe: plain memset can be optimized away on secret material. */
static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

#define ROTR32(x, n) ((uint32_t)(((x) >> (n)) | ((x) << (32 - (n)))))
#define ROTR64(x, n) ((uint64_t)(((x) >> (n)) | ((x) << (64 - (n)))))

static const uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static uint32_t load32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static void store32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static uint64_t load64be(const uint8_t *p) {
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}
static void store64be(uint8_t *p, uint64_t v) {
    int i;
    for (i = 7; i >= 0; i--) { p[i] = (uint8_t)(v & 0xffu); v >>= 8; }
}

/* ── SHA-256 ─────────────────────────────────────────────────────────────── */

static void sha256_compress(uint32_t h[8], const uint8_t block[64]) {
    uint32_t w[64], a, b, c, d, e, f, g, hh, s0, s1, t1, t2;
    int i;
    for (i = 0; i < 16; i++) w[i] = load32be(block + 4 * i);
    for (i = 16; i < 64; i++) {
        s0 = ROTR32(w[i - 15], 7) ^ ROTR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        s1 = ROTR32(w[i - 2], 17) ^ ROTR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3];
    e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (i = 0; i < 64; i++) {
        s1 = ROTR32(e, 6) ^ ROTR32(e, 11) ^ ROTR32(e, 25);
        t1 = hh + s1 + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        s0 = ROTR32(a, 2) ^ ROTR32(a, 13) ^ ROTR32(a, 22);
        t2 = s0 + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void sg_sha256_init(sg_sha256_ctx *c) {
    if (!c) return;
    c->h[0] = 0x6a09e667u; c->h[1] = 0xbb67ae85u; c->h[2] = 0x3c6ef372u; c->h[3] = 0xa54ff53au;
    c->h[4] = 0x510e527fu; c->h[5] = 0x9b05688cu; c->h[6] = 0x1f83d9abu; c->h[7] = 0x5be0cd19u;
    c->total = 0;
    c->buflen = 0;
}

void sg_sha256_update(sg_sha256_ctx *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    if (!c) return;
    if (len == 0) return; /* avoids zero-length memcpy from a NULL data pointer */
    if (!p) return;
    c->total += (uint64_t)len;
    if (c->buflen) {
        size_t want = 64u - c->buflen;
        if (want > len) want = len;
        memcpy(c->buf + c->buflen, p, want);
        c->buflen += want; p += want; len -= want;
        if (c->buflen == 64u) { sha256_compress(c->h, c->buf); c->buflen = 0; }
    }
    while (len >= 64u) { sha256_compress(c->h, p); p += 64; len -= 64u; }
    if (len) { memcpy(c->buf, p, len); c->buflen = len; }
}

void sg_sha256_final(sg_sha256_ctx *c, uint8_t out[32]) {
    uint8_t pad[72];
    size_t padlen;
    uint64_t bits;
    int i;
    if (!c || !out) return;
    bits = c->total << 3;
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    padlen = (c->buflen < 56u) ? (56u - c->buflen) : (120u - c->buflen);
    sg_sha256_update(c, pad, padlen);
    store64be(pad, bits);
    sg_sha256_update(c, pad, 8u);
    for (i = 0; i < 8; i++) store32be(out + 4 * i, c->h[i]);
    wipe(c, sizeof(*c));
}

void sg_sha256(const void *data, size_t len, uint8_t out[32]) {
    sg_sha256_ctx c;
    if (!out) return;
    sg_sha256_init(&c);
    sg_sha256_update(&c, data, len);
    sg_sha256_final(&c, out);
}

/* ── SHA-512 ─────────────────────────────────────────────────────────────── */

static void sha512_compress(uint64_t h[8], const uint8_t block[128]) {
    uint64_t w[80], a, b, c, d, e, f, g, hh, s0, s1, t1, t2;
    int i;
    for (i = 0; i < 16; i++) w[i] = load64be(block + 8 * i);
    for (i = 16; i < 80; i++) {
        s0 = ROTR64(w[i - 15], 1) ^ ROTR64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        s1 = ROTR64(w[i - 2], 19) ^ ROTR64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3];
    e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (i = 0; i < 80; i++) {
        s1 = ROTR64(e, 14) ^ ROTR64(e, 18) ^ ROTR64(e, 41);
        t1 = hh + s1 + ((e & f) ^ (~e & g)) + K512[i] + w[i];
        s0 = ROTR64(a, 28) ^ ROTR64(a, 34) ^ ROTR64(a, 39);
        t2 = s0 + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void sg_sha512_init(sg_sha512_ctx *c) {
    if (!c) return;
    c->h[0] = 0x6a09e667f3bcc908ULL; c->h[1] = 0xbb67ae8584caa73bULL;
    c->h[2] = 0x3c6ef372fe94f82bULL; c->h[3] = 0xa54ff53a5f1d36f1ULL;
    c->h[4] = 0x510e527fade682d1ULL; c->h[5] = 0x9b05688c2b3e6c1fULL;
    c->h[6] = 0x1f83d9abfb41bd6bULL; c->h[7] = 0x5be0cd19137e2179ULL;
    c->lo = 0; c->hi = 0; c->buflen = 0;
}

void sg_sha512_update(sg_sha512_ctx *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t n = (uint64_t)len;
    if (!c) return;
    if (len == 0) return; /* avoids zero-length memcpy from a NULL data pointer */
    if (!p) return;
    if (c->lo > UINT64_MAX - n) c->hi++;
    c->lo += n;
    if (c->buflen) {
        size_t want = 128u - c->buflen;
        if (want > len) want = len;
        memcpy(c->buf + c->buflen, p, want);
        c->buflen += want; p += want; len -= want;
        if (c->buflen == 128u) { sha512_compress(c->h, c->buf); c->buflen = 0; }
    }
    while (len >= 128u) { sha512_compress(c->h, p); p += 128; len -= 128u; }
    if (len) { memcpy(c->buf, p, len); c->buflen = len; }
}

void sg_sha512_final(sg_sha512_ctx *c, uint8_t out[64]) {
    uint8_t pad[144];
    size_t padlen;
    uint64_t bits_hi, bits_lo;
    int i;
    if (!c || !out) return;
    bits_hi = (c->hi << 3) | (c->lo >> 61);
    bits_lo = c->lo << 3;
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    padlen = (c->buflen < 112u) ? (112u - c->buflen) : (240u - c->buflen);
    sg_sha512_update(c, pad, padlen);
    store64be(pad, bits_hi);
    store64be(pad + 8, bits_lo);
    sg_sha512_update(c, pad, 16u);
    for (i = 0; i < 8; i++) store64be(out + 8 * i, c->h[i]);
    wipe(c, sizeof(*c));
}

void sg_sha512(const void *data, size_t len, uint8_t out[64]) {
    sg_sha512_ctx c;
    if (!out) return;
    sg_sha512_init(&c);
    sg_sha512_update(&c, data, len);
    sg_sha512_final(&c, out);
}

/* ── HMAC ────────────────────────────────────────────────────────────────── */

void sg_hmac_sha256(const void *key, size_t keylen, const void *msg, size_t msglen,
                    uint8_t out[32]) {
    uint8_t kblock[64], pad[64], inner[32];
    uint8_t *kb;
    sg_sha256_ctx c;
    size_t i;
    if (!out) return;
    kb = kblock;
    memset(kblock, 0, sizeof(kblock));
    if (key && keylen > 64u) sg_sha256(key, keylen, kb);
    else if (key && keylen) memcpy(kblock, key, keylen);
    for (i = 0; i < 64u; i++) pad[i] = (uint8_t)(kb[i] ^ 0x36u);
    sg_sha256_init(&c); sg_sha256_update(&c, pad, 64u);
    if (msg && msglen) sg_sha256_update(&c, msg, msglen);
    sg_sha256_final(&c, inner);
    for (i = 0; i < 64u; i++) pad[i] = (uint8_t)(kb[i] ^ 0x5cu);
    sg_sha256_init(&c); sg_sha256_update(&c, pad, 64u); sg_sha256_update(&c, inner, 32u);
    sg_sha256_final(&c, out);
    wipe(kblock, sizeof(kblock));
    wipe(pad, sizeof(pad));
    wipe(inner, sizeof(inner));
    wipe(&c, sizeof(c));
}

void sg_hmac_sha512(const void *key, size_t keylen, const void *msg, size_t msglen,
                    uint8_t out[64]) {
    uint8_t kblock[128], pad[128], inner[64];
    uint8_t *kb;
    sg_sha512_ctx c;
    size_t i;
    if (!out) return;
    kb = kblock;
    memset(kblock, 0, sizeof(kblock));
    if (key && keylen > 128u) sg_sha512(key, keylen, kb);
    else if (key && keylen) memcpy(kblock, key, keylen);
    for (i = 0; i < 128u; i++) pad[i] = (uint8_t)(kb[i] ^ 0x36u);
    sg_sha512_init(&c); sg_sha512_update(&c, pad, 128u);
    if (msg && msglen) sg_sha512_update(&c, msg, msglen);
    sg_sha512_final(&c, inner);
    for (i = 0; i < 128u; i++) pad[i] = (uint8_t)(kb[i] ^ 0x5cu);
    sg_sha512_init(&c); sg_sha512_update(&c, pad, 128u); sg_sha512_update(&c, inner, 64u);
    sg_sha512_final(&c, out);
    wipe(kblock, sizeof(kblock));
    wipe(pad, sizeof(pad));
    wipe(inner, sizeof(inner));
    wipe(&c, sizeof(c));
}

/* ── HKDF ────────────────────────────────────────────────────────────────── */

int sg_hkdf_sha256(const void *salt, size_t saltlen,
                   const void *ikm, size_t ikmlen,
                   const void *info, size_t infolen,
                   uint8_t *out, size_t outlen) {
    static const uint8_t zero_salt[32] = { 0 };
    uint8_t prk[32], t[32], info_len_byte;
    size_t done = 0;
    unsigned counter = 1;
    if (!out || outlen == 0 || outlen > 255u * 32u) return -1;
    if (!ikm && ikmlen) return -2;
    if (!info && infolen) return -2;
    if (!salt || saltlen == 0) {
        sg_hmac_sha256(zero_salt, 32u, ikm, ikmlen, prk);
    } else {
        sg_hmac_sha256(salt, saltlen, ikm, ikmlen, prk);
    }
    while (done < outlen) {
        uint8_t prev[32];
        size_t prevlen = (counter == 1) ? 0 : 32u;
        size_t take, j;
        if (counter > 1) memcpy(prev, t, 32u);
        info_len_byte = (uint8_t)counter;
        /* HMAC(PRK, prev || info || counter) */
        {
            uint8_t pad[64], inner[32], inner2[32];
            size_t i;
            uint8_t kblock[64];
            sg_sha256_ctx c;
            memset(kblock, 0, sizeof(kblock));
            memcpy(kblock, prk, 32u);
            for (i = 0; i < 64u; i++) pad[i] = (uint8_t)(kblock[i] ^ 0x36u);
            sg_sha256_init(&c); sg_sha256_update(&c, pad, 64u);
            if (prevlen) sg_sha256_update(&c, prev, prevlen);
            sg_sha256_update(&c, info, infolen);
            sg_sha256_update(&c, &info_len_byte, 1u);
            sg_sha256_final(&c, inner);
            for (i = 0; i < 64u; i++) pad[i] = (uint8_t)(kblock[i] ^ 0x5cu);
            sg_sha256_init(&c); sg_sha256_update(&c, pad, 64u);
            sg_sha256_update(&c, inner, 32u);
            sg_sha256_final(&c, inner2);
            memcpy(t, inner2, 32u);
            wipe(pad, sizeof(pad));
            wipe(inner, sizeof(inner));
            wipe(inner2, sizeof(inner2));
            wipe(kblock, sizeof(kblock));
            wipe(&c, sizeof(c));
        }
        if (counter > 1) wipe(prev, sizeof(prev));
        take = outlen - done;
        if (take > 32u) take = 32u;
        for (j = 0; j < take; j++) out[done + j] = t[j];
        done += take;
        counter++;
    }
    wipe(prk, sizeof(prk));
    wipe(t, sizeof(t));
    return 0;
}

int sg_hkdf_sha512(const void *salt, size_t saltlen,
                   const void *ikm, size_t ikmlen,
                   const void *info, size_t infolen,
                   uint8_t *out, size_t outlen) {
    static const uint8_t zero_salt[64] = { 0 };
    uint8_t prk[64], t[64], counter_byte;
    size_t done = 0;
    unsigned counter = 1;
    if (!out || outlen == 0 || outlen > 255u * 64u) return -1;
    if (!ikm && ikmlen) return -2;
    if (!info && infolen) return -2;
    if (!salt || saltlen == 0) sg_hmac_sha512(zero_salt, 64u, ikm, ikmlen, prk);
    else sg_hmac_sha512(salt, saltlen, ikm, ikmlen, prk);
    while (done < outlen) {
        uint8_t prev[64];
        size_t prevlen = (counter == 1) ? 0 : 64u;
        size_t take, j;
        uint8_t kblock[128], pad[128], inner[64], inner2[64];
        sg_sha512_ctx c;
        size_t i;
        if (counter > 1) memcpy(prev, t, 64u);
        counter_byte = (uint8_t)counter;
        memset(kblock, 0, sizeof(kblock));
        memcpy(kblock, prk, 64u);
        for (i = 0; i < 128u; i++) pad[i] = (uint8_t)(kblock[i] ^ 0x36u);
        sg_sha512_init(&c); sg_sha512_update(&c, pad, 128u);
        if (prevlen) sg_sha512_update(&c, prev, prevlen);
        sg_sha512_update(&c, info, infolen);
        sg_sha512_update(&c, &counter_byte, 1u);
        sg_sha512_final(&c, inner);
        for (i = 0; i < 128u; i++) pad[i] = (uint8_t)(kblock[i] ^ 0x5cu);
        sg_sha512_init(&c); sg_sha512_update(&c, pad, 128u);
        sg_sha512_update(&c, inner, 64u);
        sg_sha512_final(&c, inner2);
        memcpy(t, inner2, 64u);
        wipe(kblock, sizeof(kblock));
        wipe(pad, sizeof(pad));
        wipe(inner, sizeof(inner));
        wipe(inner2, sizeof(inner2));
        wipe(&c, sizeof(c));
        if (counter > 1) wipe(prev, sizeof(prev));
        take = outlen - done;
        if (take > 64u) take = 64u;
        for (j = 0; j < take; j++) out[done + j] = t[j];
        done += take;
        counter++;
    }
    wipe(prk, sizeof(prk));
    wipe(t, sizeof(t));
    return 0;
}

int sg_ct_equal(const void *a, const void *b, size_t n) {
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    volatile unsigned char d = 0;
    size_t i;
    if (!a || !b) return -1;
    /* volatile accumulator keeps the loop from being shortened or turned
     * into a libc memcmp() with early exit by the optimizer. */
    for (i = 0; i < n; i++) d = (unsigned char)(d | (x[i] ^ y[i]));
    return d == 0 ? 0 : -1;
}
