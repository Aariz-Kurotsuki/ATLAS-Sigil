/* argon2.c — Argon2d / Argon2i / Argon2id v1.3 (RFC 9106). */
#include "argon2.h"
#include "blake2b.h"
#include <stdint.h>
#include <string.h>

typedef struct { uint64_t v[128]; } a2_block;

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

static void store32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void store64le(uint8_t *p, uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

/* Variable-length hash H' (RFC 9106 §3.2). */
static int h_prime(uint8_t *out, size_t outlen, const uint8_t *x, size_t xlen) {
    uint8_t lenbuf[4], v[64];
    size_t pos = 0, rem;
    int rc;
    store32le(lenbuf, (uint32_t)outlen);
    if (outlen <= 64u) {
        sg_blake2b_ctx c;
        if (sg_blake2b_init(&c, outlen, NULL, 0) != 0) return -1;
        sg_blake2b_update(&c, lenbuf, 4u);
        if (xlen) sg_blake2b_update(&c, x, xlen);
        rc = sg_blake2b_final(&c, out);
        wipe(&c, sizeof(c));
        return rc;
    }
    {
        sg_blake2b_ctx c;
        if (sg_blake2b_init(&c, 64u, NULL, 0) != 0) return -1;
        sg_blake2b_update(&c, lenbuf, 4u);
        if (xlen) sg_blake2b_update(&c, x, xlen);
        rc = sg_blake2b_final(&c, v);
        wipe(&c, sizeof(c));
        if (rc != 0) { wipe(v, sizeof(v)); return -1; }
    }
    memcpy(out, v, 32u);
    pos = 32u;
    rem = outlen - 32u;
    while (rem > 64u) {
        if (sg_blake2b(v, 64u, v, 64u, NULL, 0) != 0) {
            wipe(v, sizeof(v));
            return -1;
        }
        memcpy(out + pos, v, 32u);
        pos += 32u;
        rem -= 32u;
    }
    rc = sg_blake2b(out + pos, rem, v, 64u, NULL, 0);
    wipe(v, sizeof(v));
    return rc;
}

/* ── Compression function G / P (RFC 9106 §3.5) ─────────────────────────── */

#define ROTR64(x, n) ((uint64_t)(((x) >> (n)) | ((x) << (64 - (n)))))

static void GB(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d) {
    *a = *a + *b + 2u * (uint64_t)(uint32_t)(*a) * (uint64_t)(uint32_t)(*b);
    *d = ROTR64(*d ^ *a, 32);
    *c = *c + *d + 2u * (uint64_t)(uint32_t)(*c) * (uint64_t)(uint32_t)(*d);
    *b = ROTR64(*b ^ *c, 24);
    *a = *a + *b + 2u * (uint64_t)(uint32_t)(*a) * (uint64_t)(uint32_t)(*b);
    *d = ROTR64(*d ^ *a, 16);
    *c = *c + *d + 2u * (uint64_t)(uint32_t)(*c) * (uint64_t)(uint32_t)(*d);
    *b = ROTR64(*b ^ *c, 63);
}

#define A2_ROUND(v0,v1,v2,v3,v4,v5,v6,v7,v8,v9,v10,v11,v12,v13,v14,v15) \
    do { \
        GB(&(v0), &(v4), &(v8),  &(v12)); \
        GB(&(v1), &(v5), &(v9),  &(v13)); \
        GB(&(v2), &(v6), &(v10), &(v14)); \
        GB(&(v3), &(v7), &(v11), &(v15)); \
        GB(&(v0), &(v5), &(v10), &(v15)); \
        GB(&(v1), &(v6), &(v11), &(v12)); \
        GB(&(v2), &(v7), &(v8),  &(v13)); \
        GB(&(v3), &(v4), &(v9),  &(v14)); \
    } while (0)

static void fill_block(const a2_block *prev, const a2_block *ref,
                       a2_block *next, int with_xor) {
    a2_block R, tmp;
    int i;
    for (i = 0; i < 128; i++) R.v[i] = prev->v[i] ^ ref->v[i];
    if (with_xor) {
        for (i = 0; i < 128; i++) tmp.v[i] = R.v[i] ^ next->v[i];
    } else {
        memcpy(tmp.v, R.v, sizeof(tmp.v));
    }
    for (i = 0; i < 8; i++) {
        uint64_t *w = R.v + 16 * i;
        A2_ROUND(w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7],
                 w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15]);
    }
    for (i = 0; i < 8; i++) {
        uint64_t *w = R.v + 2 * i;
        A2_ROUND(w[0], w[1], w[16], w[17], w[32], w[33], w[48], w[49],
                 w[64], w[65], w[80], w[81], w[96], w[97], w[112], w[113]);
    }
    for (i = 0; i < 128; i++) next->v[i] = tmp.v[i] ^ R.v[i];
    wipe(&R, sizeof(R));
    wipe(&tmp, sizeof(tmp));
}

static void get_block(const uint8_t *mem, uint64_t idx, a2_block *out) {
    const uint8_t *raw = mem + idx * 1024u;
    int i;
    for (i = 0; i < 128; i++) {
        out->v[i] = (uint64_t)raw[8 * i] | ((uint64_t)raw[8 * i + 1] << 8) |
                    ((uint64_t)raw[8 * i + 2] << 16) | ((uint64_t)raw[8 * i + 3] << 24) |
                    ((uint64_t)raw[8 * i + 4] << 32) | ((uint64_t)raw[8 * i + 5] << 40) |
                    ((uint64_t)raw[8 * i + 6] << 48) | ((uint64_t)raw[8 * i + 7] << 56);
    }
}
static void put_block(uint8_t *mem, uint64_t idx, const a2_block *in) {
    uint8_t *raw = mem + idx * 1024u;
    int i;
    for (i = 0; i < 128; i++) store64le(raw + 8 * i, in->v[i]);
}

static void next_addresses(a2_block *address_block, a2_block *input_block,
                           const a2_block *zero_block) {
    input_block->v[6]++;
    fill_block(zero_block, input_block, address_block, 0);
    fill_block(zero_block, address_block, address_block, 0);
}

static uint32_t index_alpha(uint32_t pass, uint32_t slice, uint32_t index,
                            uint32_t pseudo_rand, int same_lane,
                            uint32_t lane_length, uint32_t segment_length) {
    uint32_t area;
    uint64_t rel;
    uint32_t start, abs_pos;
    if (pass == 0) {
        if (slice == 0) {
            area = index - 1u;
        } else if (same_lane) {
            area = slice * segment_length + index - 1u;
        } else {
            area = slice * segment_length - (index == 0 ? 1u : 0u);
        }
    } else {
        if (same_lane) {
            area = lane_length - segment_length + index - 1u;
        } else {
            area = lane_length - segment_length - (index == 0 ? 1u : 0u);
        }
    }
    rel = pseudo_rand;
    rel = (rel * rel) >> 32;
    rel = (uint64_t)area - 1u - (((uint64_t)area * rel) >> 32);
    start = (pass == 0) ? 0u : ((slice == 3u) ? 0u : (slice + 1u) * segment_length);
    abs_pos = (uint32_t)(((uint64_t)start + rel) % lane_length);
    return abs_pos;
}

uint32_t sg_argon2_valid_m_cost(uint32_t m_cost, uint32_t parallelism) {
    uint32_t unit;
    if (parallelism == 0 || parallelism > 0xffffffu) return 0;
    if (m_cost < 8u * parallelism) m_cost = 8u * parallelism;
    unit = 4u * parallelism;
    return (m_cost / unit) * unit;
}

int sg_argon2(uint32_t type, uint8_t *out, size_t outlen,
              const uint8_t *pwd, size_t pwdlen,
              const uint8_t *salt, size_t saltlen,
              const uint8_t *secret, size_t secretlen,
              const uint8_t *ad, size_t adlen,
              uint32_t t_cost, uint32_t m_cost, uint32_t parallelism,
              void *work_mem, size_t work_mem_bytes) {
    uint8_t h0[64], hdr[24], buf[4], raw[1024], seed[72];
    uint8_t *mem = (uint8_t *)work_mem;
    uint32_t m_prime, lane_length, segment_length;
    uint32_t pass, slice, lane, i;
    int rc = 0;

    if (!out || outlen < 4u || outlen > 0xffffffffu) return -1;
    if (!salt || saltlen < 8u) return -1;
    if (!pwd && pwdlen) return -1;
    if (!secret && secretlen) return -1;
    if (!ad && adlen) return -1;
    if (type > SG_ARGON2_ID) return -1;
    if (t_cost < 1u || parallelism < 1u || parallelism > 0xffffffu) return -1;
    if (m_cost < 8u * parallelism) return -1;
    if (pwdlen > 0xffffffffu || saltlen > 0xffffffffu ||
        secretlen > 0xffffffffu || adlen > 0xffffffffu) return -1;
    m_prime = (m_cost / (4u * parallelism)) * (4u * parallelism);
    if (m_prime < 8u * parallelism) return -1;
    if (!mem) return -2;
#if SIZE_MAX < (UINT64_C(0xffffffff) * 1024u)
    /* On 32-bit size_t, m_prime * 1024 can wrap before the size comparison. */
    if ((size_t)m_prime > SIZE_MAX / 1024u) return -2;
#endif
    if (work_mem_bytes < (size_t)m_prime * 1024u) return -2;

    /* H0 = Blake2b-512(LE32(p)||LE32(T)||LE32(m)||LE32(t)||LE32(v)||LE32(y)||
     *                  LE32(|P|)||P||LE32(|S|)||S||LE32(|K|)||K||LE32(|X|)||X) */
    store32le(hdr + 0, parallelism);
    store32le(hdr + 4, (uint32_t)outlen);
    store32le(hdr + 8, m_cost);
    store32le(hdr + 12, t_cost);
    store32le(hdr + 16, SG_ARGON2_VERSION_13);
    store32le(hdr + 20, type);
    {
        sg_blake2b_ctx c;
        if (sg_blake2b_init(&c, 64u, NULL, 0) != 0) { rc = -3; goto done; }
        sg_blake2b_update(&c, hdr, 24u);
        store32le(buf, (uint32_t)pwdlen);
        sg_blake2b_update(&c, buf, 4u);
        if (pwdlen) sg_blake2b_update(&c, pwd, pwdlen);
        store32le(buf, (uint32_t)saltlen);
        sg_blake2b_update(&c, buf, 4u);
        sg_blake2b_update(&c, salt, saltlen);
        store32le(buf, (uint32_t)secretlen);
        sg_blake2b_update(&c, buf, 4u);
        if (secretlen) sg_blake2b_update(&c, secret, secretlen);
        store32le(buf, (uint32_t)adlen);
        sg_blake2b_update(&c, buf, 4u);
        if (adlen) sg_blake2b_update(&c, ad, adlen);
        rc = sg_blake2b_final(&c, h0);
        wipe(&c, sizeof(c));
        if (rc != 0) { rc = -3; goto done; }
    }

    lane_length = m_prime / parallelism;
    segment_length = lane_length / 4u;
    if (segment_length == 0) { rc = -1; goto done; }

    /* First two blocks of each lane, written as raw little-endian blocks. */
    for (lane = 0; lane < parallelism; lane++) {
        memcpy(seed, h0, 64u);
        store32le(seed + 64, 0u);
        store32le(seed + 68, lane);
        if (h_prime(raw, 1024u, seed, 72u) != 0) { rc = -3; goto done; }
        memcpy(mem + ((size_t)lane * lane_length + 0u) * 1024u, raw, 1024u);
        store32le(seed + 64, 1u);
        if (h_prime(raw, 1024u, seed, 72u) != 0) { rc = -3; goto done; }
        memcpy(mem + ((size_t)lane * lane_length + 1u) * 1024u, raw, 1024u);
    }

    for (pass = 0; pass < t_cost; pass++) {
        for (slice = 0; slice < 4u; slice++) {
            for (lane = 0; lane < parallelism; lane++) {
                int data_independent = (type == SG_ARGON2_I) ||
                    (type == SG_ARGON2_ID && pass == 0 && slice < 2u);
                a2_block zero_block, input_block, address_block;
                uint32_t starting_index = 0;
                memset(&zero_block, 0, sizeof(zero_block));
                memset(&input_block, 0, sizeof(input_block));
                memset(&address_block, 0, sizeof(address_block));
                if (data_independent) {
                    input_block.v[0] = pass;
                    input_block.v[1] = lane;
                    input_block.v[2] = slice;
                    input_block.v[3] = m_prime;
                    input_block.v[4] = t_cost;
                    input_block.v[5] = type;
                }
                if (pass == 0 && slice == 0) {
                    starting_index = 2u;
                    if (data_independent)
                        next_addresses(&address_block, &input_block, &zero_block);
                }
                for (i = starting_index; i < segment_length; i++) {
                    a2_block prev, ref, cur;
                    uint64_t cur_idx = (uint64_t)lane * lane_length +
                                       (uint64_t)slice * segment_length + i;
                    uint64_t prev_idx = (cur_idx % lane_length == 0)
                        ? cur_idx + lane_length - 1u : cur_idx - 1u;
                    uint64_t pseudo_rand;
                    uint32_t ref_lane, ref_index;
                    int same_lane;
                    get_block(mem, prev_idx, &prev);
                    if (data_independent) {
                        if (i % 128u == 0)
                            next_addresses(&address_block, &input_block, &zero_block);
                        pseudo_rand = address_block.v[i % 128u];
                    } else {
                        pseudo_rand = prev.v[0];
                    }
                    ref_lane = (uint32_t)(pseudo_rand >> 32) % parallelism;
                    if (pass == 0 && slice == 0) ref_lane = lane;
                    same_lane = (ref_lane == lane);
                    ref_index = index_alpha(pass, slice, i,
                                            (uint32_t)(pseudo_rand & 0xffffffffu),
                                            same_lane, lane_length, segment_length);
                    get_block(mem, (uint64_t)ref_lane * lane_length + ref_index, &ref);
                    if (pass == 0) {
                        fill_block(&prev, &ref, &cur, 0);
                    } else {
                        get_block(mem, cur_idx, &cur);
                        fill_block(&prev, &ref, &cur, 1);
                    }
                    put_block(mem, cur_idx, &cur);
                    wipe(&prev, sizeof(prev));
                    wipe(&ref, sizeof(ref));
                    wipe(&cur, sizeof(cur));
                }
            }
        }
    }

    {
        a2_block acc, tmp;
        uint64_t j;
        get_block(mem, (uint64_t)lane_length - 1u, &acc);
        for (lane = 1; lane < parallelism; lane++) {
            get_block(mem, (uint64_t)lane * lane_length + lane_length - 1u, &tmp);
            for (j = 0; j < 128u; j++) acc.v[j] ^= tmp.v[j];
        }
        for (j = 0; j < 128u; j++) store64le(raw + 8 * j, acc.v[j]);
        if (h_prime(out, outlen, raw, 1024u) != 0) rc = -3;
        wipe(&acc, sizeof(acc));
        wipe(&tmp, sizeof(tmp));
    }
done:
    wipe(h0, sizeof(h0));
    wipe(hdr, sizeof(hdr));
    wipe(buf, sizeof(buf));
    wipe(raw, sizeof(raw));
    wipe(seed, sizeof(seed));
    return rc;
}

int sg_argon2id(uint8_t *out, size_t outlen,
                const uint8_t *pwd, size_t pwdlen,
                const uint8_t *salt, size_t saltlen,
                uint32_t t_cost, uint32_t m_cost, uint32_t parallelism,
                void *work_mem, size_t work_mem_bytes) {
    return sg_argon2(SG_ARGON2_ID, out, outlen, pwd, pwdlen, salt, saltlen,
                     NULL, 0, NULL, 0, t_cost, m_cost, parallelism,
                     work_mem, work_mem_bytes);
}
