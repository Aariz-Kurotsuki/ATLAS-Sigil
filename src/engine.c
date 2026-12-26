#include "engine.h"
#include "core.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static const char SEED_ALPHA[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    "!@#$%^&*()-_=+[]{};:,.";

static uint64_t load_le64(const uint8_t *p) {
    return ((uint64_t)p[0])
         | ((uint64_t)p[1] << 8)
         | ((uint64_t)p[2] << 16)
         | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32)
         | ((uint64_t)p[5] << 40)
         | ((uint64_t)p[6] << 48)
         | ((uint64_t)p[7] << 56);
}

static void store_le64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32);
    p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48);
    p[7] = (uint8_t)(v >> 56);
}

static uint64_t rotl64(uint64_t x, unsigned n) {
    n &= 63u;
    return n ? ((x << n) | (x >> (64u - n))) : x;
}

static uint64_t rotr64(uint64_t x, unsigned n) {
    n &= 63u;
    return n ? ((x >> n) | (x << (64u - n))) : x;
}

void sigil_wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

int sigil_seed_valid(const uint8_t *seed, size_t len) {
    if (!seed || len < SIGIL_SEED_MIN || len > SIGIL_SEED_MAX) return 0;
    for (size_t i = 0; i < len; i++) {
        if (seed[i] == 0u || seed[i] > 127u) return 0;
        if (strchr(SEED_ALPHA, (int)seed[i]) == NULL) return 0;
    }
    return 1;
}

static void fill_label(uint8_t out[32], const char *s) {
    memset(out, 0, 32);
    size_t n = strlen(s);
    if (n > 32) n = 32;
    memcpy(out, s, n);
}

static void absorb_block(uint8_t state[32], const uint8_t block[32]) {
    uint8_t tmp[32];
    for (size_t i = 0; i < 32; i++) tmp[i] = state[i] ^ block[i];
    sigil_core(tmp, state);
    sigil_wipe(tmp, sizeof tmp);
}

/* Absorb [len] || seed in zero-padded 32-byte blocks, starting from an IV. */
static void absorb_seed(const char *iv_label, const uint8_t *seed, size_t len,
                        uint8_t state[32]) {
    fill_label(state, iv_label);

    uint8_t msg[1 + SIGIL_SEED_MAX];
    msg[0] = (uint8_t)len;
    memcpy(msg + 1, seed, len);
    size_t msg_len = 1 + len;

    for (size_t off = 0; off < msg_len; off += 32) {
        uint8_t block[32];
        memset(block, 0, sizeof block);
        size_t n = msg_len - off;
        if (n > 32) n = 32;
        memcpy(block, msg + off, n);
        absorb_block(state, block);
        sigil_wipe(block, sizeof block);
    }
    sigil_wipe(msg, sizeof msg);
}

/* Derive one 32-byte key from a recipe state with a domain label. */
static void derive_labeled(const uint8_t state[32], const char *label,
                           uint8_t out[32]) {
    uint8_t lab[32];
    uint8_t tmp[32];
    fill_label(lab, label);
    for (size_t i = 0; i < 32; i++) tmp[i] = state[i] ^ lab[i];
    sigil_core(tmp, out);
    sigil_wipe(lab, sizeof lab);
    sigil_wipe(tmp, sizeof tmp);
}

static unsigned seed_alpha_index(uint8_t c) {
    const char *p = strchr(SEED_ALPHA, (int)c);
    return p ? (unsigned)(p - SEED_ALPHA) : 0u;
}

/*
 * One validated recipe instruction. Each opcode changes the selected lane or
 * mixes the whole state; swaps always use two distinct lanes.
 */
static void lane_op(uint8_t state[32], unsigned op, unsigned operand,
                    uint64_t step) {
    unsigned a = operand & 3u;
    unsigned b = (operand >> 2) & 3u;
    if (a == b) b = (a + 1u) & 3u;

    uint64_t x = load_le64(state + a * 8u);
    uint64_t y = load_le64(state + b * 8u);
    uint64_t c = 0x9E3779B97F4A7C15ULL * (step + 1u)
               + 0xD1B54A32D192ED03ULL * (operand + 1u);

    switch (op & 7u) {
    case 0: x ^= c; break;
    case 1: x += c; break;
    case 2: x = rotl64(x, (operand % 63u) + 1u) ^ c; break;
    case 3: x ^= y; break;
    case 4: x += rotr64(y, 17) ^ c; break;
    case 5: { uint64_t t = x; x = y; y = t; break; }
    case 6: sigil_core(state, state); return;
    default: x ^= rotl64(y, 29) + c; break;
    }
    store_le64(state + a * 8u, x);
    store_le64(state + b * 8u, y);
}

/* Legacy v0 key derivation; kept so version 0x00 ciphertext still decrypts. */
static void derive_keys_v0(const uint8_t *seed, size_t len,
                           uint8_t k_enc[32], uint8_t k_mac[32]) {
    uint8_t state[32];
    absorb_seed("atlas-sigil-v0-kdf-iv", seed, len, state);
    derive_labeled(state, "atlas-sigil-v0-enc", k_enc);
    derive_labeled(state, "atlas-sigil-v0-mac", k_mac);
    sigil_wipe(state, sizeof state);
}

/*
 * v0.1 recipe (Candidate C): absorb the seed, then run a forward pass and a
 * state-chained reverse pass. Each seed character selects one instruction;
 * every second instruction is followed by a core mix.
 */
static void derive_keys_v01(const uint8_t *seed, size_t len,
                            uint8_t k_enc[32], uint8_t k_mac[32]) {
    uint8_t state[32];
    absorb_seed("atlas-sigil-recipe-v1-iv", seed, len, state);

    for (size_t i = 0; i < len; i++) {
        unsigned idx = seed_alpha_index(seed[i]);
        lane_op(state, (idx + (unsigned)i) % 8u,
                (idx / 8u) + (unsigned)i, (uint64_t)i);
        if (i & 1u) sigil_core(state, state);
    }
    sigil_core(state, state);

    for (size_t k = 0; k < len; k++) {
        size_t i = len - 1u - k;
        unsigned idx = seed_alpha_index(seed[i]);
        unsigned x = idx ^ state[(k * 13u + 1u) % 32u];
        unsigned operand = (idx / 8u) ^
                           (unsigned)(state[(k * 5u + 7u) % 32u] & 3u);
        lane_op(state, x % 8u, operand, (uint64_t)i + 64u);
        if (k & 1u) sigil_core(state, state);
    }
    sigil_core(state, state);

    derive_labeled(state, "atlas-sigil-v0.1-enc", k_enc);
    derive_labeled(state, "atlas-sigil-v0.1-mac", k_mac);
    sigil_wipe(state, sizeof state);
}

int sigil_derive_keys_version(const uint8_t *seed, size_t len,
                              uint8_t version,
                              uint8_t k_enc[SIGIL_KEY_SIZE],
                              uint8_t k_mac[SIGIL_KEY_SIZE]) {
    if (!seed || !k_enc || !k_mac || !sigil_seed_valid(seed, len)) return -1;
    switch (version) {
    case SIGIL_FORMAT_V0:
        derive_keys_v0(seed, len, k_enc, k_mac);
        return 0;
    case SIGIL_FORMAT_V01:
        derive_keys_v01(seed, len, k_enc, k_mac);
        return 0;
    default:
        return -1;
    }
}

int sigil_derive_keys(const uint8_t *seed, size_t len,
                      uint8_t k_enc[SIGIL_KEY_SIZE],
                      uint8_t k_mac[SIGIL_KEY_SIZE]) {
    return sigil_derive_keys_version(seed, len, SIGIL_FORMAT_CURRENT,
                                     k_enc, k_mac);
}

int sigil_random_bytes(uint8_t *buf, size_t n) {
    if (!buf && n > 0) return -1;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            (void)close(fd);
            return -1;
        }
        if (r == 0) {
            (void)close(fd);
            return -1;
        }
        got += (size_t)r;
    }
    if (close(fd) != 0) return -1;
    return 0;
}

int sigil_random_seed(uint8_t out[SIGIL_SEED_MAX], size_t len) {
    if (!out || len < SIGIL_SEED_MIN || len > SIGIL_SEED_MAX) return -1;
    const size_t alpha_len = 84u;
    size_t pos = 0;
    while (pos < len) {
        uint8_t buf[32];
        if (sigil_random_bytes(buf, sizeof buf) != 0) {
            sigil_wipe(buf, sizeof buf);
            return -1;
        }
        for (size_t i = 0; i < sizeof buf && pos < len; i++) {
            /* 252 = 84 * 3, so rejecting >= 252 removes modulo bias. */
            if (buf[i] < 252u) {
                out[pos++] = (uint8_t)SEED_ALPHA[buf[i] % alpha_len];
            }
        }
        sigil_wipe(buf, sizeof buf);
    }
    return 0;
}

static void ks_block(const uint8_t k_enc[32], const uint8_t nonce[16],
                     uint64_t counter, uint8_t out[32]) {
    uint8_t block[32];
    memcpy(block, nonce, 16);
    store_le64(block + 16, counter);
    memcpy(block + 24, "SIGILKS0", 8);
    for (size_t i = 0; i < 32; i++) block[i] ^= k_enc[i];
    sigil_core(block, out);
    sigil_wipe(block, sizeof block);
}

static void mac_absorb(sigil_stream *st, uint8_t c) {
    st->mac_buf[st->mac_len++] = c;
    if (st->mac_len == 32) {
        absorb_block(st->mac_state, st->mac_buf);
        sigil_wipe(st->mac_buf, sizeof st->mac_buf);
        st->mac_len = 0;
    }
}

void sigil_stream_init(sigil_stream *st,
                       const uint8_t k_enc[SIGIL_KEY_SIZE],
                       const uint8_t k_mac[SIGIL_KEY_SIZE],
                       const uint8_t nonce[SIGIL_NONCE_SIZE]) {
    memset(st, 0, sizeof *st);
    memcpy(st->k_enc, k_enc, SIGIL_KEY_SIZE);
    memcpy(st->k_mac, k_mac, SIGIL_KEY_SIZE);
    memcpy(st->nonce, nonce, SIGIL_NONCE_SIZE);
    memcpy(st->mac_state, k_mac, SIGIL_KEY_SIZE);
    st->ks_pos = 32;
    st->decrypting = 0;
}

static int stream_process(sigil_stream *st, const uint8_t *in, size_t n,
                          uint8_t *out) {
    for (size_t i = 0; i < n; i++) {
        if (st->ks_pos == 32) {
            if (st->counter == UINT64_MAX) return -1;
            ks_block(st->k_enc, st->nonce, st->counter, st->ks_buf);
            st->counter++;
            st->ks_pos = 0;
        }
        uint8_t ks = st->ks_buf[st->ks_pos++];
        uint8_t c;
        if (st->decrypting) {
            c = in[i];
            out[i] = (uint8_t)(c ^ ks);
        } else {
            c = (uint8_t)(in[i] ^ ks);
            out[i] = c;
        }
        mac_absorb(st, c);
        st->ct_len++;
    }
    return 0;
}

int sigil_stream_encrypt(sigil_stream *st, const uint8_t *in, size_t n,
                         uint8_t *out) {
    st->decrypting = 0;
    return stream_process(st, in, n, out);
}

int sigil_stream_decrypt(sigil_stream *st, const uint8_t *in, size_t n,
                         uint8_t *out) {
    st->decrypting = 1;
    return stream_process(st, in, n, out);
}

void sigil_stream_tag(sigil_stream *st, uint8_t tag[SIGIL_TAG_SIZE]) {
    if (st->mac_len > 0) {
        memset(st->mac_buf + st->mac_len, 0, 32 - st->mac_len);
        absorb_block(st->mac_state, st->mac_buf);
        st->mac_len = 0;
    }
    uint8_t final_block[32];
    memcpy(final_block, st->nonce, 16);
    store_le64(final_block + 16, st->ct_len);
    memcpy(final_block + 24, "SIGILTG0", 8);

    uint8_t tmp[32];
    for (size_t i = 0; i < 32; i++) tmp[i] = st->mac_state[i] ^ final_block[i];
    uint8_t full[32];
    sigil_core(tmp, full);
    memcpy(tag, full, SIGIL_TAG_SIZE);

    sigil_wipe(final_block, sizeof final_block);
    sigil_wipe(tmp, sizeof tmp);
    sigil_wipe(full, sizeof full);
}

int sigil_tag_equal(const uint8_t a[SIGIL_TAG_SIZE],
                    const uint8_t b[SIGIL_TAG_SIZE]) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < SIGIL_TAG_SIZE; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}
