#include "engine.h"
#include "core.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static const char SEED_ALPHA[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    "!@#$%^&*()-_=+[]{};:,.";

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

int sigil_derive_keys(const uint8_t *seed, size_t len,
                      uint8_t k_enc[SIGIL_KEY_SIZE],
                      uint8_t k_mac[SIGIL_KEY_SIZE]) {
    if (!seed || !k_enc || !k_mac || !sigil_seed_valid(seed, len)) return -1;

    uint8_t msg[1 + SIGIL_SEED_MAX];
    msg[0] = (uint8_t)len;
    memcpy(msg + 1, seed, len);
    size_t msg_len = 1 + len;

    uint8_t iv[32];
    fill_label(iv, "atlas-sigil-v0-kdf-iv");
    uint8_t state[32];
    memcpy(state, iv, 32);

    for (size_t off = 0; off < msg_len; off += 32) {
        uint8_t block[32];
        memset(block, 0, sizeof block);
        size_t n = msg_len - off;
        if (n > 32) n = 32;
        memcpy(block, msg + off, n);
        absorb_block(state, block);
        sigil_wipe(block, sizeof block);
    }

    uint8_t label[32];
    uint8_t tmp[32];

    fill_label(label, "atlas-sigil-v0-enc");
    for (size_t i = 0; i < 32; i++) tmp[i] = state[i] ^ label[i];
    sigil_core(tmp, k_enc);

    fill_label(label, "atlas-sigil-v0-mac");
    for (size_t i = 0; i < 32; i++) tmp[i] = state[i] ^ label[i];
    sigil_core(tmp, k_mac);

    sigil_wipe(msg, sizeof msg);
    sigil_wipe(state, sizeof state);
    sigil_wipe(label, sizeof label);
    sigil_wipe(tmp, sizeof tmp);
    return 0;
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
