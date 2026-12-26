#include "message.h"
#include "codec.h"
#include "engine.h"

#include <stdlib.h>
#include <string.h>

static int ascii_ws(unsigned char c) {
    return c == ' ' || c == '\n' || c == '\r' || c == '\t' ||
           c == '\v' || c == '\f';
}

int sigil_message_encrypt(const uint8_t *seed, size_t seed_len,
                          const uint8_t *plain, size_t plain_len,
                          char **out_text, size_t *out_len) {
    if (!out_text || !out_len) return -1;
    *out_text = NULL;
    *out_len = 0;
    if (!plain && plain_len > 0) return -1;
    if (plain_len > (SIZE_MAX / 2u) - 128u) return -1;

    uint8_t k_enc[SIGIL_KEY_SIZE];
    uint8_t k_mac[SIGIL_KEY_SIZE];
    uint8_t nonce[SIGIL_NONCE_SIZE];
    if (sigil_derive_keys(seed, seed_len, k_enc, k_mac) != 0) return -1;
    if (sigil_random_bytes(nonce, sizeof nonce) != 0) {
        sigil_wipe(k_enc, sizeof k_enc);
        sigil_wipe(k_mac, sizeof k_mac);
        return -1;
    }

    size_t payload_len = SIGIL_OVERHEAD + plain_len;
    size_t text_len = payload_len * 2u;
    uint8_t *payload = malloc(payload_len);
    char *text = malloc(text_len + 1u);
    int rc = -1;
    if (!payload || !text) goto cleanup;

    payload[0] = 'A';
    payload[1] = 'S';
    payload[2] = SIGIL_FORMAT_CURRENT;
    memcpy(payload + 3, nonce, SIGIL_NONCE_SIZE);

    sigil_stream st;
    sigil_stream_init(&st, k_enc, k_mac, nonce);
    if (plain_len > 0 &&
        sigil_stream_encrypt(&st, plain, plain_len,
                             payload + SIGIL_HEADER_SIZE) != 0) {
        sigil_wipe(&st, sizeof st);
        goto cleanup;
    }
    sigil_stream_tag(&st, payload + SIGIL_HEADER_SIZE + plain_len);
    sigil_wipe(&st, sizeof st);

    for (size_t i = 0; i < payload_len; i++) {
        sigil_pair_encode(payload[i], text + 2u * i);
    }
    text[text_len] = '\0';
    *out_text = text;
    *out_len = text_len;
    text = NULL;
    rc = 0;

cleanup:
    free(payload);
    free(text);
    sigil_wipe(k_enc, sizeof k_enc);
    sigil_wipe(k_mac, sizeof k_mac);
    sigil_wipe(nonce, sizeof nonce);
    return rc;
}

int sigil_message_decrypt(const uint8_t *seed, size_t seed_len,
                          const char *text, size_t text_len,
                          uint8_t **out_plain, size_t *out_len) {
    if (!out_plain || !out_len) return -1;
    *out_plain = NULL;
    *out_len = 0;
    if (!text && text_len > 0) return -1;
    if (!sigil_seed_valid(seed, seed_len)) return -1;

    uint8_t k_enc[SIGIL_KEY_SIZE];
    uint8_t k_mac[SIGIL_KEY_SIZE];
    memset(k_enc, 0, sizeof k_enc);
    memset(k_mac, 0, sizeof k_mac);

    size_t cap = text_len / 2u + 1u;
    uint8_t *plain = malloc(cap);
    if (!plain) return -1;

    uint8_t header[SIGIL_HEADER_SIZE];
    size_t header_len = 0;
    uint8_t pending[SIGIL_TAG_SIZE];
    size_t pending_len = 0;
    uint8_t nonce[SIGIL_NONCE_SIZE];
    size_t plain_len = 0;
    int have_first = 0;
    unsigned char first = 0;
    sigil_stream st;
    memset(&st, 0, sizeof st);
    int have_stream = 0;
    int ok = 1;

    for (size_t i = 0; i < text_len && ok; i++) {
        unsigned char ch = (unsigned char)text[i];
        if (ascii_ws(ch)) continue;
        if (sigil_alpha_index(ch) < 0) {
            ok = 0;
            break;
        }
        if (!have_first) {
            first = ch;
            have_first = 1;
            continue;
        }
        uint8_t b;
        if (sigil_pair_decode(first, ch, &b) != 0) {
            ok = 0;
            break;
        }
        have_first = 0;

        if (header_len < SIGIL_HEADER_SIZE) {
            header[header_len++] = b;
            if (header_len == SIGIL_HEADER_SIZE) {
                uint8_t version = header[2];
                if (header[0] != 'A' || header[1] != 'S' ||
                    (version != SIGIL_FORMAT_V0 &&
                     version != SIGIL_FORMAT_V01)) {
                    ok = 0;
                    break;
                }
                if (sigil_derive_keys_version(seed, seed_len, version,
                                              k_enc, k_mac) != 0) {
                    ok = 0;
                    break;
                }
                memcpy(nonce, header + 3, SIGIL_NONCE_SIZE);
                sigil_stream_init(&st, k_enc, k_mac, nonce);
                have_stream = 1;
            }
            continue;
        }

        if (pending_len < SIGIL_TAG_SIZE) {
            pending[pending_len++] = b;
            continue;
        }

        uint8_t ct = pending[0];
        memmove(pending, pending + 1, SIGIL_TAG_SIZE - 1);
        pending[SIGIL_TAG_SIZE - 1] = b;
        uint8_t pt;
        if (sigil_stream_decrypt(&st, &ct, 1, &pt) != 0) {
            ok = 0;
            break;
        }
        plain[plain_len++] = pt;
    }

    if (ok) {
        if (have_first || header_len < SIGIL_HEADER_SIZE ||
            pending_len != SIGIL_TAG_SIZE || !have_stream) {
            ok = 0;
        }
    }
    if (ok) {
        uint8_t computed[SIGIL_TAG_SIZE];
        sigil_stream_tag(&st, computed);
        if (!sigil_tag_equal(computed, pending)) ok = 0;
        sigil_wipe(computed, sizeof computed);
    }

    sigil_wipe(&st, sizeof st);
    sigil_wipe(header, sizeof header);
    sigil_wipe(pending, sizeof pending);
    sigil_wipe(nonce, sizeof nonce);
    sigil_wipe(k_enc, sizeof k_enc);
    sigil_wipe(k_mac, sizeof k_mac);

    if (!ok) {
        sigil_wipe(plain, cap);
        free(plain);
        return -1;
    }
    plain[plain_len] = '\0';
    *out_plain = plain;
    *out_len = plain_len;
    return 0;
}
