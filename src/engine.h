#ifndef SIGIL_ENGINE_H
#define SIGIL_ENGINE_H

#include <stddef.h>
#include <stdint.h>

#define SIGIL_SEED_MIN 8u
#define SIGIL_SEED_MAX 32u
/* Length used by the GUI's Random action: the full accepted seed length. */
#define SIGIL_SEED_GENERATED SIGIL_SEED_MAX
#define SIGIL_KEY_SIZE 32u
#define SIGIL_NONCE_SIZE 16u
#define SIGIL_TAG_SIZE 16u
#define SIGIL_HEADER_SIZE 19u
#define SIGIL_OVERHEAD 35u

/* Wire-envelope format versions; the byte at payload offset 2. */
#define SIGIL_FORMAT_V0 0x00u
#define SIGIL_FORMAT_V01 0x01u
#define SIGIL_FORMAT_CURRENT SIGIL_FORMAT_V01

/* 1 if seed is 8..32 characters from the seed alphabet, else 0. */
int sigil_seed_valid(const uint8_t *seed, size_t len);

/* Derive encryption and MAC keys with the current format's KDF. */
int sigil_derive_keys(const uint8_t *seed, size_t len,
                      uint8_t k_enc[SIGIL_KEY_SIZE],
                      uint8_t k_mac[SIGIL_KEY_SIZE]);

/* Derive keys for an explicit envelope format version (0x00 or 0x01).
   Unknown versions and invalid seeds return -1. */
int sigil_derive_keys_version(const uint8_t *seed, size_t len,
                              uint8_t version,
                              uint8_t k_enc[SIGIL_KEY_SIZE],
                              uint8_t k_mac[SIGIL_KEY_SIZE]);

/* Fill buf from the OS cryptographically secure random source. */
int sigil_random_bytes(uint8_t *buf, size_t n);

/* Generate len uniformly random seed characters (8..32). Returns 0 or -1. */
int sigil_random_seed(uint8_t out[SIGIL_SEED_MAX], size_t len);

typedef struct {
    uint8_t k_enc[SIGIL_KEY_SIZE];
    uint8_t k_mac[SIGIL_KEY_SIZE];
    uint8_t nonce[SIGIL_NONCE_SIZE];
    uint64_t counter;
    uint8_t ks_buf[32];
    size_t ks_pos;
    uint8_t mac_state[32];
    uint8_t mac_buf[32];
    size_t mac_len;
    uint64_t ct_len;
    int decrypting;
} sigil_stream;

void sigil_stream_init(sigil_stream *st,
                       const uint8_t k_enc[SIGIL_KEY_SIZE],
                       const uint8_t k_mac[SIGIL_KEY_SIZE],
                       const uint8_t nonce[SIGIL_NONCE_SIZE]);

/* Process n bytes. Returns 0 on success, -1 on counter exhaustion. */
int sigil_stream_encrypt(sigil_stream *st, const uint8_t *in, size_t n,
                         uint8_t *out);
int sigil_stream_decrypt(sigil_stream *st, const uint8_t *in, size_t n,
                         uint8_t *out);

/* Compute the 16-byte tag for the stream so far. */
void sigil_stream_tag(sigil_stream *st, uint8_t tag[SIGIL_TAG_SIZE]);

/* Constant-time comparison; returns 1 if equal, else 0. */
int sigil_tag_equal(const uint8_t a[SIGIL_TAG_SIZE],
                    const uint8_t b[SIGIL_TAG_SIZE]);

/* Best-effort wipe of memory holding key material. */
void sigil_wipe(void *p, size_t n);

#endif
