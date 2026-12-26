#ifndef SIGIL_MESSAGE_H
#define SIGIL_MESSAGE_H

#include <stddef.h>
#include <stdint.h>

/* Encrypt plain bytes into a NUL-terminated pair-encoded text string.
   Caller frees *out_text. Returns 0 or -1. */
int sigil_message_encrypt(const uint8_t *seed, size_t seed_len,
                          const uint8_t *plain, size_t plain_len,
                          char **out_text, size_t *out_len);

/* Decrypt pair-encoded text into plain bytes (NUL-terminated for convenience).
   Caller frees *out_plain. Returns 0 or -1. */
int sigil_message_decrypt(const uint8_t *seed, size_t seed_len,
                          const char *text, size_t text_len,
                          uint8_t **out_plain, size_t *out_len);

#endif
