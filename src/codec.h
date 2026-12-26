#ifndef SIGIL_CODEC_H
#define SIGIL_CODEC_H

#include <stdint.h>

#define SIGIL_ALPHA "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
#define SIGIL_ALPHA_LEN 62u

/* Encode one byte as two characters from the 62-character alphabet. */
void sigil_pair_encode(uint8_t b, char out[2]);

/* Alphabet position 0..61, or -1 if the character is not in the alphabet. */
int sigil_alpha_index(unsigned char c);

/* Decode two characters. Returns 0 on a valid pair, -1 on an invalid pair. */
int sigil_pair_decode(unsigned char a, unsigned char b, uint8_t *out);

#endif
