/* chacha.h — ChaCha20, HChaCha20, Poly1305, ChaCha20-Poly1305 and
 * XChaCha20-Poly1305 (RFC 8439, draft-irtf-cfrg-xchacha-03).  C99. */
#ifndef SG_CHACHA_H
#define SG_CHACHA_H

#include <stddef.h>
#include <stdint.h>

#define SG_CHACHA_KEYBYTES 32u
#define SG_CHACHA_NONCEBYTES 12u
#define SG_XCHACHA_NONCEBYTES 24u
#define SG_POLY1305_KEYBYTES 32u
#define SG_POLY1305_TAGBYTES 16u

/* ChaCha20 block function: 64 bytes of keystream. */
void sg_chacha20_block(const uint8_t key[32], uint32_t counter,
                       const uint8_t nonce[12], uint8_t out[64]);

/* XOR len bytes of input with the ChaCha20 keystream starting at counter.
 * in and out may be the same pointer (in-place).  in/out may be NULL only
 * when len == 0.  Returns 0 on success, -1 if the 32-bit counter would wrap
 * before the data ends (never triggered below 256 GiB per call), -2 on bad
 * arguments. */
int sg_chacha20_xor(const uint8_t key[32], uint32_t counter,
                    const uint8_t nonce[12], const uint8_t *in, uint8_t *out,
                    size_t len);

/* HChaCha20: 32-byte subkey from key and a 16-byte nonce. */
void sg_hchacha20(const uint8_t key[32], const uint8_t nonce[16], uint8_t out[32]);

/* Poly1305 one-shot MAC (32-byte one-time key, msg may be NULL when len==0). */
void sg_poly1305(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t tag[16]);

/* Constant-time tag comparison.  Returns 0 when equal, -1 otherwise. */
int sg_poly1305_verify(const uint8_t key[32], const uint8_t *msg, size_t len,
                       const uint8_t tag[16]);

/* AEAD_CHACHA20_POLY1305 (RFC 8439 §2.8).
 * seal: ct must have room for ptlen bytes, tag is 16 bytes out.
 * open: verifies the tag before touching pt; on failure pt is left untouched
 *       and -1 is returned.  ct/pt may alias.  Returns 0 ok, -1 auth fail,
 *       -2 bad arguments. */
int sg_chacha20_poly1305_seal(const uint8_t key[32], const uint8_t nonce[12],
                              const uint8_t *aad, size_t aadlen,
                              const uint8_t *pt, size_t ptlen,
                              uint8_t *ct, uint8_t tag[16]);
int sg_chacha20_poly1305_open(const uint8_t key[32], const uint8_t nonce[12],
                              const uint8_t *aad, size_t aadlen,
                              const uint8_t *ct, size_t ctlen,
                              const uint8_t tag[16], uint8_t *pt);

/* AEAD_XCHACHA20_POLY1305 with 24-byte nonce (HChaCha20 subkey derivation). */
int sg_xchacha20_poly1305_seal(const uint8_t key[32], const uint8_t nonce[24],
                               const uint8_t *aad, size_t aadlen,
                               const uint8_t *pt, size_t ptlen,
                               uint8_t *ct, uint8_t tag[16]);
int sg_xchacha20_poly1305_open(const uint8_t key[32], const uint8_t nonce[24],
                               const uint8_t *aad, size_t aadlen,
                               const uint8_t *ct, size_t ctlen,
                               const uint8_t tag[16], uint8_t *pt);

#endif /* SG_CHACHA_H */
