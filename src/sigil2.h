/* sigil2.h — ATLAS-Sigil v2 "Constellation" envelope (format 0x02).
 *
 * Layered strictly on the from-scratch primitives:
 *   - SHA-2/HMAC/HKDF (sha2.h), XChaCha20-Poly1305 (chacha.h)
 *   - Argon2id (argon2.h), X25519 + Ed25519 (curve25519.h), ML-KEM-768 (mlkem.h)
 *
 * Two key-establishment modes, both keyed with HKDF-SHA512 over the complete
 * header (AAD-bound):
 *   SEED      : Argon2id(passphrase, 16-byte salt, m/t/p) -> HKDF -> 32-byte key
 *   RECIPIENT : ephem X25519 + ML-KEM-768 encaps -> HKDF(ss_ec || ss_kem) -> key
 *
 * The plaintext is split into 1 MiB chunks, each sealed with XChaCha20-Poly1305
 * using a per-chunk nonce (fixed 16-byte prefix || final flag || 3 zero ||
 * LE32 counter) and AAD = header || LE64 chunk index || final flag.  The
 * ciphertext is framed as records: LE32 ct_len || ct || 16-byte tag, where
 * ct_len < SG2_CHUNK_SIZE marks the final record (so totals that are an exact
 * multiple of 1 MiB get an extra empty final record).  Any reordering,
 * truncation, extension or header edit fails closed.
 *
 * Optional sender authentication (recipient mode only): a 102-byte trailer
 *   "ASG2" || version(1) || alg(1=Ed25519) || signer_pub(32) || sig(64)
 * where sig is Ed25519 over SHA-512("ATLAS-SIGIL-V2-SIGN" || envelope bytes
 * before trailer).  Opening a signed envelope requires expected_signer (the
 * embedded public key is self-asserted and is not trusted on its own).  Nothing
 * is released until every chunk and the signature verifies.
 *
 * This header does not touch the legacy v0/v0.1 format (engine.h). */
#ifndef SG_SIGIL2_H
#define SG_SIGIL2_H

#include <stddef.h>
#include <stdint.h>

#include "curve25519.h"
#include "mlkem.h"

#define SG2_VERSION 0x02u
#define SG2_SUITE_XCHACHA_POLY1305 0x01u
#define SG2_MODE_SEED 0x01u
#define SG2_MODE_RECIPIENT 0x02u
#define SG2_FLAG_SIGNED 0x01u

#define SG2_CHUNK_SIZE (1024u * 1024u)
#define SG2_TAG_SIZE 16u
#define SG2_SALT_SIZE 16u

#define SG2_FIXED_HDR_SIZE 14u
#define SG2_SEED_HDR_SIZE (SG2_FIXED_HDR_SIZE + SG2_SALT_SIZE + 8u + 4u + 4u) /* 46 */
#define SG2_RECIPIENT_HDR_SIZE (SG2_FIXED_HDR_SIZE + 32u + SG_MLKEM768_CT_BYTES) /* 1134 */

#define SG2_SIG_MAGIC0 'A'
#define SG2_SIG_MAGIC1 'S'
#define SG2_SIG_MAGIC2 'G'
#define SG2_SIG_MAGIC3 '2'
#define SG2_SIG_TRAILER_SIZE (4u + 1u + 1u + 32u + 64u) /* 102 */
#define SG2_SIG_ALG_ED25519 0x01u

/* Signature domain prefix: Ed25519 signs SHA-512(SG2_SIG_DOMAIN || data). */
#define SG2_SIG_DOMAIN "ATLAS-SIGIL-V2-SIGN"

/* Detached signature file written by the CLI and verified by "verify":
 * "ASS1" || version(1) || alg(1 = Ed25519) || signer_pub(32) || sig(64).
 * sig is Ed25519 over SHA-512(SG2_SIG_DOMAIN || message). */
#define SG2_DETACHED_SIG_MAGIC0 'A'
#define SG2_DETACHED_SIG_MAGIC1 'S'
#define SG2_DETACHED_SIG_MAGIC2 'S'
#define SG2_DETACHED_SIG_MAGIC3 '1'
#define SG2_DETACHED_SIG_SIZE (4u + 1u + 1u + 32u + 64u) /* 102 */

/* Passphrase rules for NEW v2 envelopes (legacy 8-32 alphabet seeds untouched). */
#define SG2_PASSPHRASE_MIN 16u
#define SG2_PASSPHRASE_MAX 256u

/* Argon2id bounds accepted by seal and open.  Defaults: 64 MiB, t=3, p=1. */
#define SG2_ARGON_M_MIN_KIB 8192u
#define SG2_ARGON_M_MAX_KIB 262144u
#define SG2_ARGON_M_DEFAULT_KIB 65536u
#define SG2_ARGON_T_DEFAULT 3u
#define SG2_ARGON_T_MAX 64u
#define SG2_ARGON_P_DEFAULT 1u
#define SG2_ARGON_P_MAX 16u

/* Recipient identity bundle sizes (serialized, little-endian plain fields). */
#define SG2_ID_SECRET_SIZE (4u + 1u + 32u + 32u + SG_MLKEM768_DK_BYTES) /* 2469 */
#define SG2_ID_PUBLIC_SIZE (4u + 1u + 32u + 32u + SG_MLKEM768_EK_BYTES) /* 1253 */
#define SG2_ID_RANDOM_SIZE 128u /* ed seed(32) x secret(32) mlkem d(32) mlkem z(32) */

typedef struct {
    uint8_t ed_seed[32];                    /* Ed25519 signing seed */
    uint8_t x_secret[32];                   /* X25519 secret */
    uint8_t mlkem_dk[SG_MLKEM768_DK_BYTES]; /* ML-KEM-768 decapsulation key */
} sg2_secret_id;

typedef struct {
    uint8_t ed_pub[32];                        /* Ed25519 public key */
    uint8_t x_pub[32];                         /* X25519 public key */
    uint8_t mlkem_ek[SG_MLKEM768_EK_BYTES];    /* ML-KEM-768 encapsulation key */
} sg2_public_id;

typedef struct {
    int mode;                    /* SG2_MODE_SEED or SG2_MODE_RECIPIENT */
    /* seed mode */
    const uint8_t *passphrase;
    size_t passphrase_len;
    uint32_t argon_m_kib;        /* seal only; open reads them from the header */
    uint32_t argon_t;
    uint32_t argon_p;
    /* recipient mode */
    const sg2_public_id *recipient;     /* seal */
    const sg2_secret_id *recipient_sk;  /* open */
    /* optional signatures (recipient mode only) */
    const uint8_t *sign_seed;           /* seal: 32-byte Ed25519 seed, or NULL */
    const uint8_t *expected_signer;     /* open: 32-byte Ed25519 pk, or NULL */
} sg2_options;

/* Fill an options struct with mode = SG2_MODE_SEED and default Argon2 params. */
void sg2_options_init(sg2_options *opt);

/* Generate a recipient identity.  random must be 128 CSPRNG bytes
 * (ed25519 seed || x25519 secret || ML-KEM d || ML-KEM z).  Returns 0 or -1. */
int sg2_id_generate(sg2_secret_id *sec, sg2_public_id *pub,
                    const uint8_t random[SG2_ID_RANDOM_SIZE]);

/* Recompute the public identity from the secret identity. */
int sg2_id_public_from_secret(sg2_public_id *pub, const sg2_secret_id *sec);

/* Serialize/parse identity bundles ("ASK1"/"ASP1", version 1).  Decoders
 * require the exact length and reject wrong magic/version.  Returns 0 or -1. */
size_t sg2_secret_id_encode(uint8_t out[SG2_ID_SECRET_SIZE], const sg2_secret_id *sec);
int sg2_secret_id_decode(sg2_secret_id *sec, const uint8_t *in, size_t len);
size_t sg2_public_id_encode(uint8_t out[SG2_ID_PUBLIC_SIZE], const sg2_public_id *pub);
int sg2_public_id_decode(sg2_public_id *pub, const uint8_t *in, size_t len);

/* Streaming seal: read plaintext from in_fd until EOF, write one v2 envelope
 * to out_fd.  random must hold 16 bytes (seed mode: salt) or 64 bytes
 * (recipient mode: ephemeral X25519 secret || ML-KEM encaps randomness).
 * The caller supplies CSPRNG output so tests can be deterministic.  Returns 0
 * on success, -1 on failure (error text via err_out if non-NULL). */
int sg2_seal_fd(int in_fd, int out_fd, const sg2_options *opt,
                const uint8_t *random, size_t random_len,
                char *err_out, size_t err_n);

/* Streaming open: read one v2 envelope from in_fd until EOF, verify every
 * chunk and the optional signature, writing plaintext to out_fd.  Plaintext
 * already written to out_fd must be discarded by the caller if this returns
 * non-zero (the CLI uses an atomic temporary).  Returns 0 on success, -1 on
 * failure (error text via err_out if non-NULL). */
int sg2_open_fd(int in_fd, int out_fd, const sg2_options *opt,
                char *err_out, size_t err_n);

#endif /* SG_SIGIL2_H */
