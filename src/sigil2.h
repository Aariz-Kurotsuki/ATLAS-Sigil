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
 * Optional sender authentication (recipient and multi-recipient modes).  Two trailers exist:
 *   legacy Ed25519-only (102 bytes):
 *     "ASG2" || version(1) || alg(1) || ed_pub(32) || ed_sig(64)
 *   hybrid Ed25519 + ML-DSA-65 (5363 bytes, written by default):
 *     "ASG2" || version(2) || alg(2) || ed_pub(32) || mldsa_pk(1952) ||
 *     ed_sig(64) || mldsa_sig(3309)
 * Both sign the same digest SHA-512(SG2_SIG_DOMAIN_ENVELOPE || envelope bytes
 * before trailer): Ed25519 directly, ML-DSA-65 with the domain-separation
 * context SG2_SIG_CTX_ENVELOPE.  Detached signatures use the distinct
 * SG2_SIG_DOMAIN_DETACHED prefix, so an Ed25519 signature from one context
 * cannot be replayed in the other.  Opening a signed envelope requires the
 * expected signer (the embedded keys are self-asserted): a 32-byte Ed25519 key
 * accepts legacy trailers, a full public identity is required for hybrid
 * trailers.  Output is fail-closed for every fd kind: plaintext is staged in
 * an unlinked temporary file and copied to out_fd only after the whole
 * envelope and signature verify; on failure out_fd is never written.
 *
 * This header does not touch the legacy v0/v0.1 format (engine.h). */
#ifndef SG_SIGIL2_H
#define SG_SIGIL2_H

#include <stddef.h>
#include <stdint.h>

#include "curve25519.h"
#include "mldsa.h"
#include "mlkem.h"

#define SG2_VERSION 0x02u
#define SG2_SUITE_XCHACHA_POLY1305 0x01u
#define SG2_MODE_SEED 0x01u
#define SG2_MODE_RECIPIENT 0x02u
#define SG2_MODE_MULTI 0x03u
#define SG2_FLAG_SIGNED 0x01u

#define SG2_CHUNK_SIZE (1024u * 1024u)
#define SG2_TAG_SIZE 16u
#define SG2_SALT_SIZE 16u

#define SG2_FIXED_HDR_SIZE 14u
#define SG2_SEED_HDR_SIZE (SG2_FIXED_HDR_SIZE + SG2_SALT_SIZE + 8u + 4u + 4u) /* 46 */
#define SG2_RECIPIENT_HDR_SIZE (SG2_FIXED_HDR_SIZE + 32u + SG_MLKEM768_CT_BYTES) /* 1134 */

/* Multi-recipient mode (mode 3), addresses up to SG2_MULTI_MAX_RECIPIENTS:
 *   fixed(14) || count LE32 ||
 *   count x [ epk(32) || mlkem_ct(1088) || wrapped_ck(32) || tag(16) ]
 * A random 32-byte content key CK encrypts the chunk stream; each entry wraps
 * CK with XChaCha20-Poly1305 under a key derived with HKDF-SHA512 from the
 * recipient's X25519 shared secret || ML-KEM shared secret.  The HKDF salt and
 * the AEAD AAD are the complete header with every wrapped_ck/tag field zeroed,
 * so all recipient slots (count, order and KEM material) are bound to every
 * wrapped key and to the stream.  The AEAD nonce is the last 24 bytes of the
 * 56-byte HKDF output (key || nonce).  Opening tries each slot in order and
 * accepts the first wrapped key that authenticates; wrong recipients fail
 * closed.  Optional signatures use the same trailers as recipient mode.
 * Header size = 18 + 1168 * count (max 18706 bytes for 16 recipients). */
#define SG2_MULTI_MAX_RECIPIENTS 16u
#define SG2_MULTI_PREFIX_SIZE (SG2_FIXED_HDR_SIZE + 4u) /* 18 */
#define SG2_MULTI_EPK_OFF 0u
#define SG2_MULTI_KEM_OFF 32u
#define SG2_MULTI_WRAP_OFF (SG2_MULTI_KEM_OFF + SG_MLKEM768_CT_BYTES) /* 1120 */
#define SG2_MULTI_WRAP_SIZE (32u + SG2_TAG_SIZE) /* 48 */
#define SG2_MULTI_ENTRY_SIZE (SG2_MULTI_WRAP_OFF + SG2_MULTI_WRAP_SIZE) /* 1168 */
#define SG2_MULTI_HDR_SIZE(n) (SG2_MULTI_PREFIX_SIZE + (size_t)(n) * SG2_MULTI_ENTRY_SIZE)
#define SG2_MULTI_HEADER_MAX SG2_MULTI_HDR_SIZE(SG2_MULTI_MAX_RECIPIENTS) /* 18706 */
#define SG2_MAX_HDR_SIZE SG2_MULTI_HEADER_MAX

#define SG2_SIG_MAGIC0 'A'
#define SG2_SIG_MAGIC1 'S'
#define SG2_SIG_MAGIC2 'G'
#define SG2_SIG_MAGIC3 '2'
#define SG2_SIG_TRAILER_V1_SIZE (4u + 1u + 1u + 32u + 64u) /* 102 */
#define SG2_SIG_TRAILER_SIZE (4u + 1u + 1u + 32u + SG_MLDSA65_PK_BYTES + 64u + \
                              SG_MLDSA65_SIG_BYTES) /* 5363 */
#define SG2_SIG_ALG_ED25519 0x01u
#define SG2_SIG_ALG_HYBRID 0x02u

/* Generic signature envelope offsets (shared by trailer and detached file). */
#define SG2_SIG_OFF_VERSION 4u
#define SG2_SIG_OFF_ALG 5u
#define SG2_SIG_OFF_ED_PUB 6u
#define SG2_SIG_OFF_V1_SIG (SG2_SIG_OFF_ED_PUB + 32u) /* 38, legacy Ed25519 sig */
#define SG2_SIG_OFF_PQ_PUB (SG2_SIG_OFF_ED_PUB + 32u) /* 38, hybrid ML-DSA-65 pk */
#define SG2_SIG_OFF_ED_SIG (SG2_SIG_OFF_PQ_PUB + SG_MLDSA65_PK_BYTES) /* 1990 */
#define SG2_SIG_OFF_PQ_SIG (SG2_SIG_OFF_ED_SIG + 64u) /* 2054 */

/* Usage-separated signature digests: both algorithms sign
 * digest = SHA-512(domain || data), where the domain differs between envelope
 * trailers and detached signature files so an Ed25519 signature made for one
 * context cannot be replayed in the other.  ML-DSA-65 additionally binds its
 * usage-specific context. */
#define SG2_SIG_DOMAIN_ENVELOPE "ATLAS-SIGIL-V2-SIGN-ENVELOPE"
#define SG2_SIG_DOMAIN_DETACHED "ATLAS-SIGIL-V2-SIGN-DETACHED"
#define SG2_SIG_CTX_DETACHED "ATLAS-SIGIL-V2-DETACHED"
#define SG2_SIG_CTX_ENVELOPE "ATLAS-SIGIL-V2-ENVELOPE"

/* Detached signature file written by the CLI and verified by "verify":
 *   legacy: "ASS1" || version(1) || alg(1 = Ed25519) || ed_pub(32) || ed_sig(64)
 *   hybrid: "ASS1" || version(2) || alg(2 = Ed25519 + ML-DSA-65) ||
 *           ed_pub(32) || mldsa_pk(1952) || ed_sig(64) || mldsa_sig(3309)
 * Both cover SHA-512(SG2_SIG_DOMAIN_DETACHED || message). */
#define SG2_DETACHED_SIG_MAGIC0 'A'
#define SG2_DETACHED_SIG_MAGIC1 'S'
#define SG2_DETACHED_SIG_MAGIC2 'S'
#define SG2_DETACHED_SIG_MAGIC3 '1'
#define SG2_DETACHED_SIG_V1_SIZE (4u + 1u + 1u + 32u + 64u) /* 102 */
#define SG2_DETACHED_SIG_SIZE (4u + 1u + 1u + 32u + SG_MLDSA65_PK_BYTES + 64u + \
                               SG_MLDSA65_SIG_BYTES) /* 5363 */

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

/* Recipient identity bundles (little-endian plain fields).
 * Version 1 (legacy): "ASK1"/"ASP1", version 1, Ed25519 + X25519 + ML-KEM-768.
 * Version 2 (current): "ASK2"/"ASP2", version 2, version 1 fields plus a
 * 32-byte ML-DSA-65 seed (secret) / 1952-byte ML-DSA-65 public key (public). */
#define SG2_ID_SECRET_V1_SIZE (4u + 1u + 32u + 32u + SG_MLKEM768_DK_BYTES) /* 2469 */
#define SG2_ID_PUBLIC_V1_SIZE (4u + 1u + 32u + 32u + SG_MLKEM768_EK_BYTES) /* 1253 */
#define SG2_ID_SECRET_SIZE (SG2_ID_SECRET_V1_SIZE + SG_MLDSA65_SEED_BYTES) /* 2501 */
#define SG2_ID_PUBLIC_SIZE (SG2_ID_PUBLIC_V1_SIZE + SG_MLDSA65_PK_BYTES) /* 3205 */
#define SG2_ID_RANDOM_SIZE (128u + SG_MLDSA65_SEED_BYTES) /* 160:
    ed seed(32) || x secret(32) || ML-KEM d(32) || ML-KEM z(32) || ML-DSA xi(32) */

/* Encrypted private key file (v0.7.0): a passphrase-wrapped ASK2 bundle.
 *   "ASKE" || version(1) || m_kib LE32 || t LE32 || p LE32 ||
 *   salt(16) || nonce(24) || ciphertext(2501) || tag(16)   = 2574 bytes
 * Argon2id(passphrase, salt, m/t/p) derives a 32-byte key; XChaCha20-Poly1305
 * seals the 2501-byte ASK2 bundle with AAD = the first 57 header bytes.  The
 * Argon2id bounds/defaults are the same as seed-mode envelopes; tampering with
 * any header byte (including parameters), wrong passphrase, truncation or
 * trailing data fails closed.  Plain ASK1/ASK2 files remain accepted. */
#define SG2_KEYFILE_MAGIC0 'A'
#define SG2_KEYFILE_MAGIC1 'S'
#define SG2_KEYFILE_MAGIC2 'K'
#define SG2_KEYFILE_MAGIC3 'E'
#define SG2_KEYFILE_VERSION 1u
#define SG2_KEYFILE_HDR_SIZE (4u + 1u + 4u + 4u + 4u + SG2_SALT_SIZE + 24u) /* 57 */
#define SG2_KEYFILE_RANDOM_SIZE (SG2_SALT_SIZE + 24u) /* 40: salt || nonce */
#define SG2_KEYFILE_SIZE (SG2_KEYFILE_HDR_SIZE + SG2_ID_SECRET_SIZE + SG2_TAG_SIZE) /* 2574 */

typedef struct {
    uint8_t ed_seed[32];                    /* Ed25519 signing seed */
    uint8_t x_secret[32];                   /* X25519 secret */
    uint8_t mlkem_dk[SG_MLKEM768_DK_BYTES]; /* ML-KEM-768 decapsulation key */
    uint8_t mldsa_seed[SG_MLDSA65_SEED_BYTES]; /* ML-DSA-65 keygen seed */
    int has_mldsa;                          /* 1 for version 2 identities */
} sg2_secret_id;

typedef struct {
    uint8_t ed_pub[32];                        /* Ed25519 public key */
    uint8_t x_pub[32];                         /* X25519 public key */
    uint8_t mlkem_ek[SG_MLKEM768_EK_BYTES];    /* ML-KEM-768 encapsulation key */
    uint8_t mldsa_pk[SG_MLDSA65_PK_BYTES];     /* ML-DSA-65 public key */
    int has_mldsa;                             /* 1 for version 2 identities */
} sg2_public_id;

typedef struct {
    int mode;                    /* SG2_MODE_SEED, SG2_MODE_RECIPIENT or SG2_MODE_MULTI */
    /* seed mode */
    const uint8_t *passphrase;
    size_t passphrase_len;
    uint32_t argon_m_kib;        /* seal only; open reads them from the header */
    uint32_t argon_t;
    uint32_t argon_p;
    /* recipient mode */
    const sg2_public_id *recipient;     /* seal */
    const sg2_secret_id *recipient_sk;  /* open (also used by multi mode) */
    /* multi-recipient mode (seal only; open still takes one recipient_sk) */
    const sg2_public_id *recipients;    /* array of recipient_count ids */
    size_t recipient_count;             /* 1..SG2_MULTI_MAX_RECIPIENTS */
    /* optional signatures (recipient and multi-recipient modes) */
    const uint8_t *sign_seed;           /* seal: 32-byte Ed25519 seed, or NULL */
    const uint8_t *sign_mldsa_seed;     /* seal: 32-byte ML-DSA-65 seed -> hybrid
                                           trailer; requires sign_seed.  NULL
                                           with sign_seed set = legacy Ed25519. */
    const uint8_t *sign_mldsa_rnd;      /* seal: optional 32-byte randomness for
                                           hedged ML-DSA-65 signing; requires
                                           sign_mldsa_seed.  NULL = deterministic
                                           (rnd = 0). */
    const uint8_t *expected_signer;     /* open: 32-byte Ed25519 pk, or NULL.
                                           Required for any signed envelope. */
    const sg2_public_id *expected_hybrid_signer; /* open: full expected public
                                           identity; required for hybrid
                                           trailers (must have has_mldsa=1). */
    int allow_legacy_signature;         /* open: accept a legacy Ed25519-only
                                           trailer even when an expected hybrid
                                           v2 identity is set (downgrade opt-in).
                                           Hybrid trailers remain accepted. */
} sg2_options;

/* Fill an options struct with mode = SG2_MODE_SEED and default Argon2 params. */
void sg2_options_init(sg2_options *opt);

/* Generate a version 2 identity (hybrid signatures + recipient keys).
 * random must be 160 CSPRNG bytes (ed25519 seed || x25519 secret ||
 * ML-KEM d || ML-KEM z || ML-DSA-65 seed xi).  Returns 0 or -1. */
int sg2_id_generate(sg2_secret_id *sec, sg2_public_id *pub,
                    const uint8_t random[SG2_ID_RANDOM_SIZE]);

/* Recompute the public identity from the secret identity. */
int sg2_id_public_from_secret(sg2_public_id *pub, const sg2_secret_id *sec);

/* Serialize/parse identity bundles.  Encoders write version 2
 * ("ASK2"/"ASP2") when has_mldsa is set, otherwise legacy version 1
 * ("ASK1"/"ASP1"); the returned size is the corresponding *_SIZE or *_V1_SIZE.
 * Decoders accept either version by exact length + magic/version match and
 * reject anything else.  Legacy decode zeroes the ML-DSA fields and sets
 * has_mldsa=0.  Returns 0 or -1 (decode), encoded length or 0 (encode). */
size_t sg2_secret_id_encode(uint8_t out[SG2_ID_SECRET_SIZE], const sg2_secret_id *sec);
int sg2_secret_id_decode(sg2_secret_id *sec, const uint8_t *in, size_t len);
size_t sg2_public_id_encode(uint8_t out[SG2_ID_PUBLIC_SIZE], const sg2_public_id *pub);
int sg2_public_id_decode(sg2_public_id *pub, const uint8_t *in, size_t len);

/* Encrypted private key files ("ASKE").  sg2_keyfile_is_encrypted returns 1
 * iff in/len look like an ASKE file (magic + exact length), 0 otherwise.
 * Wrap encodes a v2 secret identity (has_mldsa=1 only), derives the key with
 * Argon2id using the given parameters (bounds: SG2_ARGON_*; defaults are the
 * caller's choice, normally SG2_ARGON_*_DEFAULT) and seals it with
 * XChaCha20-Poly1305.  random must be SG2_KEYFILE_RANDOM_SIZE CSPRNG bytes
 * (salt || nonce).  Unwrap validates the header/bounds, derives the key with
 * the header's parameters and decrypts; on failure *sec is zeroed.  Passphrase
 * rules are SG2_PASSPHRASE_MIN..MAX (16-256 bytes).  Both return 0 or -1 with
 * error text via err_out when non-NULL. */
int sg2_keyfile_is_encrypted(const uint8_t *in, size_t len);
int sg2_keyfile_wrap(uint8_t out[SG2_KEYFILE_SIZE], const sg2_secret_id *sec,
                     const uint8_t *passphrase, size_t passphrase_len,
                     uint32_t argon_m_kib, uint32_t argon_t, uint32_t argon_p,
                     const uint8_t random[SG2_KEYFILE_RANDOM_SIZE],
                     char *err_out, size_t err_n);
int sg2_keyfile_unwrap(sg2_secret_id *sec, const uint8_t *in, size_t len,
                       const uint8_t *passphrase, size_t passphrase_len,
                       char *err_out, size_t err_n);

/* Streaming seal: read plaintext from in_fd until EOF, write one v2 envelope
 * to out_fd.  random must hold 16 bytes (seed mode: salt), 64 bytes
 * (recipient mode: ephemeral X25519 secret || ML-KEM encaps randomness), or
 * 32 + 64*recipient_count bytes (multi mode: content key followed by one
 * ephemeral X25519 secret + ML-KEM encaps randomness pair per recipient).
 * The caller supplies CSPRNG output so tests can be deterministic.  Returns 0
 * on success, -1 on failure (error text via err_out if non-NULL). */
int sg2_seal_fd(int in_fd, int out_fd, const sg2_options *opt,
                const uint8_t *random, size_t random_len,
                char *err_out, size_t err_n);

/* Streaming open: read one v2 envelope from in_fd until EOF, verify every
 * chunk and the optional signature, then write plaintext to out_fd.  The
 * output is fail-closed for every kind of fd: plaintext is staged in an
 * unlinked temporary file and copied to out_fd only after the entire envelope
 * (chunks, signature trailer and EOF) has verified, so on failure out_fd is
 * never written and existing file contents are preserved.  Callers that need
 * crash-atomic replacement should still stage in a temporary file and rename.
 * Returns 0 on success, -1 on failure (error text via err_out if non-NULL). */
int sg2_open_fd(int in_fd, int out_fd, const sg2_options *opt,
                char *err_out, size_t err_n);

#endif /* SG_SIGIL2_H */
