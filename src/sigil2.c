/* sigil2.c — ATLAS-Sigil v2 "Constellation" envelope.  See sigil2.h for the
 * wire format and construction.  Strictly from-scratch primitives; POSIX
 * read/write only; no malloc beyond the fixed streaming buffers and the
 * Argon2id working memory (freed and wiped before returning). */
#define _POSIX_C_SOURCE 200809L
#include "sigil2.h"
#include "argon2.h"
#include "chacha.h"
#include "sha2.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SEED_OFF_SALT 14u
#define SEED_OFF_M 30u
#define SEED_OFF_T 38u
#define SEED_OFF_P 42u
#define RECIP_OFF_EPK 14u
#define RECIP_OFF_CTKEM 46u

static const char HKDF_INFO_SEED[] = "ATLAS-SIGIL-V2 seed";
static const char HKDF_INFO_RECIP[] = "ATLAS-SIGIL-V2 recipient";
static const char HKDF_INFO_MULTI[] = "ATLAS-SIGIL-V2 multi-wrap";
static const uint8_t CHUNK_NONCE_PREFIX[16] = {
    'A','T','L','A','S','-','V','2','-','C','H','U','N','K','!','!'
};

static void wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    if (!v) return;
    while (n--) *v++ = 0;
}

static void put_u32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t get_u32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put_u64le(uint8_t *p, uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static uint64_t get_u64le(const uint8_t *p) {
    uint64_t v = 0;
    int i;
    for (i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static void set_err(char *err, size_t n, const char *msg) {
    if (err && n) snprintf(err, n, "%s", msg);
}

static int write_full(int fd, const uint8_t *buf, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, buf, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) { errno = EIO; return -1; }
        buf += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

/* 0 = read exactly n bytes; 1 = clean EOF at byte 0; -1 = error or short. */
static int read_full(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return got == 0 ? 1 : -1;
        got += (size_t)r;
    }
    return 0;
}

/* 0 = EOF (nothing more), -1 = extra data or read error. */
static int expect_eof(int fd) {
    uint8_t b;
    for (;;) {
        ssize_t r = read(fd, &b, 1);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return 0;
        return -1;
    }
}

/* --- identity bundles ---------------------------------------------------- */

void sg2_options_init(sg2_options *opt) {
    if (!opt) return;
    memset(opt, 0, sizeof *opt);
    opt->mode = SG2_MODE_SEED;
    opt->argon_m_kib = SG2_ARGON_M_DEFAULT_KIB;
    opt->argon_t = SG2_ARGON_T_DEFAULT;
    opt->argon_p = SG2_ARGON_P_DEFAULT;
}

static int derive_mldsa_pk(uint8_t pk[SG_MLDSA65_PK_BYTES],
                            const uint8_t seed[SG_MLDSA65_SEED_BYTES]) {
    uint8_t sk[SG_MLDSA65_SK_BYTES];
    int r = sg_mldsa65_keygen(pk, sk, seed);
    wipe(sk, sizeof sk);
    return r;
}

int sg2_id_generate(sg2_secret_id *sec, sg2_public_id *pub,
                    const uint8_t random[SG2_ID_RANDOM_SIZE]) {
    const uint8_t *d, *z;
    uint8_t mldsa_sk[SG_MLDSA65_SK_BYTES];
    if (!sec || !pub || !random) return -1;
    memset(sec, 0, sizeof *sec);
    memset(pub, 0, sizeof *pub);
    d = random + 64;
    z = random + 96;
    memcpy(sec->ed_seed, random, 32);
    memcpy(sec->x_secret, random + 32, 32);
    memcpy(sec->mldsa_seed, random + 128, SG_MLDSA65_SEED_BYTES);
    if (sg_mlkem768_keygen(pub->mlkem_ek, sec->mlkem_dk, d, z) != 0) {
        wipe(sec, sizeof *sec);
        wipe(pub, sizeof *pub);
        return -1;
    }
    if (sg_mldsa65_keygen(pub->mldsa_pk, mldsa_sk, sec->mldsa_seed) != 0) {
        wipe(mldsa_sk, sizeof mldsa_sk);
        wipe(sec, sizeof *sec);
        wipe(pub, sizeof *pub);
        return -1;
    }
    wipe(mldsa_sk, sizeof mldsa_sk);
    sec->has_mldsa = 1;
    pub->has_mldsa = 1;
    sg_ed25519_public_key(pub->ed_pub, sec->ed_seed);
    sg_x25519_base(pub->x_pub, sec->x_secret);
    return 0;
}

int sg2_id_public_from_secret(sg2_public_id *pub, const sg2_secret_id *sec) {
    if (!pub || !sec) return -1;
    memset(pub, 0, sizeof *pub);
    sg_ed25519_public_key(pub->ed_pub, sec->ed_seed);
    sg_x25519_base(pub->x_pub, sec->x_secret);
    memcpy(pub->mlkem_ek, sec->mlkem_dk + 384u * 3u, SG_MLKEM768_EK_BYTES);
    if (sec->has_mldsa) {
        if (derive_mldsa_pk(pub->mldsa_pk, sec->mldsa_seed) != 0) {
            wipe(pub, sizeof *pub);
            return -1;
        }
        pub->has_mldsa = 1;
    }
    return 0;
}

size_t sg2_secret_id_encode(uint8_t out[SG2_ID_SECRET_SIZE],
                            const sg2_secret_id *sec) {
    if (!out || !sec) return 0;
    if (sec->has_mldsa == 1) {
        out[0] = 'A'; out[1] = 'S'; out[2] = 'K'; out[3] = '2';
        out[4] = 2u;
        memcpy(out + 5, sec->ed_seed, 32);
        memcpy(out + 37, sec->x_secret, 32);
        memcpy(out + 69, sec->mlkem_dk, SG_MLKEM768_DK_BYTES);
        memcpy(out + SG2_ID_SECRET_V1_SIZE, sec->mldsa_seed, SG_MLDSA65_SEED_BYTES);
        return SG2_ID_SECRET_SIZE;
    }
    if (sec->has_mldsa != 0) return 0;
    out[0] = 'A'; out[1] = 'S'; out[2] = 'K'; out[3] = '1';
    out[4] = 1u;
    memcpy(out + 5, sec->ed_seed, 32);
    memcpy(out + 37, sec->x_secret, 32);
    memcpy(out + 69, sec->mlkem_dk, SG_MLKEM768_DK_BYTES);
    return SG2_ID_SECRET_V1_SIZE;
}

int sg2_secret_id_decode(sg2_secret_id *sec, const uint8_t *in, size_t len) {
    if (!sec || !in) return -1;
    memset(sec, 0, sizeof *sec);
    if (len == SG2_ID_SECRET_V1_SIZE) {
        if (in[0] != 'A' || in[1] != 'S' || in[2] != 'K' || in[3] != '1' ||
            in[4] != 1u) return -1;
        memcpy(sec->ed_seed, in + 5, 32);
        memcpy(sec->x_secret, in + 37, 32);
        memcpy(sec->mlkem_dk, in + 69, SG_MLKEM768_DK_BYTES);
        return 0;
    }
    if (len == SG2_ID_SECRET_SIZE) {
        if (in[0] != 'A' || in[1] != 'S' || in[2] != 'K' || in[3] != '2' ||
            in[4] != 2u) return -1;
        memcpy(sec->ed_seed, in + 5, 32);
        memcpy(sec->x_secret, in + 37, 32);
        memcpy(sec->mlkem_dk, in + 69, SG_MLKEM768_DK_BYTES);
        memcpy(sec->mldsa_seed, in + SG2_ID_SECRET_V1_SIZE, SG_MLDSA65_SEED_BYTES);
        sec->has_mldsa = 1;
        return 0;
    }
    return -1;
}

size_t sg2_public_id_encode(uint8_t out[SG2_ID_PUBLIC_SIZE],
                            const sg2_public_id *pub) {
    if (!out || !pub) return 0;
    if (pub->has_mldsa == 1) {
        out[0] = 'A'; out[1] = 'S'; out[2] = 'P'; out[3] = '2';
        out[4] = 2u;
        memcpy(out + 5, pub->ed_pub, 32);
        memcpy(out + 37, pub->x_pub, 32);
        memcpy(out + 69, pub->mlkem_ek, SG_MLKEM768_EK_BYTES);
        memcpy(out + SG2_ID_PUBLIC_V1_SIZE, pub->mldsa_pk, SG_MLDSA65_PK_BYTES);
        return SG2_ID_PUBLIC_SIZE;
    }
    if (pub->has_mldsa != 0) return 0;
    out[0] = 'A'; out[1] = 'S'; out[2] = 'P'; out[3] = '1';
    out[4] = 1u;
    memcpy(out + 5, pub->ed_pub, 32);
    memcpy(out + 37, pub->x_pub, 32);
    memcpy(out + 69, pub->mlkem_ek, SG_MLKEM768_EK_BYTES);
    return SG2_ID_PUBLIC_V1_SIZE;
}

int sg2_public_id_decode(sg2_public_id *pub, const uint8_t *in, size_t len) {
    if (!pub || !in) return -1;
    memset(pub, 0, sizeof *pub);
    if (len == SG2_ID_PUBLIC_V1_SIZE) {
        if (in[0] != 'A' || in[1] != 'S' || in[2] != 'P' || in[3] != '1' ||
            in[4] != 1u) return -1;
        memcpy(pub->ed_pub, in + 5, 32);
        memcpy(pub->x_pub, in + 37, 32);
        memcpy(pub->mlkem_ek, in + 69, SG_MLKEM768_EK_BYTES);
        return 0;
    }
    if (len == SG2_ID_PUBLIC_SIZE) {
        if (in[0] != 'A' || in[1] != 'S' || in[2] != 'P' || in[3] != '2' ||
            in[4] != 2u) return -1;
        memcpy(pub->ed_pub, in + 5, 32);
        memcpy(pub->x_pub, in + 37, 32);
        memcpy(pub->mlkem_ek, in + 69, SG_MLKEM768_EK_BYTES);
        memcpy(pub->mldsa_pk, in + SG2_ID_PUBLIC_V1_SIZE, SG_MLDSA65_PK_BYTES);
        pub->has_mldsa = 1;
        return 0;
    }
    return -1;
}

/* --- shared helpers ------------------------------------------------------ */

static int valid_argon_params(uint64_t m_kib, uint32_t t, uint32_t p) {
    if (p < 1u || p > SG2_ARGON_P_MAX) return 0;
    if (t < 1u || t > SG2_ARGON_T_MAX) return 0;
    if (m_kib < SG2_ARGON_M_MIN_KIB || m_kib > SG2_ARGON_M_MAX_KIB) return 0;
    if (m_kib < 8u * (uint64_t)p) return 0;
    return 1;
}

/* --- multi-recipient content-key wrapping ------------------------------- */

/* Derive the per-recipient key-encryption key and AEAD nonce (56-byte HKDF
 * output: key || nonce) from the recipient's mixed KEM secrets and the header
 * with every wrapped_ck/tag field zeroed. */
static int multi_derive(uint8_t kek[32], uint8_t nonce[24],
                        const uint8_t *aad, size_t aadlen,
                        const uint8_t ss_ec[32], const uint8_t ss_kem[32]) {
    uint8_t ikm[64], okm[56];
    int r;
    memcpy(ikm, ss_ec, 32);
    memcpy(ikm + 32, ss_kem, 32);
    r = sg_hkdf_sha512(aad, aadlen, ikm, sizeof ikm,
                       HKDF_INFO_MULTI, sizeof(HKDF_INFO_MULTI) - 1u,
                       okm, sizeof okm);
    wipe(ikm, sizeof ikm);
    if (r != 0) { wipe(okm, sizeof okm); return -1; }
    memcpy(kek, okm, 32);
    memcpy(nonce, okm + 32, 24);
    wipe(okm, sizeof okm);
    return 0;
}

static int multi_wrap_ck(uint8_t wrap[SG2_MULTI_WRAP_SIZE], const uint8_t ck[32],
                         const uint8_t *aad, size_t aadlen,
                         const uint8_t ss_ec[32], const uint8_t ss_kem[32]) {
    uint8_t kek[32], nonce[24];
    int r;
    if (multi_derive(kek, nonce, aad, aadlen, ss_ec, ss_kem) != 0) return -1;
    r = sg_xchacha20_poly1305_seal(kek, nonce, aad, aadlen, ck, 32, wrap,
                                   wrap + 32);
    wipe(kek, sizeof kek);
    wipe(nonce, sizeof nonce);
    return r;
}

static int multi_unwrap_ck(uint8_t ck[32], const uint8_t wrap[SG2_MULTI_WRAP_SIZE],
                           const uint8_t *aad, size_t aadlen,
                           const uint8_t ss_ec[32], const uint8_t ss_kem[32]) {
    uint8_t kek[32], nonce[24];
    int r;
    if (multi_derive(kek, nonce, aad, aadlen, ss_ec, ss_kem) != 0) return -1;
    r = sg_xchacha20_poly1305_open(kek, nonce, aad, aadlen, wrap, 32, wrap + 32, ck);
    wipe(kek, sizeof kek);
    wipe(nonce, sizeof nonce);
    if (r != 0) { wipe(ck, 32); return -1; }
    return 0;
}

/* --- encrypted private key files ("ASKE") -------------------------------- */

#define KEY_OFF_VERSION 4u
#define KEY_OFF_M 5u
#define KEY_OFF_T 9u
#define KEY_OFF_P 13u
#define KEY_OFF_SALT 17u
#define KEY_OFF_NONCE 33u
#define KEY_OFF_CT SG2_KEYFILE_HDR_SIZE

int sg2_keyfile_is_encrypted(const uint8_t *in, size_t len) {
    if (!in || len != SG2_KEYFILE_SIZE) return 0;
    return in[0] == (uint8_t)SG2_KEYFILE_MAGIC0 &&
           in[1] == (uint8_t)SG2_KEYFILE_MAGIC1 &&
           in[2] == (uint8_t)SG2_KEYFILE_MAGIC2 &&
           in[3] == (uint8_t)SG2_KEYFILE_MAGIC3;
}

int sg2_keyfile_wrap(uint8_t out[SG2_KEYFILE_SIZE], const sg2_secret_id *sec,
                     const uint8_t *passphrase, size_t passphrase_len,
                     uint32_t argon_m_kib, uint32_t argon_t, uint32_t argon_p,
                     const uint8_t random[SG2_KEYFILE_RANDOM_SIZE],
                     char *err_out, size_t err_n) {
    uint8_t pt[SG2_ID_SECRET_SIZE], key[32];
    uint8_t *work = NULL;
    size_t work_bytes = 0, ptlen;
    int rc = -1;

    if (err_out && err_n) err_out[0] = '\0';
    if (!out || !sec || !passphrase || !random) {
        set_err(err_out, err_n, "invalid argument");
        goto done;
    }
    if (sec->has_mldsa != 1) {
        set_err(err_out, err_n, "only v2 identities can be encrypted");
        goto done;
    }
    if (passphrase_len < SG2_PASSPHRASE_MIN ||
        passphrase_len > SG2_PASSPHRASE_MAX) {
        set_err(err_out, err_n, "passphrase must be 16-256 bytes");
        goto done;
    }
    if (!valid_argon_params(argon_m_kib, argon_t, argon_p)) {
        set_err(err_out, err_n, "invalid Argon2id parameters");
        goto done;
    }
    ptlen = sg2_secret_id_encode(pt, sec);
    if (ptlen != SG2_ID_SECRET_SIZE) {
        set_err(err_out, err_n, "identity encode failed");
        goto done;
    }
    out[0] = (uint8_t)SG2_KEYFILE_MAGIC0;
    out[1] = (uint8_t)SG2_KEYFILE_MAGIC1;
    out[2] = (uint8_t)SG2_KEYFILE_MAGIC2;
    out[3] = (uint8_t)SG2_KEYFILE_MAGIC3;
    out[KEY_OFF_VERSION] = (uint8_t)SG2_KEYFILE_VERSION;
    put_u32le(out + KEY_OFF_M, argon_m_kib);
    put_u32le(out + KEY_OFF_T, argon_t);
    put_u32le(out + KEY_OFF_P, argon_p);
    memcpy(out + KEY_OFF_SALT, random, SG2_SALT_SIZE);
    memcpy(out + KEY_OFF_NONCE, random + SG2_SALT_SIZE, 24u);
    work_bytes = (size_t)argon_m_kib * 1024u;
    work = malloc(work_bytes);
    if (!work) {
        set_err(err_out, err_n, "out of memory for Argon2id");
        goto done;
    }
    if (sg_argon2id(key, sizeof key, passphrase, passphrase_len,
                    out + KEY_OFF_SALT, SG2_SALT_SIZE,
                    argon_t, argon_m_kib, argon_p, work, work_bytes) != 0) {
        set_err(err_out, err_n, "Argon2id failed");
        goto done;
    }
    wipe(work, work_bytes);
    free(work);
    work = NULL;
    if (sg_xchacha20_poly1305_seal(key, out + KEY_OFF_NONCE,
                                   out, KEY_OFF_CT,
                                   pt, ptlen,
                                   out + KEY_OFF_CT,
                                   out + KEY_OFF_CT + ptlen) != 0) {
        set_err(err_out, err_n, "key encryption failed");
        goto done;
    }
    rc = 0;
done:
    if (work) { wipe(work, work_bytes); free(work); }
    wipe(key, sizeof key);
    wipe(pt, sizeof pt);
    if (rc != 0 && out) memset(out, 0, SG2_KEYFILE_SIZE);
    return rc;
}

int sg2_keyfile_unwrap(sg2_secret_id *sec, const uint8_t *in, size_t len,
                       const uint8_t *passphrase, size_t passphrase_len,
                       char *err_out, size_t err_n) {
    uint8_t pt[SG2_ID_SECRET_SIZE], key[32];
    uint8_t *work = NULL;
    size_t work_bytes = 0;
    uint32_t m_kib, t_cost, p_cost;
    sg2_secret_id tmp;
    int rc = -1;

    if (err_out && err_n) err_out[0] = '\0';
    if (sec) memset(sec, 0, sizeof *sec);
    memset(&tmp, 0, sizeof tmp);
    if (!sec || !in || !passphrase) {
        set_err(err_out, err_n, "invalid argument");
        return -1;
    }
    if (!sg2_keyfile_is_encrypted(in, len)) {
        set_err(err_out, err_n, "not a valid encrypted key file");
        return -1;
    }
    if (in[KEY_OFF_VERSION] != (uint8_t)SG2_KEYFILE_VERSION) {
        set_err(err_out, err_n, "unsupported encrypted key file version");
        return -1;
    }
    m_kib = get_u32le(in + KEY_OFF_M);
    t_cost = get_u32le(in + KEY_OFF_T);
    p_cost = get_u32le(in + KEY_OFF_P);
    if (!valid_argon_params(m_kib, t_cost, p_cost)) {
        set_err(err_out, err_n, "invalid Argon2id parameters in key file");
        return -1;
    }
    if (passphrase_len < SG2_PASSPHRASE_MIN ||
        passphrase_len > SG2_PASSPHRASE_MAX) {
        set_err(err_out, err_n, "passphrase must be 16-256 bytes");
        return -1;
    }
    work_bytes = (size_t)m_kib * 1024u;
    work = malloc(work_bytes);
    if (!work) {
        set_err(err_out, err_n, "out of memory for Argon2id");
        return -1;
    }
    if (sg_argon2id(key, sizeof key, passphrase, passphrase_len,
                    in + KEY_OFF_SALT, SG2_SALT_SIZE,
                    t_cost, m_kib, p_cost, work, work_bytes) != 0) {
        set_err(err_out, err_n, "Argon2id failed");
        goto done;
    }
    wipe(work, work_bytes);
    free(work);
    work = NULL;
    if (sg_xchacha20_poly1305_open(key, in + KEY_OFF_NONCE,
                                   in, KEY_OFF_CT,
                                   in + KEY_OFF_CT, SG2_ID_SECRET_SIZE,
                                   in + KEY_OFF_CT + SG2_ID_SECRET_SIZE,
                                   pt) != 0) {
        set_err(err_out, err_n, "wrong passphrase or corrupted key file");
        goto done;
    }
    if (sg2_secret_id_decode(&tmp, pt, sizeof pt) != 0 || tmp.has_mldsa != 1) {
        set_err(err_out, err_n, "decrypted key file is not a v2 identity");
        goto done;
    }
    *sec = tmp;
    rc = 0;
done:
    if (work) { wipe(work, work_bytes); free(work); }
    wipe(key, sizeof key);
    wipe(pt, sizeof pt);
    wipe(&tmp, sizeof tmp);
    return rc;
}

static void make_fixed_header(uint8_t hdr[SG2_FIXED_HDR_SIZE], uint8_t mode,
                              uint8_t flags) {
    hdr[0] = 'A';
    hdr[1] = 'S';
    hdr[2] = (uint8_t)SG2_VERSION;
    hdr[3] = (uint8_t)SG2_SUITE_XCHACHA_POLY1305;
    hdr[4] = mode;
    hdr[5] = flags;
    put_u32le(hdr + 6, SG2_CHUNK_SIZE);
    put_u32le(hdr + 10, 0u);
}

static void make_chunk_nonce(uint8_t nonce[24], uint64_t idx, int final) {
    memset(nonce, 0, 24);
    memcpy(nonce, CHUNK_NONCE_PREFIX, 16);
    nonce[16] = final ? 1u : 0u;
    put_u32le(nonce + 20, (uint32_t)idx);
}

/* AAD = header || LE64(index) || final flag (max 1143 bytes). */
static size_t make_chunk_aad(uint8_t *aad, const uint8_t *hdr, size_t hdrlen,
                             uint64_t idx, int final) {
    memcpy(aad, hdr, hdrlen);
    put_u64le(aad + hdrlen, idx);
    aad[hdrlen + 8] = final ? 1u : 0u;
    return hdrlen + 9u;
}

typedef struct {
    int active;
    sg_sha512_ctx ctx;
} sig_hash;

static void sig_hash_begin(sig_hash *h, const uint8_t *hdr, size_t hdrlen) {
    sg_sha512_init(&h->ctx);
    sg_sha512_update(&h->ctx, SG2_SIG_DOMAIN, sizeof(SG2_SIG_DOMAIN) - 1u);
    sg_sha512_update(&h->ctx, hdr, hdrlen);
    h->active = 1;
}
static void sig_hash_update(sig_hash *h, const uint8_t *buf, size_t n) {
    if (h->active) sg_sha512_update(&h->ctx, buf, n);
}

/* Hybrid signature over the 64-byte domain-separated digest: Ed25519 signs
 * the digest directly; ML-DSA-65 signs it with the caller's usage context and
 * hedging randomness (rnd of 32 bytes; all-zero = deterministic).  Outputs the
 * ML-DSA-65 public key derived from the seed so the trailer can embed it.
 * Returns 0 or -1. */
static int sign_hybrid_digest(uint8_t ed_sig[64],
                              uint8_t pq_pub[SG_MLDSA65_PK_BYTES],
                              uint8_t pq_sig[SG_MLDSA65_SIG_BYTES],
                              const uint8_t ed_seed[32],
                              const uint8_t pq_seed[SG_MLDSA65_SEED_BYTES],
                              const uint8_t pq_rnd[SG_MLDSA65_RND_BYTES],
                              const uint8_t digest[64],
                              const char *ctx, size_t ctxlen) {
    uint8_t sk[SG_MLDSA65_SK_BYTES];
    int rc = -1;
    if (sg_mldsa65_keygen(pq_pub, sk, pq_seed) != 0) goto done;
    if (sg_mldsa65_sign(pq_sig, sk, digest, 64,
                        (const uint8_t *)ctx, ctxlen, pq_rnd) != 0) goto done;
    if (sg_ed25519_sign(ed_sig, digest, 64, ed_seed) != 0) goto done;
    rc = 0;
done:
    wipe(sk, sizeof sk);
    return rc;
}

/* Both signatures are always evaluated (no short-circuit).  Returns 1 only if
 * both verify. */
static int verify_hybrid_digest(const uint8_t ed_pub[32],
                                const uint8_t pq_pub[SG_MLDSA65_PK_BYTES],
                                const uint8_t ed_sig[64],
                                const uint8_t pq_sig[SG_MLDSA65_SIG_BYTES],
                                const uint8_t digest[64],
                                const char *ctx, size_t ctxlen) {
    int ve = sg_ed25519_verify(ed_sig, digest, 64, ed_pub);
    int vp = sg_mldsa65_verify(pq_pub, digest, 64, pq_sig,
                               (const uint8_t *)ctx, ctxlen);
    return (ve == 1 && vp == 1) ? 1 : 0;
}

/* --- seal ---------------------------------------------------------------- */

int sg2_seal_fd(int in_fd, int out_fd, const sg2_options *opt,
                const uint8_t *random, size_t random_len,
                char *err_out, size_t err_n) {
    uint8_t hdr[SG2_MAX_HDR_SIZE];
    uint8_t aad[SG2_MAX_HDR_SIZE + 9u];
    size_t hdrlen;
    uint8_t key[32], master[32], ikm[64], ss_ec[32], ss_kem[32];
    uint8_t eph[32], mlm[32];
    uint8_t *inbuf = NULL, *outbuf = NULL, *work = NULL;
    size_t work_bytes = 0;
    sig_hash sh;
    int rc = -1;
    uint64_t idx;
    uint8_t flags = 0;

    if (err_out && err_n) err_out[0] = '\0';
    if (!opt || !random) { set_err(err_out, err_n, "internal error: missing options"); return -1; }
    memset(&sh, 0, sizeof sh);
    memset(hdr, 0, sizeof hdr);
    memset(key, 0, sizeof key);
    memset(master, 0, sizeof master);
    memset(ikm, 0, sizeof ikm);
    memset(ss_ec, 0, sizeof ss_ec);
    memset(ss_kem, 0, sizeof ss_kem);
    memset(eph, 0, sizeof eph);
    memset(mlm, 0, sizeof mlm);

    if (opt->mode == SG2_MODE_SEED) {
        uint64_t m;
        if (opt->sign_seed || opt->sign_mldsa_seed || opt->sign_mldsa_rnd) {
            set_err(err_out, err_n, "signing requires recipient or multi-recipient mode");
            return -1;
        }
        if (!opt->passphrase ||
            opt->passphrase_len < SG2_PASSPHRASE_MIN ||
            opt->passphrase_len > SG2_PASSPHRASE_MAX) {
            set_err(err_out, err_n, "passphrase must be 16-256 bytes");
            return -1;
        }
        m = opt->argon_m_kib;
        if (!valid_argon_params(m, opt->argon_t, opt->argon_p)) {
            set_err(err_out, err_n, "invalid Argon2id parameters");
            return -1;
        }
        if (random_len < SG2_SALT_SIZE) { set_err(err_out, err_n, "internal error: random too short"); return -1; }
        make_fixed_header(hdr, SG2_MODE_SEED, 0);
        memcpy(hdr + SEED_OFF_SALT, random, SG2_SALT_SIZE);
        put_u64le(hdr + SEED_OFF_M, m);
        put_u32le(hdr + SEED_OFF_T, opt->argon_t);
        put_u32le(hdr + SEED_OFF_P, opt->argon_p);
        hdrlen = SG2_SEED_HDR_SIZE;
        work_bytes = (size_t)m * 1024u;
        work = malloc(work_bytes);
        if (!work) { set_err(err_out, err_n, "out of memory for Argon2id"); return -1; }
        if (sg_argon2id(master, sizeof master, opt->passphrase, opt->passphrase_len,
                        hdr + SEED_OFF_SALT, SG2_SALT_SIZE,
                        opt->argon_t, (uint32_t)m, opt->argon_p,
                        work, work_bytes) != 0) {
            set_err(err_out, err_n, "Argon2id failed (invalid parameters)");
            goto cleanup;
        }
        wipe(work, work_bytes);
        free(work); work = NULL;
        if (sg_hkdf_sha512(hdr, hdrlen, master, sizeof master,
                           HKDF_INFO_SEED, sizeof(HKDF_INFO_SEED) - 1u,
                           key, sizeof key) != 0) {
            set_err(err_out, err_n, "HKDF failed");
            goto cleanup;
        }
        wipe(master, sizeof master);
    } else if (opt->mode == SG2_MODE_RECIPIENT) {
        if (!opt->recipient) { set_err(err_out, err_n, "recipient public key required"); return -1; }
        if (random_len < 64u) { set_err(err_out, err_n, "internal error: random too short"); return -1; }
        if (opt->sign_mldsa_seed && !opt->sign_seed) {
            set_err(err_out, err_n, "hybrid signing requires both Ed25519 and ML-DSA-65 keys");
            return -1;
        }
        if (opt->sign_mldsa_rnd && !opt->sign_mldsa_seed) {
            set_err(err_out, err_n, "ML-DSA-65 signing randomness requires hybrid signing");
            return -1;
        }
        memcpy(eph, random, 32);
        memcpy(mlm, random + 32, 32);
        if (opt->sign_seed) flags |= SG2_FLAG_SIGNED;
        make_fixed_header(hdr, SG2_MODE_RECIPIENT, flags);
        sg_x25519_base(hdr + RECIP_OFF_EPK, eph);
        if (sg_mlkem768_encaps(hdr + RECIP_OFF_CTKEM, ss_kem,
                               opt->recipient->mlkem_ek, mlm) != 0) {
            set_err(err_out, err_n, "recipient ML-KEM key rejected");
            goto cleanup;
        }
        if (sg_x25519_shared(ss_ec, eph, opt->recipient->x_pub) != 0) {
            set_err(err_out, err_n, "recipient X25519 key rejected");
            goto cleanup;
        }
        hdrlen = SG2_RECIPIENT_HDR_SIZE;
        memcpy(ikm, ss_ec, 32);
        memcpy(ikm + 32, ss_kem, 32);
        if (sg_hkdf_sha512(hdr, hdrlen, ikm, sizeof ikm,
                           HKDF_INFO_RECIP, sizeof(HKDF_INFO_RECIP) - 1u,
                           key, sizeof key) != 0) {
            set_err(err_out, err_n, "HKDF failed");
            goto cleanup;
        }
        wipe(eph, sizeof eph);
        wipe(mlm, sizeof mlm);
        wipe(ss_ec, sizeof ss_ec);
        wipe(ss_kem, sizeof ss_kem);
        wipe(ikm, sizeof ikm);
    } else if (opt->mode == SG2_MODE_MULTI) {
        size_t n = opt->recipient_count, i;
        if (!opt->recipients || n < 1u || n > SG2_MULTI_MAX_RECIPIENTS) {
            set_err(err_out, err_n, "multi-recipient mode requires 1-16 recipient public keys");
            return -1;
        }
        if (random_len < 32u + 64u * n) {
            set_err(err_out, err_n, "internal error: random too short");
            return -1;
        }
        if (opt->sign_mldsa_seed && !opt->sign_seed) {
            set_err(err_out, err_n, "hybrid signing requires both Ed25519 and ML-DSA-65 keys");
            return -1;
        }
        if (opt->sign_mldsa_rnd && !opt->sign_mldsa_seed) {
            set_err(err_out, err_n, "ML-DSA-65 signing randomness requires hybrid signing");
            return -1;
        }
        if (opt->sign_seed) flags |= SG2_FLAG_SIGNED;
        make_fixed_header(hdr, SG2_MODE_MULTI, flags);
        put_u32le(hdr + SG2_FIXED_HDR_SIZE, (uint32_t)n);
        hdrlen = SG2_MULTI_HDR_SIZE(n);
        /* Stage every ephemeral public key and ML-KEM ciphertext first so the
         * wrapped-key AAD (all wrapped_ck/tag fields zeroed) is complete. */
        for (i = 0; i < n; i++) {
            const sg2_public_id *r = &opt->recipients[i];
            size_t base = SG2_MULTI_PREFIX_SIZE + i * SG2_MULTI_ENTRY_SIZE;
            const uint8_t *ri = random + 32u + 64u * i;
            memcpy(eph, ri, 32);
            memcpy(mlm, ri + 32, 32);
            sg_x25519_base(hdr + base + SG2_MULTI_EPK_OFF, eph);
            if (sg_mlkem768_encaps(hdr + base + SG2_MULTI_KEM_OFF, ss_kem,
                                   r->mlkem_ek, mlm) != 0) {
                set_err(err_out, err_n, "recipient ML-KEM key rejected");
                goto cleanup;
            }
            wipe(ss_kem, sizeof ss_kem);
            if (sg_x25519_shared(ss_ec, eph, r->x_pub) != 0) {
                set_err(err_out, err_n, "recipient X25519 key rejected");
                goto cleanup;
            }
            wipe(ss_ec, sizeof ss_ec);
        }
        wipe(eph, sizeof eph);
        wipe(mlm, sizeof mlm);
        memcpy(aad, hdr, hdrlen); /* wrapped_ck/tag fields are still zero */
        memcpy(key, random, 32);  /* random content key for the chunk stream */
        for (i = 0; i < n; i++) {
            const sg2_public_id *r = &opt->recipients[i];
            size_t base = SG2_MULTI_PREFIX_SIZE + i * SG2_MULTI_ENTRY_SIZE;
            const uint8_t *ri = random + 32u + 64u * i;
            memcpy(eph, ri, 32);
            memcpy(mlm, ri + 32, 32);
            if (sg_mlkem768_encaps(hdr + base + SG2_MULTI_KEM_OFF, ss_kem,
                                   r->mlkem_ek, mlm) != 0 ||
                sg_x25519_shared(ss_ec, eph, r->x_pub) != 0) {
                set_err(err_out, err_n, "recipient public key rejected");
                goto cleanup;
            }
            if (multi_wrap_ck(hdr + base + SG2_MULTI_WRAP_OFF, key, aad, hdrlen,
                              ss_ec, ss_kem) != 0) {
                set_err(err_out, err_n, "content key wrap failed");
                goto cleanup;
            }
            wipe(ss_ec, sizeof ss_ec);
            wipe(ss_kem, sizeof ss_kem);
        }
        wipe(eph, sizeof eph);
        wipe(mlm, sizeof mlm);
    } else {
        set_err(err_out, err_n, "invalid mode");
        return -1;
    }

    inbuf = malloc(SG2_CHUNK_SIZE);
    outbuf = malloc(SG2_CHUNK_SIZE);
    if (!inbuf || !outbuf) {
        set_err(err_out, err_n, "out of memory for chunk buffers");
        goto cleanup;
    }
    if (flags & SG2_FLAG_SIGNED) sig_hash_begin(&sh, hdr, hdrlen);
    if (write_full(out_fd, hdr, hdrlen) != 0) {
        set_err(err_out, err_n, "write failed");
        goto cleanup;
    }

    for (idx = 0;; idx++) {
        size_t have = 0;
        int final;
        uint8_t tag[SG2_TAG_SIZE], nonce[24];
        uint8_t reclen[4];
        size_t aadlen;

        if (idx > 0xffffffffULL) {
            set_err(err_out, err_n, "input too large for v2 envelope");
            goto cleanup;
        }
        while (have < SG2_CHUNK_SIZE) {
            ssize_t r = read(in_fd, inbuf + have, SG2_CHUNK_SIZE - have);
            if (r < 0) {
                if (errno == EINTR) continue;
                set_err(err_out, err_n, "input read failed");
                goto cleanup;
            }
            if (r == 0) break;
            have += (size_t)r;
        }
        final = (have < SG2_CHUNK_SIZE);
        make_chunk_nonce(nonce, idx, final);
        aadlen = make_chunk_aad(aad, hdr, hdrlen, idx, final);
        if (sg_xchacha20_poly1305_seal(key, nonce, aad, aadlen,
                                       inbuf, have, outbuf, tag) != 0) {
            set_err(err_out, err_n, "chunk seal failed");
            goto cleanup;
        }
        put_u32le(reclen, (uint32_t)have);
        if (write_full(out_fd, reclen, 4) != 0 ||
            write_full(out_fd, outbuf, have) != 0 ||
            write_full(out_fd, tag, SG2_TAG_SIZE) != 0) {
            set_err(err_out, err_n, "write failed");
            goto cleanup;
        }
        sig_hash_update(&sh, reclen, 4);
        sig_hash_update(&sh, outbuf, have);
        sig_hash_update(&sh, tag, SG2_TAG_SIZE);
        wipe(outbuf, have);
        if (final) break;
    }

    if (flags & SG2_FLAG_SIGNED) {
        uint8_t digest[64], trailer[SG2_SIG_TRAILER_SIZE];
        size_t trailer_len;
        sg_sha512_final(&sh.ctx, digest);
        sh.active = 0;
        trailer[0] = (uint8_t)SG2_SIG_MAGIC0;
        trailer[1] = (uint8_t)SG2_SIG_MAGIC1;
        trailer[2] = (uint8_t)SG2_SIG_MAGIC2;
        trailer[3] = (uint8_t)SG2_SIG_MAGIC3;
        if (opt->sign_mldsa_seed) {
            uint8_t ed_sig[64], pq_sig[SG_MLDSA65_SIG_BYTES];
            uint8_t pq_pub[SG_MLDSA65_PK_BYTES];
            uint8_t zero_rnd[SG_MLDSA65_RND_BYTES] = {0};
            const uint8_t *pq_rnd = opt->sign_mldsa_rnd ? opt->sign_mldsa_rnd : zero_rnd;
            sg_ed25519_public_key(trailer + SG2_SIG_OFF_ED_PUB, opt->sign_seed);
            if (sign_hybrid_digest(ed_sig, pq_pub, pq_sig, opt->sign_seed,
                                   opt->sign_mldsa_seed, pq_rnd, digest,
                                   SG2_SIG_CTX_ENVELOPE,
                                   sizeof(SG2_SIG_CTX_ENVELOPE) - 1u) != 0) {
                set_err(err_out, err_n, "signing failed");
                goto cleanup;
            }
            trailer[SG2_SIG_OFF_VERSION] = 2u;
            trailer[SG2_SIG_OFF_ALG] = (uint8_t)SG2_SIG_ALG_HYBRID;
            memcpy(trailer + SG2_SIG_OFF_PQ_PUB, pq_pub, SG_MLDSA65_PK_BYTES);
            memcpy(trailer + SG2_SIG_OFF_ED_SIG, ed_sig, 64);
            memcpy(trailer + SG2_SIG_OFF_PQ_SIG, pq_sig, SG_MLDSA65_SIG_BYTES);
            trailer_len = SG2_SIG_TRAILER_SIZE;
            wipe(ed_sig, sizeof ed_sig);
            wipe(pq_sig, sizeof pq_sig);
        } else {
            uint8_t sig[64], pub[32];
            sg_ed25519_public_key(pub, opt->sign_seed);
            if (sg_ed25519_sign(sig, digest, sizeof digest, opt->sign_seed) != 0) {
                set_err(err_out, err_n, "signing failed");
                goto cleanup;
            }
            trailer[SG2_SIG_OFF_VERSION] = 1u;
            trailer[SG2_SIG_OFF_ALG] = (uint8_t)SG2_SIG_ALG_ED25519;
            memcpy(trailer + SG2_SIG_OFF_ED_PUB, pub, 32);
            memcpy(trailer + SG2_SIG_OFF_V1_SIG, sig, 64);
            trailer_len = SG2_SIG_TRAILER_V1_SIZE;
            wipe(sig, sizeof sig);
        }
        if (write_full(out_fd, trailer, trailer_len) != 0) {
            set_err(err_out, err_n, "write failed");
            goto cleanup;
        }
        wipe(digest, sizeof digest);
    }
    rc = 0;

cleanup:
    if (work) { wipe(work, work_bytes); free(work); }
    if (inbuf) { wipe(inbuf, SG2_CHUNK_SIZE); free(inbuf); }
    if (outbuf) { wipe(outbuf, SG2_CHUNK_SIZE); free(outbuf); }
    wipe(key, sizeof key);
    wipe(master, sizeof master);
    wipe(ikm, sizeof ikm);
    wipe(ss_ec, sizeof ss_ec);
    wipe(ss_kem, sizeof ss_kem);
    wipe(eph, sizeof eph);
    wipe(mlm, sizeof mlm);
    wipe(&sh, sizeof sh);
    return rc;
}

/* --- open ---------------------------------------------------------------- */

int sg2_open_fd(int in_fd, int out_fd, const sg2_options *opt,
                char *err_out, size_t err_n) {
    uint8_t hdr[SG2_MAX_HDR_SIZE];
    uint8_t aad[SG2_MAX_HDR_SIZE + 9u];
    uint8_t fixed[SG2_FIXED_HDR_SIZE];
    size_t hdrlen;
    uint8_t key[32], master[32], ikm[64], ss_ec[32], ss_kem[32];
    uint8_t *inbuf = NULL, *outbuf = NULL, *work = NULL;
    size_t work_bytes = 0;
    sig_hash sh;
    uint8_t flags, mode;
    int rc = -1, signed_env = 0;
    uint64_t idx;
    uint8_t rec[4], tag[SG2_TAG_SIZE];
    FILE *stage = NULL;
    int write_fd = out_fd, rollback_out = 0, wrote_any = 0;
    off_t start_off = 0;

    if (err_out && err_n) err_out[0] = '\0';
    if (!opt) { set_err(err_out, err_n, "internal error: missing options"); return -1; }
    memset(&sh, 0, sizeof sh);
    memset(hdr, 0, sizeof hdr);
    memset(key, 0, sizeof key);
    memset(master, 0, sizeof master);
    memset(ikm, 0, sizeof ikm);
    memset(ss_ec, 0, sizeof ss_ec);
    memset(ss_kem, 0, sizeof ss_kem);

    {
        int r = read_full(in_fd, fixed, sizeof fixed);
        if (r == 1) { set_err(err_out, err_n, "empty input (not a v2 envelope)"); return -1; }
        if (r != 0) { set_err(err_out, err_n, "truncated v2 header"); return -1; }
    }
    if (fixed[0] != 'A' || fixed[1] != 'S') {
        set_err(err_out, err_n, "not a v2 envelope (bad magic; legacy text? use decrypt)");
        return -1;
    }
    if (fixed[2] != (uint8_t)SG2_VERSION) {
        set_err(err_out, err_n, "unsupported envelope version (legacy v0/v0.1? use decrypt)");
        return -1;
    }
    if (fixed[3] != (uint8_t)SG2_SUITE_XCHACHA_POLY1305) {
        set_err(err_out, err_n, "unsupported v2 suite");
        return -1;
    }
    mode = fixed[4];
    flags = fixed[5];
    if (mode != SG2_MODE_SEED && mode != SG2_MODE_RECIPIENT &&
        mode != SG2_MODE_MULTI) {
        set_err(err_out, err_n, "unsupported v2 mode");
        return -1;
    }
    if ((flags & (uint8_t)~SG2_FLAG_SIGNED) != 0u) {
        set_err(err_out, err_n, "unsupported v2 flags");
        return -1;
    }
    if (get_u32le(fixed + 6) != SG2_CHUNK_SIZE || get_u32le(fixed + 10) != 0u) {
        set_err(err_out, err_n, "invalid v2 header (chunk size/reserved)");
        return -1;
    }
    signed_env = (flags & SG2_FLAG_SIGNED) != 0u;
    if (signed_env && mode == SG2_MODE_SEED) {
        set_err(err_out, err_n, "signed flag invalid in seed mode");
        return -1;
    }
    if (signed_env && !opt->expected_signer && !opt->expected_hybrid_signer) {
        set_err(err_out, err_n, "signed envelope requires the signer public key");
        return -1;
    }
    if (signed_env && opt->expected_signer && opt->expected_hybrid_signer &&
        sg_ct_equal(opt->expected_signer, opt->expected_hybrid_signer->ed_pub, 32) != 0) {
        set_err(err_out, err_n, "inconsistent expected signer identities");
        return -1;
    }
    if (opt->expected_hybrid_signer && !opt->expected_hybrid_signer->has_mldsa) {
        set_err(err_out, err_n, "expected hybrid signer identity has no ML-DSA-65 key");
        return -1;
    }
    memcpy(hdr, fixed, sizeof fixed);

    if (mode == SG2_MODE_SEED) {
        uint64_t m;
        uint32_t t, p;
        hdrlen = SG2_SEED_HDR_SIZE;
        if (read_full(in_fd, hdr + sizeof fixed, hdrlen - sizeof fixed) != 0) {
            set_err(err_out, err_n, "truncated v2 header");
            return -1;
        }
        m = get_u64le(hdr + SEED_OFF_M);
        t = get_u32le(hdr + SEED_OFF_T);
        p = get_u32le(hdr + SEED_OFF_P);
        if (!valid_argon_params(m, t, p)) {
            set_err(err_out, err_n, "invalid Argon2id parameters in header");
            return -1;
        }
        if (!opt->passphrase ||
            opt->passphrase_len < SG2_PASSPHRASE_MIN ||
            opt->passphrase_len > SG2_PASSPHRASE_MAX) {
            set_err(err_out, err_n, "passphrase must be 16-256 bytes");
            return -1;
        }
        work_bytes = (size_t)m * 1024u;
        work = malloc(work_bytes);
        if (!work) { set_err(err_out, err_n, "out of memory for Argon2id"); return -1; }
        if (sg_argon2id(master, sizeof master, opt->passphrase, opt->passphrase_len,
                        hdr + SEED_OFF_SALT, SG2_SALT_SIZE,
                        t, (uint32_t)m, p, work, work_bytes) != 0) {
            set_err(err_out, err_n, "Argon2id failed");
            goto cleanup;
        }
        wipe(work, work_bytes);
        free(work); work = NULL;
        if (sg_hkdf_sha512(hdr, hdrlen, master, sizeof master,
                           HKDF_INFO_SEED, sizeof(HKDF_INFO_SEED) - 1u,
                           key, sizeof key) != 0) {
            set_err(err_out, err_n, "HKDF failed");
            goto cleanup;
        }
        wipe(master, sizeof master);
    } else if (mode == SG2_MODE_RECIPIENT) {
        hdrlen = SG2_RECIPIENT_HDR_SIZE;
        if (read_full(in_fd, hdr + sizeof fixed, hdrlen - sizeof fixed) != 0) {
            set_err(err_out, err_n, "truncated v2 header");
            return -1;
        }
        if (!opt->recipient_sk) {
            set_err(err_out, err_n, "recipient private key required to open this envelope");
            return -1;
        }
        if (sg_x25519_shared(ss_ec, opt->recipient_sk->x_secret, hdr + RECIP_OFF_EPK) != 0) {
            set_err(err_out, err_n, "invalid ephemeral X25519 key in envelope");
            goto cleanup;
        }
        if (sg_mlkem768_decaps(ss_kem, hdr + RECIP_OFF_CTKEM, opt->recipient_sk->mlkem_dk) != 0) {
            set_err(err_out, err_n, "ML-KEM decapsulation failed");
            goto cleanup;
        }
        memcpy(ikm, ss_ec, 32);
        memcpy(ikm + 32, ss_kem, 32);
        if (sg_hkdf_sha512(hdr, hdrlen, ikm, sizeof ikm,
                           HKDF_INFO_RECIP, sizeof(HKDF_INFO_RECIP) - 1u,
                           key, sizeof key) != 0) {
            set_err(err_out, err_n, "HKDF failed");
            goto cleanup;
        }
        wipe(ss_ec, sizeof ss_ec);
        wipe(ss_kem, sizeof ss_kem);
        wipe(ikm, sizeof ikm);
    } else {
        uint32_t count;
        size_t i;
        int found = 0;
        if (read_full(in_fd, hdr + sizeof fixed, 4u) != 0) {
            set_err(err_out, err_n, "truncated v2 header");
            return -1;
        }
        count = get_u32le(hdr + sizeof fixed);
        if (count < 1u || count > SG2_MULTI_MAX_RECIPIENTS) {
            set_err(err_out, err_n, "invalid multi-recipient count in header");
            return -1;
        }
        hdrlen = SG2_MULTI_HDR_SIZE((size_t)count);
        if (read_full(in_fd, hdr + SG2_MULTI_PREFIX_SIZE,
                      hdrlen - SG2_MULTI_PREFIX_SIZE) != 0) {
            set_err(err_out, err_n, "truncated v2 header");
            return -1;
        }
        if (!opt->recipient_sk) {
            set_err(err_out, err_n, "recipient private key required to open this envelope");
            return -1;
        }
        /* Wrapped-key AAD: header with every wrapped_ck/tag field zeroed. */
        memcpy(aad, hdr, hdrlen);
        for (i = 0; i < (size_t)count; i++) {
            size_t base = SG2_MULTI_PREFIX_SIZE + i * SG2_MULTI_ENTRY_SIZE;
            memset(aad + base + SG2_MULTI_WRAP_OFF, 0, SG2_MULTI_WRAP_SIZE);
        }
        for (i = 0; i < (size_t)count; i++) {
            size_t base = SG2_MULTI_PREFIX_SIZE + i * SG2_MULTI_ENTRY_SIZE;
            uint8_t ck[32];
            memset(ck, 0, sizeof ck);
            if (sg_x25519_shared(ss_ec, opt->recipient_sk->x_secret,
                                 hdr + base + SG2_MULTI_EPK_OFF) == 0 &&
                sg_mlkem768_decaps(ss_kem, hdr + base + SG2_MULTI_KEM_OFF,
                                   opt->recipient_sk->mlkem_dk) == 0 &&
                multi_unwrap_ck(ck, hdr + base + SG2_MULTI_WRAP_OFF,
                                aad, hdrlen, ss_ec, ss_kem) == 0) {
                memcpy(key, ck, sizeof ck);
                found = 1;
                wipe(ck, sizeof ck);
                wipe(ss_ec, sizeof ss_ec);
                wipe(ss_kem, sizeof ss_kem);
                break;
            }
            wipe(ck, sizeof ck);
            wipe(ss_ec, sizeof ss_ec);
            wipe(ss_kem, sizeof ss_kem);
        }
        if (!found) {
            set_err(err_out, err_n,
                    "recipient private key does not match this envelope");
            return -1;
        }
    }

    if ((opt->expected_signer || opt->expected_hybrid_signer) && !signed_env) {
        set_err(err_out, err_n, "signature required but envelope is not signed");
        goto cleanup;
    }
    if (signed_env) sig_hash_begin(&sh, hdr, hdrlen);

    /* Fail closed on output: a regular seekable file is rolled back to its
     * starting offset on failure; pipes and other non-seekable outputs receive
     * plaintext through an unlinked staging file only after the whole
     * envelope (chunks, signature trailer and EOF) has been verified. */
    {
        struct stat outst;
        int fl = fcntl(out_fd, F_GETFL);
        if (fstat(out_fd, &outst) == 0 && S_ISREG(outst.st_mode) &&
            fl >= 0 && !(fl & O_APPEND)) {
            off_t off = lseek(out_fd, 0, SEEK_CUR);
            if (off >= 0) { start_off = off; rollback_out = 1; }
        }
        if (!rollback_out) {
            stage = tmpfile();
            if (!stage || (write_fd = fileno(stage)) < 0) {
                set_err(err_out, err_n, "cannot create temporary output staging file");
                goto cleanup;
            }
        }
    }

    inbuf = malloc(SG2_CHUNK_SIZE);
    outbuf = malloc(SG2_CHUNK_SIZE);
    if (!inbuf || !outbuf) {
        set_err(err_out, err_n, "out of memory for chunk buffers");
        goto cleanup;
    }

    for (idx = 0;; idx++) {
        uint32_t ct_len;
        int final;
        uint8_t nonce[24];
        size_t aadlen;

        if (idx > 0xffffffffULL) {
            set_err(err_out, err_n, "too many chunks");
            goto cleanup;
        }
        {
            int r = read_full(in_fd, rec, sizeof rec);
            if (r == 1) { set_err(err_out, err_n, "truncated envelope (missing chunk)"); goto cleanup; }
            if (r != 0) { set_err(err_out, err_n, "truncated chunk length"); goto cleanup; }
        }
        sig_hash_update(&sh, rec, sizeof rec);
        ct_len = get_u32le(rec);
        if (ct_len > SG2_CHUNK_SIZE) {
            set_err(err_out, err_n, "invalid chunk length");
            goto cleanup;
        }
        final = ct_len < SG2_CHUNK_SIZE;
        if (ct_len > 0 && read_full(in_fd, inbuf, ct_len) != 0) {
            set_err(err_out, err_n, "truncated chunk ciphertext");
            goto cleanup;
        }
        if (read_full(in_fd, tag, sizeof tag) != 0) {
            set_err(err_out, err_n, "truncated chunk tag");
            goto cleanup;
        }
        sig_hash_update(&sh, inbuf, ct_len);
        sig_hash_update(&sh, tag, sizeof tag);
        make_chunk_nonce(nonce, idx, final);
        aadlen = make_chunk_aad(aad, hdr, hdrlen, idx, final);
        if (sg_xchacha20_poly1305_open(key, nonce, aad, aadlen,
                                       inbuf, ct_len, tag, outbuf) != 0) {
            set_err(err_out, err_n, "authentication failed (wrong key, corrupted or truncated envelope)");
            goto cleanup;
        }
        if (ct_len > 0) {
            wrote_any = 1;
            if (write_full(write_fd, outbuf, ct_len) != 0) {
                set_err(err_out, err_n, "output write failed");
                goto cleanup;
            }
        }
        wipe(outbuf, ct_len);
        if (final) break;
    }

    if (signed_env) {
        uint8_t thdr[6], trailer[SG2_SIG_TRAILER_SIZE], digest[64];
        const uint8_t *expected_ed = opt->expected_signer
            ? opt->expected_signer : opt->expected_hybrid_signer->ed_pub;
        size_t rest;
        int vr;
        if (read_full(in_fd, thdr, sizeof thdr) != 0) {
            set_err(err_out, err_n, "truncated signature trailer");
            goto cleanup;
        }
        if (thdr[0] != (uint8_t)SG2_SIG_MAGIC0 ||
            thdr[1] != (uint8_t)SG2_SIG_MAGIC1 ||
            thdr[2] != (uint8_t)SG2_SIG_MAGIC2 ||
            thdr[3] != (uint8_t)SG2_SIG_MAGIC3) {
            set_err(err_out, err_n, "malformed signature trailer");
            goto cleanup;
        }
        memcpy(trailer, thdr, sizeof thdr);
        if (thdr[SG2_SIG_OFF_VERSION] == 1u &&
            thdr[SG2_SIG_OFF_ALG] == (uint8_t)SG2_SIG_ALG_ED25519) {
            /* Downgrade protection: an expected v2 identity (with an ML-DSA-65
             * key) requires a hybrid trailer.  Legacy trailers are accepted only
             * when the caller supplies the bare Ed25519 key in expected_signer
             * or sets allow_legacy_signature (an explicit opt-in to also accept
             * classical-only authentication; hybrid trailers still verify). */
            if (opt->expected_hybrid_signer && !opt->allow_legacy_signature) {
                set_err(err_out, err_n,
                        "legacy Ed25519-only trailer refused for v2 expected identity (downgrade protection)");
                goto cleanup;
            }
            rest = SG2_SIG_TRAILER_V1_SIZE - sizeof thdr;
            if (read_full(in_fd, trailer + sizeof thdr, rest) != 0) {
                set_err(err_out, err_n, "truncated signature trailer");
                goto cleanup;
            }
            if (expect_eof(in_fd) != 0) {
                set_err(err_out, err_n, "trailing data after signature trailer");
                goto cleanup;
            }
            sg_sha512_final(&sh.ctx, digest);
            sh.active = 0;
            vr = sg_ed25519_verify(trailer + SG2_SIG_OFF_V1_SIG, digest,
                                   sizeof digest, trailer + SG2_SIG_OFF_ED_PUB);
            wipe(digest, sizeof digest);
            if (vr != 1) {
                set_err(err_out, err_n, "sender signature invalid");
                goto cleanup;
            }
            if (sg_ct_equal(trailer + SG2_SIG_OFF_ED_PUB, expected_ed, 32) != 0) {
                set_err(err_out, err_n, "sender signature does not match expected public key");
                goto cleanup;
            }
        } else if (thdr[SG2_SIG_OFF_VERSION] == 2u &&
                   thdr[SG2_SIG_OFF_ALG] == (uint8_t)SG2_SIG_ALG_HYBRID) {
            rest = SG2_SIG_TRAILER_SIZE - sizeof thdr;
            if (read_full(in_fd, trailer + sizeof thdr, rest) != 0) {
                set_err(err_out, err_n, "truncated signature trailer");
                goto cleanup;
            }
            if (expect_eof(in_fd) != 0) {
                set_err(err_out, err_n, "trailing data after signature trailer");
                goto cleanup;
            }
            if (!opt->expected_hybrid_signer || !opt->expected_hybrid_signer->has_mldsa) {
                set_err(err_out, err_n,
                        "hybrid signature requires the full signer public identity");
                goto cleanup;
            }
            sg_sha512_final(&sh.ctx, digest);
            sh.active = 0;
            vr = verify_hybrid_digest(trailer + SG2_SIG_OFF_ED_PUB,
                                      trailer + SG2_SIG_OFF_PQ_PUB,
                                      trailer + SG2_SIG_OFF_ED_SIG,
                                      trailer + SG2_SIG_OFF_PQ_SIG,
                                      digest, SG2_SIG_CTX_ENVELOPE,
                                      sizeof(SG2_SIG_CTX_ENVELOPE) - 1u);
            wipe(digest, sizeof digest);
            if (vr != 1) {
                set_err(err_out, err_n, "sender signature invalid");
                goto cleanup;
            }
            if (sg_ct_equal(trailer + SG2_SIG_OFF_ED_PUB, expected_ed, 32) != 0 ||
                sg_ct_equal(trailer + SG2_SIG_OFF_PQ_PUB,
                            opt->expected_hybrid_signer->mldsa_pk,
                            SG_MLDSA65_PK_BYTES) != 0) {
                set_err(err_out, err_n,
                        "sender signature does not match expected public key");
                goto cleanup;
            }
        } else {
            set_err(err_out, err_n, "malformed signature trailer (version/algorithm)");
            goto cleanup;
        }
    } else {
        if (expect_eof(in_fd) != 0) {
            set_err(err_out, err_n, "trailing data after final chunk");
            goto cleanup;
        }
    }
    if (stage) {
        if (lseek(write_fd, 0, SEEK_SET) == (off_t)-1) {
            set_err(err_out, err_n, "cannot rewind temporary output staging file");
            goto cleanup;
        }
        for (;;) {
            ssize_t r = read(write_fd, outbuf, SG2_CHUNK_SIZE);
            if (r < 0) {
                if (errno == EINTR) continue;
                set_err(err_out, err_n, "cannot read temporary output staging file");
                goto cleanup;
            }
            if (r == 0) break;
            if (write_full(out_fd, outbuf, (size_t)r) != 0) {
                set_err(err_out, err_n, "output write failed");
                goto cleanup;
            }
            wipe(outbuf, (size_t)r);
        }
    }
    rc = 0;

cleanup:
    if (rc != 0 && rollback_out && wrote_any) {
        (void)ftruncate(out_fd, start_off);
        (void)lseek(out_fd, start_off, SEEK_SET);
    }
    if (stage) fclose(stage);
    if (work) { wipe(work, work_bytes); free(work); }
    if (inbuf) { wipe(inbuf, SG2_CHUNK_SIZE); free(inbuf); }
    if (outbuf) { wipe(outbuf, SG2_CHUNK_SIZE); free(outbuf); }
    wipe(key, sizeof key);
    wipe(master, sizeof master);
    wipe(ikm, sizeof ikm);
    wipe(ss_ec, sizeof ss_ec);
    wipe(ss_kem, sizeof ss_kem);
    wipe(&sh, sizeof sh);
    return rc;
}
