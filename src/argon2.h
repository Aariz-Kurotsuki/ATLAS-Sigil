/* argon2.h — from-scratch Argon2d/i/id v1.3 (RFC 9106).
 * No malloc: the caller supplies m_cost * 1024 bytes of working memory.
 * Memory-hard KDF for passphrase protection. */
#ifndef SG_ARGON2_H
#define SG_ARGON2_H

#include <stddef.h>
#include <stdint.h>

#define SG_ARGON2_D  0u
#define SG_ARGON2_I  1u
#define SG_ARGON2_ID 2u
#define SG_ARGON2_VERSION_13 0x13u

/* Minimum working memory for Argon2id convenience wrapper: 64 MiB unless the
 * caller has more; the caller must provide work_mem >= m_cost*1024 bytes. */
#define SG_ARGON2_ID_DEFAULT_M_COST 65536u   /* 64 MiB */
#define SG_ARGON2_ID_DEFAULT_T_COST 3u

/* Full API (RFC 9106 parameters).  work_mem must hold m_cost * 1024 bytes.
 * pwd may be any length incl. 0; salt >= 8 bytes; secret/ad optional.
 * t_cost >= 1; m_cost >= 8 * parallelism; parallelism in 1..0xffffff;
 * outlen >= 4.
 * Returns 0 on success, -1 on bad parameters, -2 if work_mem is NULL or too
 * small, -3 on internal error.  On failure out is not written. */
int sg_argon2(uint32_t type, uint8_t *out, size_t outlen,
              const uint8_t *pwd, size_t pwdlen,
              const uint8_t *salt, size_t saltlen,
              const uint8_t *secret, size_t secretlen,
              const uint8_t *ad, size_t adlen,
              uint32_t t_cost, uint32_t m_cost, uint32_t parallelism,
              void *work_mem, size_t work_mem_bytes);

/* Convenience wrapper: Argon2id with secret/ad empty.  work_mem_bytes must be
 * >= (size_t)m_cost * 1024. */
int sg_argon2id(uint8_t *out, size_t outlen,
                const uint8_t *pwd, size_t pwdlen,
                const uint8_t *salt, size_t saltlen,
                uint32_t t_cost, uint32_t m_cost, uint32_t parallelism,
                void *work_mem, size_t work_mem_bytes);

/* Recommended memory size helper: clamped m_cost that guarantees the RFC
 * minimum for the requested parallelism (8 * p) and rounds down to a multiple
 * of 4 * p as required by the spec. Returns 0 on invalid p. */
uint32_t sg_argon2_valid_m_cost(uint32_t m_cost, uint32_t parallelism);

#endif /* SG_ARGON2_H */
