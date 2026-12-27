# ATLAS-Sigil cryptography reference (v0.4 / envelope v2)

**Status: experimental, unreviewed, not audited.** Every primitive and the v2
envelope are implemented from scratch in C99 and checked against published
vectors and negative tests. Passing those tests is not a security proof. Do
not protect real secrets with this build yet.

This document specifies the **v2 "Constellation" envelope (format `0x02`)**,
lists the primitives and their test-vector provenance, and states the limits
honestly. The legacy v0/v0.1 text format remains specified in
[SPEC.md](SPEC.md); v2 is additive and `encrypt`/`decrypt` still use the
legacy format.

## 1. Design claim (and what is not claimed)

The design goal is a **hybrid post-quantum envelope built from standard,
from-scratch primitives**. Recipient mode combines ephemeral X25519 with
ML-KEM-768 and derives the traffic key with HKDF-SHA512. An attacker must break
both X25519 and ML-KEM-768 to recover the key, and per-message ephemeral keys
provide forward secrecy for the transport key exchange. Passphrase mode uses
Argon2id with a mandatory 16-byte random salt and memory-hard defaults.

This is **not** a new cipher and **not** a claimed cryptographic breakthrough.
It is a careful composition of existing standards, implemented locally and
tested against official vectors. The v2 wire format and its composition have
not been independently reviewed.

## 2. Primitives

| Primitive | Standard | Source | Tests |
| --- | --- | --- | --- |
| SHA-256, SHA-512, HMAC, HKDF | FIPS 180-4, RFC 2104, RFC 5869 | `src/sha2.c` | `tests/test_sha2.c` (43) |
| Keccak-f[1600], SHA3-256/512, SHAKE128/256 | FIPS 202 | `src/keccak.c` | `tests/test_keccak.c` (24) |
| ChaCha20, HChaCha20, Poly1305, ChaCha20-Poly1305, XChaCha20-Poly1305 | RFC 8439, draft-irtf-cfrg-xchacha-03 | `src/chacha.c` | `tests/test_chacha.c` (35) |
| BLAKE2b (unkeyed + keyed) | RFC 7693 | `src/blake2b.c` | `tests/test_blake2b.c` (21) |
| Argon2d / Argon2i / Argon2id v1.3 | RFC 9106 | `src/argon2.c` | `tests/test_argon2.c` (22) |
| X25519, Ed25519 | RFC 7748, RFC 8032 | `src/curve25519.c` | `tests/test_curve.c` (97) |
| ML-KEM-768 | FIPS 203 | `src/mlkem.c` | `tests/test_mlkem.c` (17, incl. 7 ACVP) |
| ML-DSA-65 | FIPS 204 | `src/mldsa.c` | `tests/test_mldsa.c` (67, incl. 17 ACVP) |
| v2 envelope | this document | `src/sigil2.c` | `tests/test_sigil2.c` (150) + `tests/test_v2_cli.sh` |

Only C99, libc and POSIX are linked into the engine. No OpenSSL or other
crypto library is used by `atlas-sigil`. Python/OpenSSL were used only as
independent cross-checks during development.

## 3. Vector provenance

| Area | Sources and independent checks |
| --- | --- |
| SHA-2 / HMAC / HKDF | FIPS 180-4 examples (empty, `abc`, multi-block), RFC 4231 HMAC cases 1–4/6/7, RFC 5869 HKDF cases 1–3. Cross-checked with Python `hashlib`/`hmac` on 2026-12-27. |
| Keccak / SHA-3 / SHAKE | FIPS 202 algorithms; expected digests for empty, `abc` and long inputs independently produced with Python `hashlib` (`sha3_256`, `sha3_512`, `shake_128`, `shake_256`). |
| ChaCha20 / Poly1305 / AEAD | RFC 8439 §2.3.2, §2.4.2, §2.5.2, §2.8.2; draft-irtf-cfrg-xchacha-03 §2.2.1 and Appendix A.1. |
| BLAKE2b | RFC 7693 Appendix A/B plus keyed/long-message cases cross-checked with Python `hashlib.blake2b`. |
| Argon2 | RFC 9106 §5.3 Argon2d, Argon2i and Argon2id tags, plus parameter-validation tests. |
| X25519 | RFC 7748 §5.2 vectors 1–2, iterative 1 and 1,000-step vectors, §6.1 Alice/Bob shared secret; low-order/all-zero rejection and malformed input tests. |
| Ed25519 | RFC 8032 §7.1 TEST 1, 2, 3, SHA(abc) and TEST 1024; tamper and malformed-signature tests. |
| ML-KEM-768 | Official NIST ACVP **sample** vectors (`isSample=true`) from `usnistgov/ACVP-Server`: `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`, retrieved 2026-12-27. `tests/vectors_mlkem768_acvp.txt` records the URLs and holds 2 keyGen, 3 encapsulation and 2 decapsulation cases (7 total). |
| ML-DSA-65 | Official NIST ACVP **sample** vectors (`isSample=true`) from `usnistgov/ACVP-Server`: `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204` and `ML-DSA-sigVer-FIPS204`, retrieved 2026-12-27. `tests/vectors_mldsa65_acvp.txt` records the URLs and holds 2 keyGen, 6 sigGen (external, internal and externalMu; deterministic and hedged) and 9 sigVer (valid plus negative) cases (17 total). Extra tests cover determinism, context lengths 0/5/255/256, external/internal equivalence, tampering, malformed hints and bad arguments. |
| v2 envelope | No external standard or official vector exists for this composition. Tests cover deterministic construction, round-trips at 0, 1, 37, 1 MiB−1, 1 MiB, 1 MiB+5 and 2 MiB+7 bytes, wrong keys/passphrases, header/chunk/tag/trailer tampering, truncation, trailing data, chunk reorder/duplication, forged flags, non-canonical ML-KEM keys and low-order X25519 keys. |

`tests/test_sigil2.c` also pins one **self-generated regression digest**:
the SHA-256 of a fixed seed-mode envelope built from a fixed plaintext,
passphrase, salt and reduced test Argon2 parameters
(`m=8192 KiB, t=1, p=1`) is
`6c9b9edaeef9565490b5c1ef6765a5b25236d49129396d82f8efbdd3e844d4cf`.
This is a change-detector for our own format, **not** an external vector.

## 4. Notation and constants

- `LE32(x)`, `LE64(x)`: unsigned little-endian 32/64-bit integers.
- `||`: byte-string concatenation.
- AEAD: XChaCha20-Poly1305 with a 32-byte key, 24-byte nonce, 16-byte tag.
- `SG2_CHUNK_SIZE = 1048576` (1 MiB).
- Envelope constants: magic bytes `"AS"`; version `0x02`; suite `0x01`
  (XChaCha20-Poly1305 + HKDF-SHA512); mode `0x01` seed, `0x02` recipient;
  flags bit 0 = signed (all other bits must be zero).
- Chunk nonce prefix (16 bytes): ASCII `ATLAS-V2-CHUNK!!`.
- HKDF-SHA512 info strings: `ATLAS-SIGIL-V2 seed` and
  `ATLAS-SIGIL-V2 recipient`.
- Signature domain string: `ATLAS-SIGIL-V2-SIGN`.

## 5. Envelope format

### 5.1 Fixed header (14 bytes)

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 2 | magic `"AS"` |
| 2 | 1 | version `0x02` |
| 3 | 1 | suite `0x01` |
| 4 | 1 | mode: `0x01` seed, `0x02` recipient |
| 5 | 1 | flags: `0x01` signed, `0x00` otherwise |
| 6 | 4 | chunk size `LE32`, must be `1048576` |
| 10 | 4 | reserved `LE32`, must be `0` |

Any unknown version, suite, mode, flag bit, chunk size or reserved value is
rejected before key derivation or plaintext release.

### 5.2 Seed (passphrase) mode header — 46 bytes

Fixed header (14) followed by:

| Offset | Size | Field |
| ---: | ---: | --- |
| 14 | 16 | random salt |
| 30 | 8 | Argon2id memory cost `m` in KiB, `LE64` |
| 38 | 4 | Argon2id iterations `t`, `LE32` |
| 42 | 4 | Argon2id parallelism `p`, `LE32` |

Key derivation:

1. `master = Argon2id(passphrase, salt, m, t, p, tag_len=32)`.
   - Passphrase: **16–256 bytes**, no NUL bytes in the CLI file input.
   - Argon2id bounds enforced on seal **and** on open:
     `8192 <= m <= 262144` KiB (8 MiB–256 MiB), `1 <= t <= 64`,
     `1 <= p <= 16`, and `m >= 8*p`.
   - Defaults: `m=65536` KiB (64 MiB), `t=3`, `p=1`.
2. `key = HKDF-SHA512(salt = full 46-byte header, IKM = master, info = "ATLAS-SIGIL-V2 seed", L = 32)`.
3. `master` and Argon2id working memory are wiped before returning.

The header is both the HKDF salt and part of every chunk's AAD, so changing
any KDF parameter, salt or flag invalidates decryption.

### 5.3 Recipient mode header — 1134 bytes

Fixed header (14) followed by:

| Offset | Size | Field |
| ---: | ---: | --- |
| 14 | 32 | ephemeral X25519 public key `epk` |
| 46 | 1088 | ML-KEM-768 ciphertext `ct_kem` |

Seal:

1. Caller supplies 64 CSPRNG bytes: 32-byte ephemeral X25519 secret and
   32-byte ML-KEM encapsulation randomness `m`.
2. `epk = X25519(ephemeral_secret, 9)`.
3. `(ct_kem, ss_kem) = ML-KEM-768.Encaps(recipient_mlkem_ek, m)`;
   encapsulation rejects non-canonical encapsulation keys.
4. `ss_ec = X25519(ephemeral_secret, recipient_x_pub)`; all-zero shared
   secrets are rejected.
5. `key = HKDF-SHA512(salt = full 1134-byte header, IKM = ss_ec || ss_kem, info = "ATLAS-SIGIL-V2 recipient", L = 32)`.

Open reverses this with the recipient's X25519 secret and ML-KEM decapsulation
key; ML-KEM implicit rejection yields a wrong shared secret and AEAD failure.
Ephemeral secrets and shared secrets are wiped after use.

### 5.4 Chunked AEAD records

The plaintext is processed in order with constant-size 1 MiB buffers. Each
record is:

```text
LE32(ct_len) || ciphertext[ct_len] || tag[16]
```

- `0 <= ct_len <= 1048576`.
- `ct_len < 1048576` marks the **final** record. A non-final record must be
  exactly 1 MiB of ciphertext.
- An input whose length is an exact non-zero multiple of 1 MiB is followed by
  an extra empty final record (`ct_len = 0`, 16-byte tag). An empty input is
  one empty final record.
- Chunk index `idx` starts at 0 and increments by one per record; indices above
  `0xffffffff` are rejected (far beyond practical file sizes in this format).

For chunk `idx` and final flag `final` (0 or 1):

```text
nonce[0..15]  = "ATLAS-V2-CHUNK!!"
nonce[16]     = final
nonce[17..19] = 0x00 0x00 0x00
nonce[20..23] = LE32(idx)

AAD = header || LE64(idx) || final
```

The chunk is sealed/opened with XChaCha20-Poly1305 using `key`, `nonce` and
`AAD`. On open, the decoder:

- rejects `ct_len > 1048576`;
- expects exactly 4 bytes of length, `ct_len` ciphertext bytes and 16 tag
  bytes for each record;
- stops only at a final record (`ct_len < 1048576`);
- requires EOF immediately after the last record (or after the signature
  trailer when signed).

Reordering, duplicating, truncating, extending or editing any header, length,
ciphertext or tag fails the AEAD check or framing check. The per-chunk counter
plus final flag keeps every nonce distinct within an envelope; fresh
ephemeral/salt randomness keeps keys distinct across envelopes.

### 5.5 Optional sender signature (recipient mode only)

If flags bit 0 is set, the envelope ends with a 102-byte trailer:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | magic `"ASG2"` |
| 4 | 1 | trailer version `1` |
| 5 | 1 | algorithm `1` = Ed25519 |
| 6 | 32 | signer Ed25519 public key |
| 38 | 64 | Ed25519 signature |

```text
digest = SHA-512("ATLAS-SIGIL-V2-SIGN" || envelope_bytes_before_trailer)
signature = Ed25519.Sign(signer_ed_seed, digest)   # signs the 64-byte digest
```

`envelope_bytes_before_trailer` is the header followed by every record
(`LE32(ct_len) || ciphertext || tag`) in order.

Open rules:

- A signed envelope **requires** the expected signer public key (CLI
  `--pub SIGNER`). The embedded key alone is self-asserted and is not trusted.
  Without an expected signer, open fails closed.
- A mismatch between the embedded key and the expected signer is rejected.
- An unsigned envelope opened with an expected signer is rejected.
- The signature flag is invalid in seed mode.
- Any failure is detected before the CLI commits plaintext.

Signing a digest with Ed25519 is a construction choice of this envelope, not a
claim that Ed25519 is being used in a novel way.

### 5.6 Recipient identity files

A recipient identity bundles three independent key pairs: Ed25519 (signing),
X25519 (key agreement) and ML-KEM-768 (KEM). Keygen consumes 128 CSPRNG bytes
in the order `ed_seed(32) || x_secret(32) || mlkem_d(32) || mlkem_z(32)`.

Secret file `"ASK1"` — **2469 bytes**:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | `"ASK1"` |
| 4 | 1 | version `1` |
| 5 | 32 | Ed25519 seed |
| 37 | 32 | X25519 secret |
| 69 | 2400 | ML-KEM-768 decapsulation key (`s_hat || ek || H(ek) || z`) |

Public file `"ASP1"` — **1253 bytes**:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | `"ASP1"` |
| 4 | 1 | version `1` |
| 5 | 32 | Ed25519 public key |
| 37 | 32 | X25519 public key |
| 69 | 1184 | ML-KEM-768 encapsulation key |

Decoders require the exact length and magic/version. Secret key files are
written atomically via a 0600 temporary file and are never printed by the CLI.
The public file is derived separately by keygen and is also written atomically
(with 0600 permissions from the temporary file; users may `chmod 644` it).
Keygen refuses stdout and identical output paths.

### 5.7 Detached signatures (CLI)

`atlas-sigil sign` writes a 102-byte file:

```text
"ASS1" || version(1) || alg(1 = Ed25519) || signer_pub(32) || sig(64)
sig = Ed25519.Sign(signer_ed_seed, SHA-512("ATLAS-SIGIL-V2-SIGN" || message))
```

`verify` checks the exact 102-byte length, magic/version/algorithm, that the
embedded public key matches `--pub`, and then the signature over the streamed
digest. Exit 0 means valid; any failure is non-zero. This is hash-then-sign
with a domain separator so envelope and detached signatures cannot be
confused.

### 5.8 ML-DSA-65 primitive (FIPS 204)

`src/mldsa.h`/`src/mldsa.c` implement ML-DSA-65 from scratch in C99 with
no malloc, using `keccak.c` for SHAKE128/256. Sizes: public key 1952 bytes,
secret key 4032 bytes, signature 3309 bytes; pure (external) interface plus
internal and external-mu variants.

- `sg_mldsa65_keygen(pk, sk, xi[32])` — deterministic key generation from a
  32-byte seed.
- `sg_mldsa65_sign(sig, sk, msg, msglen, ctx, ctxlen, rnd[32])` — external
  interface; caller supplies a 32-byte random value (all-zero means the
  deterministic variant), `ctx` is at most 255 bytes.
- `sg_mldsa65_sign_internal` / `sg_mldsa65_sign_mu` — sign an already built
  `M'` or a precomputed 64-byte `mu`.
- `sg_mldsa65_verify`, `sg_mldsa65_verify_internal`,
  `sg_mldsa65_verify_mu` — return 1 valid, 0 invalid (including malformed
  hints or out-of-range `z`), -1 for bad arguments.

**Integration status:** ML-DSA-65 is currently available as a tested primitive
only. The v2 envelope trailer and detached signatures still use Ed25519 (the
sole remaining non-post-quantum signature path).

## 6. Failure behaviour and resource use

- The library API (`sg2_seal_fd`, `sg2_open_fd`) is fd-based. Callers supply
  CSPRNG randomness; the CLI reads from the OS random source. `sg2_open_fd`
  writes plaintext incrementally to the provided fd, so callers **must**
  discard it on failure; the CLI always stages output in a temporary file and
  commits only after full verification.
- Memory: fixed 1 MiB input and 1 MiB output buffers for chunking, plus
  Argon2id working memory of `m` KiB (8–256 MiB) in seed mode only. Working
  memory is wiped before free.
- Limits: 1 MiB chunks, 32-bit chunk counter, passphrase 16–256 bytes,
  Argon2id bounds above. Header-declared Argon2 memory is capped at 256 MiB to
  bound work from untrusted files.
- Fail-closed cases include: short/oversized keys, wrong passphrase/recipient,
  bad header magic/version/suite/mode/flags/chunk size/reserved, invalid
  Argon2id parameters, non-canonical ML-KEM keys, low-order X25519 keys,
  truncated headers/records/trailer, bad tags, trailing bytes, wrong expected
  signer, signed envelope without expected signer, unsigned envelope with
  expected signer, and I/O errors.
- The legacy `encrypt`/`decrypt` commands and their v0/v0.1 format are
  unchanged; v2 shares no wire format with them. `open` accepts only v2
  binary envelopes (use `decrypt` for legacy text).

## 7. CLI summary (v0.4.0)

```text
atlas-sigil encrypt --seed-file FILE [--in FILE] [--out FILE]
atlas-sigil decrypt --seed-file FILE [--in FILE] [--out FILE]

atlas-sigil keygen --out PRIVATE --pub PUBLIC

atlas-sigil seal (--seed-file FILE | --pub PUBLIC [--sign-key PRIVATE])
                 [--in FILE] [--out FILE]
                 [--argon2-mem KiB] [--argon2-time N] [--argon2-lanes N]
atlas-sigil open (--seed-file FILE | --key PRIVATE [--pub SIGNER])
                 [--in FILE] [--out FILE]

atlas-sigil sign --key PRIVATE [--in FILE] [--out FILE]
atlas-sigil verify --pub PUBLIC --sig SIG [--in FILE]

atlas-sigil hash [--in FILE]
atlas-sigil bench
atlas-sigil --status [--json]
atlas-sigil --version
atlas-sigil --help
```

- `seal --seed-file` reads a passphrase file (16–256 bytes, one trailing
  LF/CRLF stripped). `--argon2-*` options apply only to seed mode and are
  rejected with `--pub`.
- `seal --pub` uses recipient mode; `--sign-key` adds the Ed25519 trailer.
- `open --key` requires `--pub` for signed envelopes and rejects `--pub`
  on unsigned ones.
- `--in -` / omitted reads stdin; `--out -` / omitted writes stdout. For
  `open` to stdout, plaintext is staged in an unlinked temporary file and
  copied only after verification succeeds.
- `hash` prints SHA-256, SHA3-256, SHA-512 and BLAKE2b-512 lines for the
  input stream.
- `bench` prints measured portable-C99 timings (ML-KEM-768, X25519, Ed25519,
  XChaCha20-Poly1305, SHA-256, SHA3-256, default Argon2id).
- `--status --json` keeps the existing fields and adds
  `"envelope":"constellation-0x02"`; plain `--status` adds an `envelope:`
  line. `stage` remains `prototype` until external review exists.

## 8. Known limits (honest status)

- **Not audited.** No external cryptographer or security review has examined
  the code, the composition, or side-channel behaviour.
- **Not formally verified.** Constant-time discipline exists in places (tag
  compare, X25519/Ed25519 field/scalar routines, ML-KEM comparison/select),
  but there is no formal side-channel audit; compilers, CPU caches and the
  Argon2id memory access pattern are not analysed here. See
  [HARDENING.md](HARDENING.md) for the M8 sanitizer, fuzz, static-analysis
  and constant-time review notes.
- **Legacy v0/v0.1 is weak by design** (short seed alphabet, fast KDF,
  custom permutation). It is retained only for compatibility.
- **Passphrase strength still matters** in seed mode even with Argon2id; the
  64 MiB default raises attacker cost but does not create entropy.
- **Untrusted envelopes can request up to 256 MiB** of Argon2id memory; this is
  bounded but still a local resource cost.
- **ML-DSA-65 is not yet wired into the envelope or detached signatures.** It
  passes the official ACVP sample vectors and negative tests as a primitive,
  but no suite format uses it yet; hybrid Ed25519 + ML-DSA-65 signing is the
  next additive step.
- **No independent v2 vectors exist.** The format is our own, tested against
  itself and by negative tests. Review the code before trusting it.
- **GUI** still exposes only the legacy v0.1 flow; it builds and its tests
  pass, but v2 is CLI-only in this release.
- **Argon2id default cost** was measured on the development machine
  (see `./atlas-sigil bench`); tune `--argon2-mem` / `--argon2-time` for
  your hardware and threat model within the accepted bounds.
