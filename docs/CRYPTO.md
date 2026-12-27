# ATLAS-Sigil cryptography reference (v0.9 / envelope v2)

**Status: experimental, not audited.** Every primitive and the v2
envelope are implemented from scratch in C99 and checked against published
vectors and negative tests. Two independent source reviews (ChatGPT and
Claude) examined a trimmed source archive on 2026-12-27; their confirmed
findings were fixed (see [NIGHT_CHECKPOINT.md](NIGHT_CHECKPOINT.md)), but this
is source review, not an audit or a formal side-channel proof. Passing those
tests is not a security proof. Do not protect real secrets with this build
yet. See [AUDIT_SCOPE.md](AUDIT_SCOPE.md) for the consolidated scope, threat
model, evidence matrix and known-limits register.

This document specifies the **v2 "Constellation" envelope (format `0x02`)**,
lists the primitives and their test-vector provenance, and states the limits
honestly. The legacy v0/v0.1 text format remains specified in
[SPEC.md](SPEC.md); v2 is additive and `encrypt`/`decrypt` still use the
legacy format. **The legacy format is cryptographically broken:** 32 bytes of
known plaintext recover its key material and allow decryption and forgery. It
is retained only so existing files and the legacy GUI flow keep working.

## 1. Design claim (and what is not claimed)

The design goal is a **hybrid post-quantum envelope built from standard,
from-scratch primitives**. Recipient mode combines ephemeral X25519 with
ML-KEM-768 and derives the traffic key with HKDF-SHA512. An attacker must break
both X25519 and ML-KEM-768 to recover the key, and per-message ephemeral keys
provide forward secrecy for the transport key exchange. Passphrase mode uses
Argon2id with a mandatory 16-byte random salt and memory-hard defaults.

This is **not** a new cipher and **not** a claimed cryptographic breakthrough.
It is a careful composition of existing standards, implemented locally and
tested against official vectors. Two outside source reviews (ChatGPT and
Claude, 2026-12-27) examined a trimmed source archive and their confirmed
findings were fixed, but the wire format and its composition have not been
audited by a cryptographer.

## 2. Primitives

| Primitive | Standard | Source | Tests |
| --- | --- | --- | --- |
| SHA-256, SHA-512, HMAC, HKDF | FIPS 180-4, RFC 2104, RFC 5869 | `src/sha2.c` | `tests/test_sha2.c` (43) |
| Keccak-f[1600], SHA3-256/512, SHAKE128/256 | FIPS 202 | `src/keccak.c` | `tests/test_keccak.c` (24) |
| ChaCha20, HChaCha20, Poly1305, ChaCha20-Poly1305, XChaCha20-Poly1305 | RFC 8439, draft-irtf-cfrg-xchacha-03 | `src/chacha.c` | `tests/test_chacha.c` (35) |
| BLAKE2b (unkeyed + keyed) | RFC 7693 | `src/blake2b.c` | `tests/test_blake2b.c` (21) |
| Argon2d / Argon2i / Argon2id v1.3 | RFC 9106 | `src/argon2.c` | `tests/test_argon2.c` (26) |
| X25519, Ed25519 | RFC 7748, RFC 8032 | `src/curve25519.c` | `tests/test_curve.c` (100) |
| ML-KEM-768 | FIPS 203 | `src/mlkem.c` | `tests/test_mlkem.c` (17, incl. 7 ACVP) |
| ML-DSA-65 | FIPS 204 | `src/mldsa.c` | `tests/test_mldsa.c` (67, incl. 17 ACVP) |
| v2 envelope | this document | `src/sigil2.c` | `tests/test_sigil2.c` (340) + `tests/test_sigil2_fuzz.c` + `tests/test_v2_cli.sh` |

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
| v2 envelope | No external standard or official vector exists for this composition. Tests cover deterministic construction, round-trips at 0, 1, 37, 1 MiB−1, 1 MiB, 1 MiB+5 and 2 MiB+7 bytes, wrong keys/passphrases, header/chunk/tag/trailer tampering, truncation, trailing data, chunk reorder/duplication, forged flags, non-canonical ML-KEM keys and low-order X25519 keys. Identity and signature tests cover v1 and v2 identity bundles, encrypted private key files (wrap/unwrap, wrong passphrase, header/ciphertext/tag tampering, bounds), legacy Ed25519-only trailers/detached signatures, hybrid Ed25519 + ML-DSA-65 trailers/detached signatures, expected-signer mismatches (Ed25519, ML-DSA-65 and full identity), downgrade protection, and every trailer region. In addition, the optional test-only differential harness (`tests/differential.py`, 519 checks per round) recomputes every primitive in Python/OpenSSL/PyNaCl and builds/opens seed, recipient, multi-recipient and ASKE files from this document in both directions, comparing bytes where deterministic. The coverage-guided libFuzzer target (`tests/fuzz_sigil2.c`) exercises malformed open/keyfile/identity inputs under ASan/UBSan. See [AUDIT_SCOPE.md](AUDIT_SCOPE.md) §5. |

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
- Signature digest domain strings: `ATLAS-SIGIL-V2-SIGN-ENVELOPE` for
  envelope trailers and `ATLAS-SIGIL-V2-SIGN-DETACHED` for detached signature
  files (both Ed25519 and ML-DSA-65 use the usage-specific domain, so a
  classical signature cannot be replayed across contexts). **Breaking change
  (2026-12-27):** the earlier single `ATLAS-SIGIL-V2-SIGN` prefix is no
  longer accepted; signatures made by older v2 builds fail verification and
  must be regenerated.
- Trailer/detached sizes: legacy Ed25519-only 102 bytes, hybrid Ed25519 +
  ML-DSA-65 5363 bytes. ML-DSA-65 contexts: `ATLAS-SIGIL-V2-ENVELOPE`
  (trailers) and `ATLAS-SIGIL-V2-DETACHED` (detached signature files).
- Identity bundles: legacy `ASK1` 2469 / `ASP1` 1253 bytes; v2 `ASK2`
  2501 / `ASP2` 3205 bytes.
- Encrypted private key file: magic `"ASKE"`, version 1, fixed **2574 bytes**
  (57-byte header + 2501-byte sealed `ASK2` + 16-byte tag).

## 5. Envelope format

### 5.1 Fixed header (14 bytes)

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 2 | magic `"AS"` |
| 2 | 1 | version `0x02` |
| 3 | 1 | suite `0x01` |
| 4 | 1 | mode: `0x01` seed, `0x02` recipient, `0x03` multi-recipient |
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

### 5.3.1 Multi-recipient mode header — 18 + 1168·count bytes

One envelope can be addressed to `1 <= count <= 16` recipients. The header
is variable length (18 bytes for count 1 up to 18706 bytes for count 16):

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 14 | fixed header (mode `0x03`, flags as usual) |
| 14 | 4 | recipient count `n`, `LE32`, `1 <= n <= 16` |
| 18 | 1168·n | recipient entries, each: `epk(32) || ct_kem(1088) || wrapped_ck(32) || tag(16)` |

Entry layout (`SG2_MULTI_ENTRY_SIZE = 1168`):

| Entry offset | Size | Field |
| ---: | ---: | --- |
| 0 | 32 | ephemeral X25519 public key `epk` |
| 32 | 1088 | ML-KEM-768 ciphertext `ct_kem` |
| 1120 | 32 | wrapped content key `CK` (XChaCha20-Poly1305) |
| 1152 | 16 | Poly1305 tag for the wrapped `CK` |

Seal:

1. Caller supplies `32 + 64·n` CSPRNG bytes: a random 32-byte content key
   `CK`, then one `ephemeral X25519 secret || ML-KEM encaps randomness m`
   pair per recipient in slot order.
2. For each slot `i`: `epk_i = X25519(eph_i, 9)`,
   `(ct_kem_i, ss_kem_i) = ML-KEM-768.Encaps(recipient_i.mlkem_ek, m_i)`,
   `ss_ec_i = X25519(eph_i, recipient_i.x_pub)`. Invalid ML-KEM keys and
   all-zero X25519 secrets are rejected. Staging all slots first fixes the
   full header before wrapping.
3. Let `A` be the complete header with every `wrapped_ck`/`tag` field zeroed.
   For each slot `i`:
   `(kek_i || nonce_i) = HKDF-SHA512(salt = A, IKM = ss_ec_i || ss_kem_i,
   info = "ATLAS-SIGIL-V2 multi-wrap", L = 56)`;
   `(wrapped_ck_i, tag_i) = XChaCha20-Poly1305.Seal(kek_i, nonce_i,
   AAD = A, plaintext = CK)`.
4. The chunk stream in §5.4 is encrypted with `key = CK`, `AAD = full
   header || LE64(idx) || final`, using the same chunk nonce layout.

Open:

1. Read the fixed header, count and `1168·n` entry bytes; reject invalid
   count, flags or truncation.
2. Build `A` (header with all wrapped/tag fields zeroed) and try slots in
   order: `ss_ec = X25519(sk.x_secret, epk_i)` (low-order slots skipped),
   `ss_kem = ML-KEM-768.Decaps(sk.mlkem_dk, ct_kem_i)`, derive
   `kek_i || nonce_i` and attempt to open `wrapped_ck_i` with `AAD = A`.
   The first slot whose tag authenticates yields `CK`; if none does, open
   fails closed ("recipient private key does not match this envelope").
3. Chunks are decrypted with `CK`; because the chunk AAD is the complete
   header, any tamper in any slot (including slots belonging to other
   recipients) invalidates decryption for every recipient.
4. Optional sender signatures (§5.5) are allowed in multi-recipient mode and
   cover the full header and all records exactly as in recipient mode.

Recipient public keys are not stored in the header; each slot contains only an
ephemeral X25519 public key and an ML-KEM ciphertext. The number of recipients
is visible.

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

### 5.5 Optional sender signature (recipient and multi-recipient modes)

If flags bit 0 is set, the envelope ends with a signature trailer in one of
two layouts. Both sign the same digest:

```text
digest = SHA-512("ATLAS-SIGIL-V2-SIGN-ENVELOPE" || envelope_bytes_before_trailer)
```

`envelope_bytes_before_trailer` is the header followed by every record
(`LE32(ct_len) || ciphertext || tag`) in order. Ed25519 signs the 64-byte
digest directly; ML-DSA-65 signs it through its external
interface with the context `ATLAS-SIGIL-V2-ENVELOPE` and 32 bytes of `rnd`.
Detached signatures use the distinct digest prefix
`ATLAS-SIGIL-V2-SIGN-DETACHED` (section 5.7), so an Ed25519 or ML-DSA
signature from one context cannot be replayed in the other. The envelope
digest prefix changed from the old shared `ATLAS-SIGIL-V2-SIGN` on
2026-12-27; older v2 signed envelopes fail verification and must be
re-signed/re-created.
The CLI supplies fresh OS randomness (hedged, FIPS 204 recommended); library
callers that omit `sign_mldsa_rnd` get the deterministic variant
(`rnd = 0`). A hybrid trailer is valid only if **both** signatures verify.

Legacy Ed25519-only trailer — **102 bytes** (`version 1`, `alg 1`):

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | magic `"ASG2"` |
| 4 | 1 | trailer version `1` |
| 5 | 1 | algorithm `1` = Ed25519 |
| 6 | 32 | signer Ed25519 public key |
| 38 | 64 | Ed25519 signature |

Hybrid Ed25519 + ML-DSA-65 trailer — **5363 bytes** (`version 2`, `alg 2`):

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | magic `"ASG2"` |
| 4 | 1 | trailer version `2` |
| 5 | 1 | algorithm `2` = Ed25519 + ML-DSA-65 |
| 6 | 32 | signer Ed25519 public key |
| 38 | 1952 | signer ML-DSA-65 public key |
| 1990 | 64 | Ed25519 signature |
| 2054 | 3309 | ML-DSA-65 signature |

```text
ed_sig = Ed25519.Sign(ed_seed, digest)
pq_sig = ML-DSA-65.Sign(mldsa_sk, digest, ctx="ATLAS-SIGIL-V2-ENVELOPE",
                        rnd[32])   # OS randomness (hedged) or zero^32 (deterministic)
```

Open rules:

- A signed envelope **requires** the expected signer; the embedded keys alone
  are self-asserted and not trusted. Without an expected signer, open fails
  closed. A hybrid trailer **requires** the full expected public identity
  with an ML-DSA-65 key (`expected_hybrid_signer`); a v1 identity or a bare
  Ed25519 key is rejected.
- **Downgrade protection:** when a v2 expected identity is supplied, a legacy
  Ed25519-only trailer is **refused** by default, so an attacker cannot strip
  the ML-DSA-65 half. Legacy trailers are accepted only when the caller
  explicitly opts in: either supply the bare 32-byte Ed25519 key in
  `expected_signer` (classical-only authentication), or set
  `allow_legacy_signature` alongside a full `expected_hybrid_signer`. In the
  CLI, pass `--allow-legacy-signature` with a v2 `--pub` to accept a legacy
  trailer; it prints a stderr warning. The opt-in widens acceptance: a hybrid
  trailer is still verified as hybrid (both signatures, embedded keys against
  the expected identity) and never downgraded to legacy-only checks.
- The embedded Ed25519 key (and, for hybrid, the embedded ML-DSA-65 key) must
  match the expected identity in constant time; any mismatch is rejected.
- If both expected-signer fields are supplied and their Ed25519 keys disagree,
  open rejects the request as inconsistent.
- An unsigned envelope opened with an expected signer (either field) is
  rejected.
- The signature flag is invalid in seed mode; it is allowed in recipient and
  multi-recipient modes.
- Any failure is detected before the CLI commits plaintext.

Both signatures are always evaluated without short-circuit, so a hybrid
trailer fails closed unless Ed25519 **and** ML-DSA-65 both verify. Signing a
digest with Ed25519 and ML-DSA-65 is a construction choice of this envelope,
not a claim that either algorithm is being used in a novel way.

### 5.6 Recipient identity files

A v2 recipient identity bundles four key pairs: Ed25519 (classical signing),
X25519 (key agreement), ML-KEM-768 (KEM) and ML-DSA-65 (post-quantum
signing). Keygen consumes 160 CSPRNG bytes in the order
`ed_seed(32) || x_secret(32) || mlkem_d(32) || mlkem_z(32) || mldsa_xi(32)`.
The first 128 bytes are exactly the v1 layout, so a v1 identity is simply the
v1 prefix of the same key material.

Secret file `"ASK2"` — **2501 bytes**:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | `"ASK2"` |
| 4 | 1 | version `2` |
| 5 | 32 | Ed25519 seed |
| 37 | 32 | X25519 secret |
| 69 | 2400 | ML-KEM-768 decapsulation key (`s_hat || ek || H(ek) || z`) |
| 2469 | 32 | ML-DSA-65 key-generation seed `xi` |

Public file `"ASP2"` — **3205 bytes**:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | `"ASP2"` |
| 4 | 1 | version `2` |
| 5 | 32 | Ed25519 public key |
| 37 | 32 | X25519 public key |
| 69 | 1184 | ML-KEM-768 encapsulation key |
| 1253 | 1952 | ML-DSA-65 public key |

Legacy v1 bundles are still accepted by decoders: `"ASK1"` version 1 is
**2469 bytes** (offsets 0–2468 above) and `"ASP1"` version 1 is **1253
bytes** (offsets 0–1252 above); decoding them zeroes the ML-DSA fields and
marks the identity as v1 (`has_mldsa = 0`). Encoders write v2 when the
identity has an ML-DSA-65 key and v1 otherwise. ML-DSA-65 public keys are
derived from the seed (`ML-DSA.KeyGen_internal(xi)`) when needed; the full
ML-DSA-65 secret key is held only in memory during signing and wiped after
use.

Decoders require the exact length and matching magic/version for either
version; any other length or version is rejected. Secret key files are written
atomically via a 0600 temporary file and are never printed by the CLI. The
public file is derived separately by keygen and is also written atomically
(with 0600 permissions from the temporary file; users may `chmod 644` it).
Keygen refuses stdout and identical output paths.

### 5.6.1 Encrypted private key files ("ASKE")

A private key can be stored passphrase-wrapped instead of as a plain
`ASK1`/`ASK2` file. This wraps the complete 2501-byte `ASK2` bundle; the
public file is unchanged. Layout — **2574 bytes**:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | `"ASKE"` |
| 4 | 1 | version `1` |
| 5 | 4 | Argon2id memory `m_kib` (LE32) |
| 9 | 4 | Argon2id iterations `t` (LE32) |
| 13 | 4 | Argon2id lanes `p` (LE32) |
| 17 | 16 | Argon2id salt |
| 33 | 24 | XChaCha20-Poly1305 nonce |
| 57 | 2501 | ciphertext of the `ASK2` bundle |
| 2558 | 16 | Poly1305 tag |

```text
key = Argon2id(passphrase, salt, m_kib, t, p -> 32 bytes)
(ciphertext, tag) = XChaCha20-Poly1305.Seal(key, nonce,
                     AAD = header[0..57), plaintext = ASK2(2501))
```

- Passphrase rules are the v2 rules: 16–256 bytes (one trailing LF/CRLF
  stripped from a passphrase file). Argon2id bounds and defaults are the same
  as seed-mode envelopes (8–256 MiB, t 1–64, p 1–16; defaults 64 MiB, t=3,
  p=1).
- Wrapping requires a v2 identity (`has_mldsa = 1`); the plaintext is the
  canonical `ASK2` encoding. Salt and nonce come from the caller's CSPRNG
  (40 bytes: salt || nonce); the CLI draws them fresh from OS randomness.
- Unwrap accepts only the exact magic, version and 2574-byte length, validates
  the header's Argon2id bounds **before** allocating working memory (so an
  untrusted file can request at most 256 MiB), derives the key with the
  header's parameters (all header bytes are AEAD AAD), decrypts, and then
  decodes the plaintext as a v2 identity. Wrong passphrase, any header/body
  tamper, wrong version, invalid parameters or a failed decode all return
  failure with the output identity zeroed; no plaintext is released.
- CLI: `keygen --passphrase-file FILE [--argon2-mem KiB --argon2-time N
  --argon2-lanes N]` writes an `ASKE` private key (mode 0600) instead of
  `ASK2`. `seal --sign-key`, `open --key` and `sign --key` accept an
  optional `--key-passphrase-file FILE` to unlock it. An encrypted key without
  that option is refused with a message naming the option; passing the option
  for an unencrypted `ASK1`/`ASK2` key is rejected so the key's protection
  state is never ambiguous. A legacy `ASK1` key cannot be wrapped (it has no
  ML-DSA-65 key), but it remains usable unwrapped.
- `keywrap --key PRIVATE --passphrase-file NEWPASS --out ENCRYPTED
  [--key-passphrase-file OLDPASS] [--argon2-mem KiB --argon2-time N
  --argon2-lanes N]` encrypts an existing plaintext `ASK2` key, or decrypts
  and re-wraps an existing `ASKE` key under a new passphrase and fresh
  Argon2id parameters/salt/nonce. The output is written atomically (mode 0600)
  only after the new `ASKE` has been built; `--key` and `--out` may be
  the same path for in-place conversion/rekey, which replaces the file only on
  success. Legacy `ASK1` keys are refused (no ML-DSA-65 key to wrap);
  `--out -` and an `--out` path equal to either passphrase file are
  refused, and `keygen` likewise refuses to write over its passphrase file.
- This protects keys at rest only. While a command runs, the unwrapped secret
  identity and passphrase exist in process memory (wiped after use). It is not
  protection against a compromised host or memory disclosure.

### 5.7 Detached signatures (CLI)

`atlas-sigil sign` writes a file in one of the same two signature layouts as
the envelope trailer, under the `"ASS1"` magic:

```text
legacy (102 bytes):
"ASS1" || version(1) || alg(1 = Ed25519) || ed_pub(32) || ed_sig(64)

hybrid (5363 bytes):
"ASS1" || version(2) || alg(2 = Ed25519 + ML-DSA-65) ||
ed_pub(32) || mldsa_pk(1952) || ed_sig(64) || mldsa_sig(3309)

digest   = SHA-512("ATLAS-SIGIL-V2-SIGN-DETACHED" || message)
ed_sig   = Ed25519.Sign(ed_seed, digest)
mldsa_sig = ML-DSA-65.Sign(mldsa_sk, digest,
                           ctx="ATLAS-SIGIL-V2-DETACHED", rnd[32])
# rnd[32] = OS randomness (CLI hedged signing); zero^32 = deterministic
```

`sign` writes the hybrid file for a v2 signing key and the legacy Ed25519-only
file for a v1 key (with a note on stderr). `verify` accepts either exact
length/layout, requires the embedded Ed25519 key (and, for hybrid, the
embedded ML-DSA-65 key) to match `--pub` — hybrid signatures require a v2
public identity — and then checks the signature(s) over the streamed digest.
Both algorithms are always evaluated for hybrid signatures. Exit 0 means
valid; any failure is non-zero. This is hash-then-sign with distinct digest
domains for envelopes (`ATLAS-SIGIL-V2-SIGN-ENVELOPE`) and detached
signatures (`ATLAS-SIGIL-V2-SIGN-DETACHED`) plus distinct ML-DSA contexts,
so neither the Ed25519 nor the ML-DSA half can be replayed across contexts.
Detached signatures created by builds before the 2026-12-27 domain change do
not verify and must be regenerated.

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

**Integration status:** ML-DSA-65 is wired into v2 identities, hybrid envelope
trailers and hybrid detached signatures alongside Ed25519 (sections 5.5–5.7).
The CLI signs with the hedged variant (32 bytes of OS randomness); the library
default remains deterministic (`rnd = 0`) when `sign_mldsa_rnd` is omitted or
all zero, which reproducible tests use. Legacy Ed25519-only trailers and
detached signatures remain readable. The hybrid signature composition and
the from-scratch ML-DSA-65 implementation were included in the two outside
source reviews (2026-12-27); review notes such as secret-dependent operations
in ML-DSA and XChaCha20-Poly1305 not being key-committing remain documented
limits (`docs/CRYPTO.md` section 8). They are not audited.

## 6. Failure behaviour and resource use

- The library API (`sg2_seal_fd`, `sg2_open_fd`) is fd-based. Callers supply
  CSPRNG randomness; the CLI reads from the OS random source. `sg2_open_fd`
  is fail-closed for every output kind: decrypted plaintext is always staged
  in an unlinked `tmpfile()` and copied to `out_fd` only after the whole
  envelope and optional signature trailer verify. On failure `out_fd` is never
  written, so pre-existing data (even for a seekable regular file positioned
  mid-stream) is preserved; this replaces the earlier `ftruncate` rollback
  that could destroy an existing file's tail. The CLI additionally stages
  file output in a named temporary beside the target and commits by atomic
  rename; tracked staging temporaries are unlinked from a signal handler on
  `SIGINT`/`SIGTERM`/`SIGHUP`. The `tmpfile()` staging file is unlinked
  immediately but its blocks may persist on disk until reused (forensic
  caveat).
- Memory: fixed 1 MiB input and 1 MiB output buffers for chunking, plus
  Argon2id working memory of `m` KiB (8–256 MiB) in seed mode only. Working
  memory is wiped before free.
- Limits: 1 MiB chunks, 32-bit chunk counter, passphrase 16–256 bytes,
  Argon2id bounds above, 1–16 recipients in multi-recipient mode (header up
  to 18706 bytes). Header-declared Argon2 memory is capped at 256 MiB to
  bound work from untrusted files; multi-recipient open tries at most 16
  X25519 + ML-KEM-768 slot derivations before failing.
- Fail-closed cases include: short/oversized keys, wrong passphrase/recipient,
  bad header magic/version/suite/mode/flags/chunk size/reserved, invalid
  Argon2id parameters, non-canonical ML-KEM keys, low-order X25519 keys,
  truncated headers/records/trailer, bad tags, trailing bytes, wrong expected
  signer (Ed25519, ML-DSA-65 or full identity), inconsistent expected signers,
  hybrid trailer without a full v2 expected identity, legacy trailer for a v2
  expected identity (downgrade protection), expected hybrid identity without
  an ML-DSA-65 key, encrypted key file with bad magic/version/length/Argon2id
  bounds, wrong key passphrase, tampered key header/ciphertext/tag, encrypted
  key used without `--key-passphrase-file`, `--key-passphrase-file` used with
  a plaintext key, keywrap on a legacy `ASK1` key, keywrap with wrong old
  passphrase or bad output paths/parameters, multi-recipient count 0/over max,
  multi-recipient tamper in any header slot, multi-recipient wrong key,
  signed envelope without expected signer, unsigned envelope with expected
  signer, and I/O errors.
- The legacy `encrypt`/`decrypt` commands and their v0/v0.1 format are
  unchanged; v2 shares no wire format with them. `open` accepts only v2
  binary envelopes (use `decrypt` for legacy text).

## 7. CLI summary (v0.9.0)

```text
atlas-sigil encrypt --seed-file FILE [--in FILE] [--out FILE]
atlas-sigil decrypt --seed-file FILE [--in FILE] [--out FILE]

atlas-sigil keygen --out PRIVATE --pub PUBLIC [--force]
                 [--passphrase-file FILE] [--argon2-mem KiB]
                 [--argon2-time N] [--argon2-lanes N]

atlas-sigil keywrap --key PRIVATE --passphrase-file NEWPASS
                 --out ENCRYPTED [--key-passphrase-file OLDPASS]
                 [--argon2-mem KiB] [--argon2-time N] [--argon2-lanes N]

atlas-sigil seal --seed-file FILE [--in FILE] [--out FILE]
                 [--argon2-mem KiB] [--argon2-time N] [--argon2-lanes N]
atlas-sigil seal --pub PUBLIC [--pub PUBLIC ...]
                 [--sign-key PRIVATE [--key-passphrase-file FILE]]
                 [--in FILE] [--out FILE]
atlas-sigil open (--seed-file FILE | --key PRIVATE
                 [--key-passphrase-file FILE]
                 [--pub SIGNER [--allow-legacy-signature]])
                 [--in FILE] [--out FILE]

atlas-sigil sign --key PRIVATE [--key-passphrase-file FILE]
                 [--in FILE] [--out FILE]
atlas-sigil verify --pub PUBLIC --sig SIG [--in FILE]
                 [--allow-legacy-signature]

atlas-sigil inspect [--in FILE]
atlas-sigil hash [--in FILE]
atlas-sigil bench
atlas-sigil --status [--json]
atlas-sigil --version
atlas-sigil --help
```

- `seal --seed-file` reads a passphrase file (16–256 bytes, one trailing
  LF/CRLF stripped). `--argon2-*` options apply only to seed mode and are
  rejected with `--pub`.
- `keygen` writes v2 identities (`ASK2`/`ASP2`, with ML-DSA-65 keys).
  It refuses to replace an existing `--out` or `--pub` file unless
  `--force` is passed (exit non-zero, existing files unchanged).
  With `--passphrase-file`, the private key is written as a 2574-byte
  encrypted `ASKE` file (Argon2id + XChaCha20-Poly1305); `--argon2-*` options
  are accepted only with `--passphrase-file`.
- The legacy `encrypt` command prints a stderr warning that the legacy format
  is cryptographically broken (32 known plaintext bytes recover its key);
  `decrypt` remains available for existing legacy messages.
- `keywrap` converts an existing plaintext v2 key to `ASKE` or rekeys an
  encrypted key (`--key-passphrase-file` unlocks the old key); `--key` and
  `--out` may be the same path, the write is atomic, legacy `ASK1` input is
  refused, and `--out` may not be `-` or a passphrase file.
- `seal --pub` uses recipient mode; two or more `--pub` options use
  multi-recipient mode (up to 16 recipients; any listed recipient private key
  opens). `--sign-key` adds a hybrid Ed25519 + ML-DSA-65 trailer for v2 keys
  (a legacy v1 key produces an Ed25519-only trailer with a note on stderr).
  `--key-passphrase-file` unlocks an encrypted signing key.
- `open --key` works for recipient and multi-recipient envelopes (one
  private key is tried against every slot). It requires `--pub` for signed
  envelopes and rejects `--pub` on unsigned ones. With a v2 public identity, a legacy Ed25519-only trailer is
  refused by default (downgrade protection); `--allow-legacy-signature`
  explicitly accepts it with a stderr warning while hybrid trailers still
  verify normally. A v1 public identity only verifies legacy trailers.
  `--key-passphrase-file` unlocks an encrypted recipient key.
- `sign` writes hybrid detached signatures for v2 keys (legacy Ed25519-only
  for v1 keys) and accepts `--key-passphrase-file` for an encrypted key.
  `verify` accepts both, but a v2 public identity requires a hybrid signature
  unless `--allow-legacy-signature` is passed (warning printed).
- Encrypted private keys are unlocked by `seal --sign-key`, `open --key` and
  `sign --key` with `--key-passphrase-file`; omitting it when the key is
  encrypted fails closed, and supplying it for a plaintext key is an error.
- `--in -` / omitted reads stdin; `--out -` / omitted writes stdout. For
  `open` to stdout, plaintext is staged in an unlinked temporary file and
  copied only after verification succeeds.
- Outputs are staged in the destination directory and renamed atomically.
  No command writes its output over a key, seed/passphrase file, recipient
  public key, or (for `sign`) its input; path collision checks compare both
  literal names and device/inode so aliases such as `./key` or symlinks are
  refused. `seal`/`open` (and legacy `encrypt`/`decrypt`) may still operate in
  place over `--in`, and `keywrap` may replace `--key` in place.
- `inspect` reads only the v2 header and prints `envelope: v2`, `mode`
  (`seed`/`recipient`/`multi`), `signed` (`yes`/`no`), `recipients` (for
  recipient/multi modes) and `header-bytes`. It enforces the fixed header
  fields, rejects the signed flag in seed mode, validates the multi-
  recipient count and requires the complete header; it does not decrypt,
  verify signatures, or authenticate the payload.
- `hash` prints SHA-256, SHA3-256, SHA-512 and BLAKE2b-512 lines for the
  input stream.
- `bench` prints measured portable-C99 timings (ML-KEM-768, X25519, Ed25519,
  ML-DSA-65, XChaCha20-Poly1305, SHA-256, SHA3-256, default Argon2id).
- `--status --json` keeps the existing fields and adds
  `"envelope":"constellation-0x02"`; plain `--status` adds an `envelope:`
  line. `stage` remains `prototype` until external review exists.

## 8. Known limits (honest status)

- **Not audited.** Two outside source reviews (ChatGPT and Claude,
  2026-12-27) examined a trimmed source archive and reproduced several issues;
  their confirmed findings were fixed, but this is not a security audit and no
  formal side-channel review has been performed. The consolidated truth sheet
  and known-limits register are in [AUDIT_SCOPE.md](AUDIT_SCOPE.md).
- **`inspect` reports unauthenticated header metadata.** It validates the
  fixed header fields and header length, but any header can be forged; its
  output is not evidence that an envelope is genuine or decryptable.
- **Not formally verified.** Constant-time discipline exists in places (tag
  compare, X25519/Ed25519 field/scalar routines, ML-KEM comparison/select,
  ML-KEM modular reduction/packing made branchless after review), but there
  is no formal side-channel audit; compilers, CPU caches and the Argon2id
  memory access pattern are not analysed here. The ML-DSA-65 review note about
  secret-dependent `%`/branches was not reproduced as a timing attack and is
  not claimed to be fully constant-time. See [HARDENING.md](HARDENING.md) for
  the sanitizer, fuzz, static-analysis and constant-time review notes.
- **Legacy v0/v0.1 is cryptographically broken, not merely weak.** The
  keystream construction is unchanged from v0 to v0.1; 32 bytes of known
  plaintext recover the key material and allow decryption and forgery. The CLI
  prints a warning on `encrypt`/`decrypt`; the commands remain only so
  existing legacy files and the legacy GUI flow keep working.
- **Signature domain change is breaking.** Envelopes and detached signatures
  created before 2026-12-27 used one shared `ATLAS-SIGIL-V2-SIGN` digest
  prefix; they now use `ATLAS-SIGIL-V2-SIGN-ENVELOPE` and
  `ATLAS-SIGIL-V2-SIGN-DETACHED`. Old signatures and signed envelopes fail
  closed and must be regenerated/re-signed. This was deliberate to close the
  cross-context Ed25519 replay finding.
- **XChaCha20-Poly1305 is not key-committing.** In principle a ciphertext can
  be crafted that authenticates under more than one key; the envelope binds
  keys to headers and recipient slots, but do not treat successful
  authentication as proving which key was intended.
- **ML-KEM private-key hash check is skipped at decapsulation.** The FIPS 203
  check that `dk` embeds `H(ek)` is not performed on decapsulation; malformed
  private keys are not rejected there. Private keys produced by `keygen` are
  consistent, and private-key files are protected by file permissions or
  `ASKE` encryption.
- **Accepted legacy trailers give classical-only authentication.** With
  `--allow-legacy-signature` (or the library opt-in), a legacy Ed25519-only
  trailer is accepted for a v2 identity and does not prove possession of the
  ML-DSA-65 key. Because signing needs only the envelope bytes, an Ed25519 key
  holder can sign an envelope produced by someone else without decrypting it;
  signatures authenticate the signer and bytes, not that the signer could
  decrypt.
- **Passphrase strength still matters** in seed mode even with Argon2id; the
  64 MiB default raises attacker cost but does not create entropy.
- **Untrusted envelopes can request up to 256 MiB and t=64 Argon2id work.**
  The bounds are enforced before allocation, but a hostile seed-mode header can
  still demand roughly 45 s of CPU and 256 MiB of memory on the development
  machine (measured by the outside reviewer). This is bounded local resource
  exposure, not a memory-safety issue; CLI users opening untrusted files in
  seed mode should expect that cost or sandbox the command.
- **Encrypted private key files protect keys at rest only.** Unlocking uses
  Argon2id (default 64 MiB, t=3; about 0.8 s on the development machine) and
  XChaCha20-Poly1305; a weak passphrase remains weak, and a compromised host
  or memory disclosure sees the unwrapped key. `keywrap` can encrypt an
  existing v2 key or change an encrypted key's passphrase (in place is
  allowed), but legacy `ASK1` keys cannot be wrapped and plaintext
  `ASK1`/`ASK2` keys remain supported for compatibility.
- **Multi-recipient mode (v0.9) is new and unaudited.** It caps recipients at
  16, adds 1168 bytes of header per recipient, and open tries slots
  sequentially (cost grows linearly with recipient count). Recipient public
  keys are not stored, but the recipient count is visible; all recipients
  share one content key, so compromise of one recipient's key plus its wrapped
  key does not reveal other recipients' secrets (each slot has its own
  X25519 + ML-KEM-768 ephemeral exchange), though a future break of the chunk
  AEAD would affect all recipients. Signatures cover the whole header.
  Slot matching stops at the first slot that authenticates, so a local observer
  who can time `open` can learn the index of the matching slot (the recipient
  count and slot order are not hidden; identities are not stored). Multi-
  recipient envelopes may use encrypted `ASKE` recipient and signer keys; the
  keys are unlocked into process memory for the command as with other modes,
  and a wrong or missing key passphrase fails closed.
- **Downgrade protection is CLI/library policy, not a new wire version.** A
  v2 public identity refuses legacy Ed25519-only trailers and detached
  signatures by default; accepting them requires the explicit
  `--allow-legacy-signature` CLI flag (or the `allow_legacy_signature` /
  bare `expected_signer` library opt-in) and gives up post-quantum sender
  authentication for those messages only. Passing the flag never disables
  verification of hybrid signatures.
- **Hedged versus deterministic ML-DSA-65.** The CLI uses hedged ML-DSA-65
  signing with fresh OS randomness for every seal/sign operation; the library
  default is the deterministic variant (`rnd = 0`) unless `sign_mldsa_rnd` is
  supplied. Reproducible tests pin the deterministic path. Hedging with good
  randomness is a fault-injection countermeasure, not a proof against all
  side-channel or fault attacks.
- **Key seeding:** a v2 identity stores a 32-byte ML-DSA-65 seed (like the
  Ed25519 seed and ML-KEM `d`/`z`), so identity files are seed-based rather
  than expanded-key based. Compromise of an identity file compromises all four
  key pairs; this is the same trust model as v1.
- **ML-DSA-65 performance and size:** hybrid signatures add 3309 + 1952 = 5261
  bytes to each signed envelope or detached signature. On the development
  machine (portable C99, see `bench`) ML-DSA-65 keygen/sign/verify are on the
  order of 1–2 ms each, so hybrid signing is visibly slower than Ed25519-only
  signing but remains interactive.
- **No independent v2 vectors exist.** The format is our own, tested against
  itself and by negative tests. Review the code before trusting it.
- **GUI** exposes the legacy v0.1 flow and v2 Seal/Open/Sign/Verify/Keys/
  Inspect pages. Like the CLI it is unaudited, v2 signing requires an ASK2 or
  ASKE key, and legacy ASK1 keys cannot sign in the GUI.
- **Argon2id default cost** was measured on the development machine
  (see `./atlas-sigil bench`); tune `--argon2-mem` / `--argon2-time` for
  your hardware and threat model within the accepted bounds.
