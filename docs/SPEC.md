# ATLAS-Sigil working specification

**Status:** working specification for the legacy v0/v0.1 text format **and**
the additive v2 "Constellation" envelope (format `0x02`). Version 0.9.0 ships
from-scratch primitives, the v2 CLI commands with hybrid Ed25519 + ML-DSA-65
signatures and multi-recipient envelopes, and the unchanged legacy CLI/GUI flow. `encrypt`/`decrypt` still emit and read the legacy format; legacy
`0x00` envelopes remain decryptable. **The legacy format is cryptographically
broken** (32 bytes of known plaintext recover its key) and is kept only for
compatibility with existing files and the legacy GUI flow. Two outside source
reviews (ChatGPT and Claude, 2026-12-27, trimmed source archive) were triaged
and their confirmed findings fixed; this is not an audit and v2 is still not
for real secrets. The complete v2 cryptographic specification, vector
provenance and CLI details live in [CRYPTO.md](CRYPTO.md). The audit scope,
threat model, evidence matrix and known-limits register live in
[AUDIT_SCOPE.md](AUDIT_SCOPE.md).

## 1. Roles

| Role | Representation |
| --- | --- |
| Seed (secret) | String of 84 allowed characters |
| Plaintext message | Arbitrary bytes, `0x00`–`0xFF` |
| Ciphertext (transport) | Bytes written as **2 characters per byte** |

The seed is the secret. Plaintext is not restricted to any alphabet. Internally
the algorithm works on real 8-bit bytes; the 2-character form is only the
external clothing of ciphertext bytes.

## 2. Seed alphabet — 84 characters

Exact alphabet, in order:

```text
ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+[]{};:,.
```

| Class | Characters | Count |
| --- | --- | ---: |
| Capital letters | `A–Z` | 26 |
| Small letters | `a–z` | 26 |
| Numbers | `0–9` | 10 |
| Special symbols | `! @ # $ % ^ & * ( ) - _ = + [ ] { } ; : , .` | 22 |
| **Total** | | **84** |

Rules:

- The seed is case-sensitive and may use any mix of the four classes.
- **Seed length:** generated seeds are **32 characters** (~205 bits);
  accepted length remains **8–32 characters** for compatibility. This is a
  prototype setting, not a final security claim.
- Seeds shorter than 32 characters have less entropy: an 8-character seed is
  only about 51 bits and is easy to brute-force. Short manually entered seeds
  are for learning and testing only and must never protect real secrets; a
  final version will need a slow KDF and a longer minimum.
- Random seed generation selects uniformly over all 84 characters (rejection
  sampling to avoid modulo bias).
- The seed is secret: never printed in errors, logs, argv or status files.

## 3. Byte and ciphertext representation

Message bytes are arbitrary 8-bit values:

```text
plaintext bytes:  0x00 .. 0xFF   (256 values)
```

Ciphertext bytes are displayed/transferred as **two characters per byte**,
using only three character types (the 62-character alphabet):

```text
ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789
```

| Property | Value |
| --- | --- |
| Byte alphabet | `A–Z`, `a–z`, `0–9` (62 characters) |
| Chars per byte | 2 |
| Possible pairs | 62 × 62 = 3,844 |
| Valid byte codes | 256 |
| Invalid pairs | Rejected fail-closed on decode |

### Pair mapping (locked in v0)

Number the pairs in order: pair index `p = first_index × 62 + second_index`,
where each index is the character's position in the 62-character alphabet.

- **Encode** byte `b` (0–255): `p = 15 × b`; emit `alphabet[p / 62]` then
  `alphabet[p % 62]`.
- **Decode** two characters: compute `p`; valid only if `p % 15 == 0` and
  `p / 15 <= 255`. Otherwise reject.

Why 15: it is coprime with 62 × 62 = 3,844, so the 256 values `15 × b` are
spread across all 62 characters instead of clustering on a few. Some examples:

```text
byte   0  -> AA
byte   1  -> AP
byte 111  -> a1
byte 132  -> f6
```

## 4. Sigil Core v0 (locked)

The core is a 32-byte permutation built only from add, rotate and xor.

- **State:** four 64-bit words `s0, s1, s2, s3` (32 bytes total).
- **Rounds:** 16.
- **Rotation amounts:** 17, 23, 31, 41 (public constants; distinct, not
  multiples of 8).
- **Round constants:** `K[r] = 0x9E3779B97F4A7C15 × (r + 1) mod 2^64`, for
  `r = 0..15`. The base constant is `floor(2^64 / φ)` (golden ratio); it is
  public and carries no secret.
- **Byte order:** input and output bytes are loaded/stored as four 64-bit
  **little-endian** words.

```text
mix(x, y, r):
    x = x + y            (mod 2^64)
    y = rotl64(y XOR x, r)

round r:
    mix(s0, s1, 17)
    mix(s2, s3, 23)
    s0 = s0 XOR K[r]
    s2 = s2 + K[r]
    mix(s0, s3, 31)
    mix(s2, s1, 41)
    (s0, s1, s2, s3) = (s1, s2, s3, s0)     # rotate words
```

`core(input[32]) -> output[32]`:

```text
load four little-endian words
for r in 0..15: round r
store four little-endian words
```

Every step is invertible (add, xor with a public constant, rotate, word
shuffle), so the core is a permutation. Keystream and tag use only the forward
direction, so decryption never needs inverse rounds. No lookup tables and no
data-dependent branches or indices.

## 5. v0.1 engine (implemented in prototype)

### 5.1 Seed to keys

Both format versions absorb `M = [len] || s` (`1 + len` bytes,
`8 <= len <= 32`) in zero-padded 32-byte blocks: starting from the version's
IV, for each block `state = core(state XOR block)`. The envelope version
selects which key derivation runs.

#### Legacy v0 KDF (format version 0x00)

- `IV_KDF` = 32-byte ASCII `atlas-sigil-v0-kdf-iv`, padded with zero bytes.
- Start `state = IV_KDF` and absorb `M` as above.
- `LABEL_ENC` = 32-byte ASCII `atlas-sigil-v0-enc`, zero-padded.
- `LABEL_MAC` = 32-byte ASCII `atlas-sigil-v0-mac`, zero-padded.
- `K_enc = core(state XOR LABEL_ENC)` and `K_mac = core(state XOR LABEL_MAC)`.

This path is kept only so legacy `0x00` ciphertext still decrypts. It is used
by neither new encryptions nor format `0x01` decryption.

#### v0.1 seed-driven recipe (format version 0x01)

`0x01` is the Candidate C recipe. It keeps the same seed absorption, then
executes one instruction per seed character in two passes. `alpha_index(c)` is
the character's position `0..83` in the seed alphabet; `state[i]` is a byte of
the 32-byte state.

`lane_op(state, op, operand, step)` changes the state as follows:

- Select 64-bit little-endian lanes `a = operand mod 4` and
  `b = floor(operand / 4) mod 4`; if `a == b`, set `b = (a + 1) mod 4` so a
  swap always touches two distinct lanes. Let `x`, `y` be the lane values.
- `c = (0x9E3779B97F4A7C15 × (step + 1) + 0xD1B54A32D192ED03 × (operand + 1)) mod 2^64`.
- Run the fixed opcode `op mod 8`:

| Opcode | Instruction |
| ---: | --- |
| 0 | `x = x XOR c` |
| 1 | `x = x + c` |
| 2 | `x = rotl64(x, (operand mod 63) + 1) XOR c` |
| 3 | `x = x XOR y` |
| 4 | `x = x + (rotr64(y, 17) XOR c)` |
| 5 | swap `x` and `y` |
| 6 | `state = core(state)` (whole-state mix; done) |
| 7 | `x = x XOR (rotl64(y, 29) + c)` |

- Except for opcode 6, store `x` and `y` back into lanes `a` and `b`.
- All additions in these instructions are modulo `2^64`.

Recipe:

1. `IV_RECIPE` = 32-byte ASCII `atlas-sigil-recipe-v1-iv`, zero-padded. Start
   `state = IV_RECIPE` and absorb `M` as above.
2. **Forward pass**, `i = 0..len-1` with `idx = alpha_index(s[i])`:
   `lane_op(state, (idx + i) mod 8, floor(idx / 8) + i, step = i)`.
   After every odd `i` (0-based), `state = core(state)`. After the pass, one
   more `state = core(state)`.
3. **Reverse pass**, `k = 0..len-1` and `i = len - 1 - k` with
   `idx = alpha_index(s[i])`:
   - `x = idx XOR state[(13k + 1) mod 32]`
   - `operand = floor(idx / 8) XOR (state[(5k + 7) mod 32] AND 3)`
   - `lane_op(state, x mod 8, operand, step = i + 64)`
   - After every odd `k`, `state = core(state)`. After the pass, one more
     `state = core(state)`.
4. Domain-separated output keys:
   - `LABEL_ENC` = 32-byte ASCII `atlas-sigil-v0.1-enc`, zero-padded.
   - `LABEL_MAC` = 32-byte ASCII `atlas-sigil-v0.1-mac`, zero-padded.
   - `K_enc = core(state XOR LABEL_ENC)` and
     `K_mac = core(state XOR LABEL_MAC)`.

The recipe is public and deterministic: the same seed always yields the same
keys, and every instruction is part of the chain. The opcode table is fixed and
bounded by the 32-character seed limit, so there is no secret-dependent
unbounded work. This is still a fast key derivation, not a slow password KDF.
Security of the prototype is bounded by the seed entropy.

### 5.2 Nonce and keystream

- Every message gets a fresh **16-byte nonce** from the OS random source. The
  nonce is not secret and travels with the ciphertext. Never reuse a nonce
  with the same seed.
- Keystream block `i` (counter `i` starts at 0, 64-bit little-endian):
  `ks_block_i = core(K_enc XOR (nonce || counter_le64 || "SIGILKS0"))`, where
  the parts are 16 + 8 + 8 = 32 bytes.
- Encrypt: `ct[j] = pt[j] XOR ks_block_(j/32)[j%32]`.
- Decrypt: identical XOR. Messages longer than one block increment the
  counter for each 32-byte block.

### 5.3 Authentication tag

- Tag length: 16 bytes.
- Start `state = K_mac`.
- Absorb the ciphertext in 32-byte blocks; the final partial block is
  zero-padded. For each block: `state = core(state XOR block)`. (An empty
  ciphertext absorbs no blocks.)
- Final block: `nonce (16) || ct_len_le64 (8) || "SIGILTG0" (8)`
  (`ct_len_le64` = ciphertext length in bytes, 64-bit little-endian).
  Compute `tag_full = core(state XOR final_block)`; tag = first 16 bytes.
- Decryption recomputes the tag and compares it in constant time. Wrong seed,
  changed nonce, changed ciphertext, changed length or truncated text must be
  rejected before releasing plaintext.

### 5.4 Wire envelope

Binary payload, before pair encoding:

```text
offset  size  field
0       2     magic "AS"
2       1     version: 0x00 legacy v0, 0x01 v0.1
3       16    nonce
19      N     ciphertext
19+N    16    tag
```

New encryptions write version `0x01`. The decoder accepts `0x00` and `0x01`,
uses the matching key derivation from section 5.1, and rejects unknown
versions before releasing plaintext. A version/format mismatch still fails
authentication. A decoded payload shorter than 35 bytes is rejected. Total
payload length is 35 + N.

Text output is the payload encoded with the pair mapping (2 characters per
byte, no separators required). Decoder skips ASCII whitespace and rejects any
other invalid character or pair.

### 5.5 CLI (implemented in prototype)

- `atlas-sigil encrypt --seed-file FILE [--in FILE] [--out FILE]` and
  `atlas-sigil decrypt --seed-file FILE [--in FILE] [--out FILE]`.
- Seed is read from `--seed-file` (8–32 characters, one trailing newline
  ignored), **never** from argv, logs or status output.
- `--in` / `--out` default to stdin/stdout; `-` means the same. File outputs
  are written to a temporary file and renamed on success; decrypted plaintext
  is released only after tag verification succeeds.
- Any invalid seed character/length, invalid pair, bad payload, wrong tag,
  I/O error or short read fails with a non-zero exit; no partial plaintext
  file is left behind. Encrypting to stdout is streamed and may leave a
  partial prefix if an I/O error occurs; decrypting to stdout releases
  nothing until the tag verifies.

### 5.6 Desktop GUI (implemented in prototype)

- Binary `atlas-sigil-gui` is a native GTK3 front end linked directly against
  the Sigil engine through `src/message.c`; it never shells out to the CLI.
- The seed card accepts 8–32 characters from the 84-character seed alphabet
  and hides the entry by default. **Show** toggles visibility, **Random**
  generates 32 uniformly random seed characters from the OS random source, and
  **Copy** copies the seed. The seed stays in process memory and is never
  passed in argv or written to logs or status files.
- **Encrypt** takes plaintext text, encrypts with a fresh random nonce and
  shows pair-encoded ciphertext. **Copy ciphertext** copies it and **Send to
  Decrypt** moves it to the Decrypt tab.
- **Decrypt** accepts ciphertext with ASCII whitespace, verifies the tag before
  showing anything, and rejects a wrong seed, tampering or truncation
  fail-closed. Valid UTF-8 plaintext is shown as text; other bytes are shown
  as a labelled hex view and the copy action copies that hex representation.
- `Ctrl+Enter` runs the action for the active tab. GUI and CLI share the same
  wire envelope, so ciphertext is interoperable in both directions.
- Desktop packaging lives in `data/atlas-sigil.desktop` (template) and
  `data/atlas-sigil.svg`. `make install` substitutes the absolute installed
  GUI path for `@EXEC@` in both `Exec` and `TryExec`, so launchers such as
  Rofi find the app even when the compositor's `PATH` omits `~/.local/bin`.
  It installs the GUI and launcher when GTK3 is available, and otherwise
  installs only the CLI.
- The GUI displays the prototype warning on every window.

#### 5.6.1 v2 workspace, theme and animation

- The window is a sidebar of seven pages — **01 Legacy**, **02 Seal**,
  **03 Open**, **04 Sign**, **05 Verify**, **06 Keys**, **07 Inspect** —
  with a custom header (animated sigil logo, title, "LIVE · NOT AUDITED"
  pill), status bar and prototype warning. The legacy page keeps the seed
  card, Encrypt/Decrypt tabs, Copy, Send to Decrypt, `Ctrl+Enter` and the
  binary hex view.
- A Cairo backdrop draws sparse glyph columns (at most 16 × 8), 20 nodes and
  29 edges, a perspective floor grid, holographic rings, a scan sweep and a
  decaying action pulse. It runs at about 20 fps (`50 ms` timer), only
  queues redraws while mapped, is removed on window destroy, and is disabled
  when `ATLAS_SIGIL_STATIC` is set and not `0`, or when
  `gtk-enable-animations` is false.
- **Keys** generates a plain ASK2 or ASKE-wrapped identity (passphrase
  16–256 bytes; Argon2id defaults 64 MiB / 3 passes / 1 lane, accepted range
  m 8192–262144, t 1–64, p 1–16). The private file is written mode 0600 and
  the public file mode 0644, public first, removing the public file if the
  private commit fails. Key inspection shows ASKE/ASK1/ASK2/ASP1/ASP2
  metadata and SHA-256 fingerprints without displaying secret material.
- **Seal** takes one recipient identity per line (1 → recipient mode,
  more → multi-recipient mode, up to 16), or a 16–256 byte passphrase. An
  optional sign card signs with a fresh 32-byte `pq_rnd`; it requires an
  ASK2/ASKE key.
- **Open** stages plaintext in a temporary 0600 file and publishes it
  atomically; the first 256 KiB is previewed (hex for binary) with a note
  when truncated. With an ASP2 expected signer the GUI requires the hybrid
  trailer by default; when the user ticks allow-legacy it enables
  `allow_legacy_signature` in the engine, which accepts a legacy
  Ed25519-only trailer as well but still verifies hybrid trailers normally.
  ASP1 identities accept only legacy trailers.
- **Sign** always produces a detached hybrid Ed25519 + ML-DSA-65 signature
  (5363 bytes) over `SHA-512("ATLAS-SIGIL-V2-SIGN-DETACHED" || file)` using
  fresh OS randomness; legacy ASK1 keys are refused. **Verify** refuses a 102-byte
  legacy signature for an ASP2 identity unless allow-legacy is ticked, and
  rejects hybrid signatures for ASP1 identities.
- **Inspect** parses the v2 header only (format `0x02`), validates magic,
  suite, mode, flags, chunk size/reserved and recipient count like the CLI,
  and states that payload and signature are not authenticated; legacy files
  are reported as unsupported.
- Every file output goes through a staging temporary in the destination
  directory (`mkstemp`, mode, write, `fsync`, close, atomic `rename`);
  abort or error removes the temporary. Existing outputs require explicit
  confirmation before replacement, and an output may not collide with its
  input, key or signer path.
- GUI tests cover `--version` / `--help` and were exercised manually under
  Xvfb through keygen, seal, open, sign, verify, inspect, legacy round-trip
  and the overwrite dialog.

### 5.7 Prototype limits

- The KDF is fast; seeds shorter than 32 characters have less entropy, with 8
  characters providing only about 51 bits. Random generates 32 characters.
- **The v0/v0.1 format is cryptographically broken, not merely weak.** The
  keystream construction is unchanged between v0 and v0.1; 32 bytes of known
  plaintext recover the key material and allow decryption and forgery. The CLI
  `encrypt`/`decrypt` commands print a warning and are kept only for
  compatibility with existing files and the legacy GUI flow.
- Not audited, not constant-time everywhere. The outside reviews (2026-12-27)
  were source reviews, not an audit or a formal side-channel proof. Treat v0.1
  as a broken legacy format and v2 as an unaudited experiment.

## 6. v2 "Constellation" envelope (format 0x02)

v2 is a separate binary format used by the new `keygen`, `seal`, `open`,
`sign` and `verify` commands. It does not change the legacy text format in
sections 1–5. Full byte-level details and test-vector provenance are in
[CRYPTO.md](CRYPTO.md); the summary here is for orientation.

- **Primitives:** from-scratch SHA-256/512, HMAC, HKDF-SHA512, SHA-3/SHAKE,
  ChaCha20/HChaCha20/Poly1305/XChaCha20-Poly1305, BLAKE2b, Argon2id, X25519,
  Ed25519, ML-KEM-768 and ML-DSA-65. No external crypto library is linked into
  the engine.
- **Header:** 14-byte fixed header: magic `"AS"`, version `0x02`, suite
  `0x01`, mode (`0x01` seed / `0x02` recipient / `0x03` multi-recipient),
  flags (bit 0 = signed),
  `LE32` chunk size (must be `1048576`), `LE32` reserved (must be `0`).
  Unknown versions, suites, modes, flags or sizes are rejected.
- **Seed/passphrase mode (header 46 bytes):** passphrase **16–256 bytes**
  (legacy 8–32-character seeds remain for `encrypt`/`decrypt` only),
  16-byte random salt, Argon2id parameters `m` (8–256 MiB, default 64 MiB),
  `t` (1–64, default 3), `p` (1–16, default 1), `m >= 8p`.
  `master = Argon2id(passphrase, salt, m, t, p)`;
  `key = HKDF-SHA512(salt = full header, IKM = master, info = "ATLAS-SIGIL-V2 seed")`.
- **Recipient mode (header 1134 bytes):** ephemeral X25519 public key (32) and
  ML-KEM-768 ciphertext (1088). Seal performs fresh ephemeral X25519 plus
  ML-KEM-768 encapsulation; `key = HKDF-SHA512(salt = full header,
  IKM = ss_x25519 || ss_mlkem, info = "ATLAS-SIGIL-V2 recipient")`.
  All-zero X25519 shared secrets and non-canonical ML-KEM encapsulation keys
  are rejected. Per-message ephemeral keys give forward secrecy for the
  transport key exchange; breaking the envelope requires breaking both
  X25519 and ML-KEM-768.
- **Multi-recipient mode (header 18 + 1168·n bytes, 1–16 recipients):**
  fixed header (mode `0x03`), `LE32` recipient count `n`, then `n` entries of
  1168 bytes: `epk(32) || mlkem_ct(1088) || wrapped_ck(32) || tag(16)`.
  A random 32-byte content key `CK` encrypts the chunk stream (same chunk
  framing/AAD with the full header). Let `A` be the complete header with all
  `wrapped_ck`/`tag` fields zeroed; per slot `i`,
  `kek || nonce = HKDF-SHA512(salt = A, IKM = ss_x25519_i || ss_mlkem_i,
  info = "ATLAS-SIGIL-V2 multi-wrap", L = 56)` and
  `(wrapped_ck, tag) = XChaCha20-Poly1305.Seal(kek, nonce, AAD = A, CK)`.
  On open, the recipient private key is tried against each slot in order
  (ML-KEM implicit rejection and the wrapped-key tag fail closed); the first
  slot that authenticates yields `CK`. Because chunk AAD is the full header,
  any tamper in any slot fails for every recipient. Recipient public keys are
  not stored; the recipient count is visible. Signatures are allowed.
- **Chunked AEAD:** plaintext is split into 1 MiB chunks. Each record is
  `LE32(ct_len) || ciphertext || tag(16)`. `ct_len < 1048576` marks the
  final record, so exact multiples of 1 MiB end with an extra empty final
  record. Nonce = `"ATLAS-V2-CHUNK!!"` (16) || final flag (1) || three zero
  bytes || `LE32(chunk_index)`. AAD = full header || `LE64(chunk_index)` ||
  final flag. Reordering, duplication, truncation, extension and any tamper
  fail closed.
- **Optional sender signature (recipient and multi-recipient modes):** hybrid Ed25519 +
  ML-DSA-65 trailer (5363 bytes: `"ASG2" || version(2) || alg(2) ||
  ed_pub(32) || mldsa_pk(1952) || ed_sig(64) || mldsa_sig(3309)`) by default;
  legacy 102-byte Ed25519-only trailers
  (`"ASG2" || version(1) || alg(1) || ed_pub(32) || sig(64)`) remain readable.
  Both sign `SHA-512("ATLAS-SIGIL-V2-SIGN-ENVELOPE" || envelope bytes before
  trailer)`; ML-DSA-65 uses context `ATLAS-SIGIL-V2-ENVELOPE` with 32 bytes
  of `rnd` (CLI: fresh OS randomness / hedged; library default: all-zero
  deterministic). Detached signatures use the distinct domain
  `ATLAS-SIGIL-V2-SIGN-DETACHED` (CRYPTO.md §5.7), so an Ed25519 signature
  from one context cannot be replayed in the other. **Breaking change
  (2026-12-27):** trailers and signatures created by earlier v2 builds used
  the single prefix `ATLAS-SIGIL-V2-SIGN` and no longer verify; regenerate
  them.
  Opening a signed envelope requires the expected signer: a full v2
  public identity for hybrid trailers (both embedded keys must match and both
  signatures must verify). A legacy Ed25519-only trailer is accepted only with
  a bare Ed25519 key (CLI: a v1 public key) or when the caller explicitly opts
  in (CLI: a v2 public identity with `--allow-legacy-signature`; library:
  `allow_legacy_signature` alongside `expected_hybrid_signer`); a v2 identity
  refuses legacy trailers by default (downgrade protection). The opt-in only
  widens acceptance: hybrid trailers still verify and do not fall back to
  legacy-only checks. Unsigned envelopes opened with an expected signer are
  rejected.
- **Identities:** `keygen` creates a v2 secret `"ASK2"` bundle (2501 bytes:
  Ed25519 seed, X25519 secret, ML-KEM-768 decapsulation key, 32-byte ML-DSA-65
  seed) and a public `"ASP2"` bundle (3205 bytes: Ed25519 public key, X25519
  public key, ML-KEM encapsulation key, 1952-byte ML-DSA-65 public key).
  Legacy `"ASK1"` (2469 bytes) and `"ASP1"` (1253 bytes) bundles still
  decode. Secret keys are written atomically with mode 0600 and are never
  printed.
- **Encrypted private key files (opt-in):** `keygen --passphrase-file FILE`
  writes an `"ASKE"` file (2574 bytes: `"ASKE" || version(1) ||
  m_kib(LE32) || t(LE32) || p(LE32) || salt(16) || nonce(24) ||
  ct(2501) || tag(16)`) instead of `ASK2`. Argon2id with the same passphrase
  (16–256 bytes) and parameter bounds as seed mode derives a 32-byte key;
  XChaCha20-Poly1305 seals the 2501-byte `ASK2` bundle with AAD = the 57-byte
  header. Wrong passphrase, header/body tamper, bad magic/version/length or
  out-of-range Argon2id parameters fail closed and zero the output identity;
  parameter bounds are checked before allocating memory (cap 256 MiB).
  `keywrap --key PRIVATE --passphrase-file NEWPASS --out ENCRYPTED
  [--key-passphrase-file OLDPASS] [--argon2-*]` encrypts an existing plaintext
  v2 key or rekeys an encrypted key with fresh salt/nonce and parameters. The
  output is written atomically, `--key` and `--out` may be the same path,
  legacy `ASK1` input is refused, and `--out` may not be `-` or a
  passphrase file.
- **Detached signatures:** `sign` writes a 5363-byte hybrid `"ASS1"` file
  (`version(2) || alg(2) || ed_pub(32) || mldsa_pk(1952) || ed_sig(64) ||
  mldsa_sig(3309)`, ML-DSA context `ATLAS-SIGIL-V2-DETACHED`) for v2 keys,
  or a 102-byte Ed25519-only file (`version(1) || alg(1)`) for legacy keys;
  `verify` accepts both, checks the embedded key(s) against `--pub` (v2
  public identity required for hybrid), and verifies the signature(s). A v2
  public identity refuses legacy Ed25519-only signatures unless
  `--allow-legacy-signature` is passed (warning printed).

### 6.1 v2 CLI

```sh
atlas-sigil keygen --out PRIVATE --pub PUBLIC [--force] [--passphrase-file FILE [--argon2-mem KiB --argon2-time N --argon2-lanes N]]
atlas-sigil keywrap --key PRIVATE --passphrase-file NEWPASS --out ENCRYPTED [--key-passphrase-file OLDPASS] [--argon2-mem KiB --argon2-time N --argon2-lanes N]
atlas-sigil seal --seed-file PASSFILE --in FILE --out FILE [--argon2-mem KiB --argon2-time N --argon2-lanes N]
atlas-sigil seal --pub PUBLIC [--pub PUBLIC ...] [--sign-key PRIVATE [--key-passphrase-file FILE]] --in FILE --out FILE
atlas-sigil open --seed-file PASSFILE --in FILE --out FILE
atlas-sigil open --key PRIVATE [--key-passphrase-file FILE] [--pub SIGNER [--allow-legacy-signature]] --in FILE --out FILE
atlas-sigil sign --key PRIVATE [--key-passphrase-file FILE] --in FILE --out SIG
atlas-sigil verify --pub PUBLIC --sig SIG [--allow-legacy-signature] --in FILE
atlas-sigil inspect [--in FILE]
atlas-sigil hash --in FILE
atlas-sigil bench
```

`--in` and `--out` default to stdin/stdout. `open` stages plaintext in a
temporary file (or an unlinked temporary for stdout) and releases it only
after every chunk and the optional signature verify; an existing output file
is preserved on failure (the library `sg2_open_fd` always stages plaintext and
never writes `out_fd` until verification succeeds). The CLI unlinks tracked
staging temporaries if `SIGINT`, `SIGTERM` or `SIGHUP` arrives mid-command.
`keygen` refuses to overwrite an existing private or public key file unless
`--force` is passed. Legacy `encrypt`/`decrypt` print a stderr warning that
the legacy format is cryptographically broken. Outputs are atomic, and no command writes its output
over a key, seed/passphrase file, recipient public key, or (for `sign`) its
input, including equivalent path aliases (same inode/symlink); `seal`/`open`
and legacy `encrypt`/`decrypt` may still write in place over `--in`, and
`keywrap` may replace `--key` in place. `--sign-key` requires `--pub`; `--pub` may be
repeated up to 16 times (one uses recipient mode, two or more use
multi-recipient mode; any listed recipient key opens; more than 16 is
rejected before writing); `--argon2-*` options apply only to `--seed-file`
(or, on `keygen`, to `--passphrase-file`); signed envelopes require
`--pub` when opened. With a v2 public identity,
legacy Ed25519-only trailers/signatures are refused unless
`--allow-legacy-signature` is given; the flag accepts legacy in addition to
hybrid, so hybrid envelopes remain verifiable with it. An encrypted `ASKE` private key is
unlocked with `--key-passphrase-file FILE` on `seal --sign-key`, `open --key`
and `sign --key`; using an encrypted key without that option fails, and
supplying the option for a plaintext `ASK1`/`ASK2` key is rejected. `keywrap`
encrypts an existing v2 key or rekeys an encrypted key (atomic; in-place is
allowed; legacy `ASK1` input is refused; `keywrap` and `keygen` never write
over a passphrase file). `inspect` reads only the v2 header (fixed header,
mode/flags, chunk size/reserved, multi-recipient count and full header length)
and prints `envelope`, `mode`, `signed`, `recipients` (recipient/multi modes)
and `header-bytes`; malformed or truncated headers fail closed, but it does
not decrypt or authenticate the payload. `hash` prints SHA-256, SHA3-256,
SHA-512 and BLAKE2b-512 digests. `bench` prints measured primitive timings.

### 6.2 v2 limits

Experimental and not audited. The format is our own composition with no
external vectors; tests cover deterministic construction, round-trips across
chunk boundaries, wrong keys, tampering, truncation and malformed headers. Two
outside source reviews (ChatGPT and Claude, 2026-12-27) found and confirmed
issues that were fixed, including shared content-key / non-key-committing AEAD
notes that remain documented limits (CRYPTO.md §8). **The legacy v0/v0.1
format is cryptographically broken and is kept only for compatibility.**
Downgrade
protection refuses legacy Ed25519-only signatures for v2 public identities
unless explicitly opted in. Encrypted `ASKE` private keys protect keys at rest
only (unlocked keys and passphrases exist in process memory while a command
runs), use default Argon2id cost on unlock, and cannot wrap legacy `ASK1`
keys (`keywrap` converts/rekeys v2 keys only, atomically, in place allowed).
Multi-recipient mode is new and unaudited: at most 16 recipients, header
overhead 1168 bytes per recipient, open tries slots sequentially (linear in
recipient count), and all recipients share one content key. `inspect`
reports header metadata only and is not an authenticity check. The GUI
exposes the legacy v0.1 flow plus v2 Seal, Open, Sign, Verify, Keys and
Inspect pages with the same fail-closed rules, atomic outputs and downgrade
protection; it remains unaudited. Do not protect real secrets yet.

## 7. Guardrails

- Implement both encryption and decryption; decryption is the inverse and is
  tested separately through round-trip tests.
- Wrong key, invalid pair, truncation or tampering must fail closed.
- No borrowed cipher library; no unexplained magic.
- At this stage the project is an experiment, not audited, and must not
  protect real secrets.
