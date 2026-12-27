# ATLAS-Sigil

**ATLAS-Sigil** is the ATLAS constellation's from-scratch cryptography
project. Every byte, round, padding rule, nonce and failure path is owned and
tested here rather than wrapped around a borrowed cipher library.

It ships as two front ends over the same C99 engine:

- **ATLAS-Sigil CLI** (`atlas-sigil`) — legacy text encryption/decryption
  plus the v2 "Constellation" envelope: hybrid X25519 + ML-KEM-768 recipient
  encryption, Argon2id passphrase mode, multi-recipient envelopes, hybrid
  Ed25519 + ML-DSA-65 signatures, hashing and benchmarks.
- **ATLAS-Sigil GUI** (`atlas-sigil-gui`) — a native GTK3 desktop workspace:
  the legacy v0.1 Encrypt/Decrypt flow plus v2 Keygen/Inspect, Seal, Open,
  Sign and Verify pages with a live cyber backdrop.

> **Stage: v0.9 experimental (not audited).** The v2 envelope is implemented
> end-to-end from standard primitives written from scratch and checked against
> published vectors. Two independent AI source reviews (ChatGPT and Claude) ran
> on 2026-12-27 over a trimmed source archive; their confirmed findings were
> fixed (see docs/NIGHT_CHECKPOINT.md), but this is not a security audit. The
> legacy v0/v0.1 format is **cryptographically broken** — 32 bytes of known
> plaintext recover its key and allow decryption and forgery — and remains only
> for compatibility with existing files. **Do not use this build to protect
> real secrets.**

## Why

Cryptography is one of the highest-risk areas in software: a wrong bit can
silently destroy confidentiality. ATLAS-Sigil is deliberately small, readable
and test-first, and follows the ATLAS standard: fastest without lies, safest
without exceptions, lightest without bloat, unique in design and written from
scratch. The engine and CLI need only C99, libc and POSIX; the optional desktop
front end uses the native GTK3 already present on the ATLAS desktop — no
Electron, WebEngine, OpenSSL or bundled runtime.

## What is in v0.9

Implemented from scratch in `src/`, with tests in `tests/`:

| Area | Files | Tests |
| --- | --- | --- |
| SHA-256/512, HMAC, HKDF | `sha2.c` | 43 |
| Keccak, SHA-3, SHAKE | `keccak.c` | 24 |
| ChaCha20, HChaCha20, Poly1305, (X)ChaCha20-Poly1305 | `chacha.c` | 35 |
| BLAKE2b | `blake2b.c` | 21 |
| Argon2d/i/id | `argon2.c` | 26 |
| X25519, Ed25519 | `curve25519.c` | 100 |
| ML-KEM-768 (FIPS 203) | `mlkem.c` | 17 incl. 7 official ACVP vectors |
| ML-DSA-65 (FIPS 204) | `mldsa.c` | 67 incl. 17 official ACVP vectors |
| v2 "Constellation" envelope | `sigil2.c` | 340 library + fuzz + CLI script |

The **v2 envelope (format `0x02`)** provides:

- **Recipient mode:** per-message ephemeral X25519 + ML-KEM-768 encapsulation,
  combined through HKDF-SHA512 with the full header bound as salt and AAD.
  Recovering the key requires breaking both X25519 and ML-KEM-768.
- **Multi-recipient mode (1–16 recipients):** one envelope addressed to
  several identities. A random content key encrypts the stream; each slot
  wraps it under its own ephemeral X25519 + ML-KEM-768 exchange, with the
  whole header bound through HKDF salt and AEAD AAD. Any listed recipient
  private key opens it, and tampering with any slot fails for everyone.
- **Passphrase mode:** Argon2id (16-byte random salt, default 64 MiB / t=3 /
  p=1, accepted range 8–256 MiB) with passphrases of 16–256 bytes.
- **Streaming AEAD:** 1 MiB XChaCha20-Poly1305 chunks with counter/final-flag
  nonces and header/index/final AAD; reordering, duplication, truncation,
  extension and tampering fail closed in constant memory.
- **Optional sender signature:** hybrid Ed25519 + ML-DSA-65 trailer
  (5363 bytes) by default; legacy Ed25519-only trailers (102 bytes) remain
  readable. Accepted only when opened with the expected signer; hybrid
  trailers require the full v2 public identity and both signatures must verify.
  A v2 public identity refuses legacy Ed25519-only trailers/signatures by
  default (downgrade protection); pass `--allow-legacy-signature` to accept
  them explicitly. Envelope and detached signatures use separate digest
  domains (`ATLAS-SIGIL-V2-SIGN-ENVELOPE` vs
  `ATLAS-SIGIL-V2-SIGN-DETACHED`), so an Ed25519 signature from one context
  cannot be replayed in the other; signatures made by builds before this fix
  do not verify and must be regenerated.
- **Identities and detached signatures:** `keygen` (Ed25519 + X25519 +
  ML-KEM-768 + ML-DSA-65; `ASK2`/`ASP2`; refuses to overwrite existing key
  files unless `--force` is passed), hybrid `sign`/`verify` (legacy
  `ASS1` Ed25519 signatures still verify), `hash`, `bench`. Interrupted
  commands unlink staged temporary files on `SIGINT`/`SIGTERM`/`SIGHUP`;
  plaintext is published only after the whole envelope verifies.
- **Header inspection:** `inspect` prints envelope mode, signed flag,
  recipient count and header size without decrypting. It validates the v2
  fixed header, mode, flags, chunk size, reserved bytes, multi-recipient
  count and header length, but does not authenticate the payload.
- **Encrypted private keys (opt-in):** `keygen --passphrase-file` writes a
  2574-byte `ASKE` private key wrapped with Argon2id + XChaCha20-Poly1305
  (same 16–256 byte passphrase rule and Argon2id bounds as seed mode).
  `seal --sign-key`, `open --key` and `sign --key` unlock it with
  `--key-passphrase-file`. Plain `ASK1`/`ASK2` keys still work; an encrypted
  key without its passphrase file is refused, as is a passphrase option for a
  plaintext key. `keywrap` encrypts an existing v2 key or changes an
  encrypted key's passphrase atomically (in place allowed).
- **Atomic, overwrite-safe CLI:** every output is staged and renamed into
  place, and `seal`/`open`/`sign` plus legacy `encrypt`/`decrypt` refuse to
  write over the key, seed/passphrase, or recipient public-key files they read
  (path aliases and symlinks included). `seal`/`open` over `--in` and
  `keywrap` in place remain allowed.

ML-DSA-65 (FIPS 204) is implemented from scratch in `mldsa.c` and verified
against 17 official NIST ACVP sample vectors. v0.5 wires it into v2 identities,
envelope trailers and detached signatures as a hybrid with Ed25519; v1
identities (`ASK1`/`ASP1`) and legacy Ed25519-only signatures remain
readable.

For the full byte-level construction, test-vector provenance and honest limits,
read [docs/CRYPTO.md](docs/CRYPTO.md).

## Build, test, install

```sh
make                 # ./atlas-sigil and, when GTK3 dev files exist, ./atlas-sigil-gui
make gui             # build only the GTK3 desktop app (clear error if GTK3 is missing)
make test            # primitive vectors, v2 library + fuzz checks, legacy CLI/GUI checks, v2 CLI script
make sanitize        # ASan + UBSan run of the whole test suite (run make clean afterwards)
make install         # ~/.local/bin + desktop entry + icon (PREFIX overridable)
make clean
```

If GTK3 development files are not installed, `make` still builds the CLI and
`make install` skips the GUI; `make gui` reports the missing dependency.

## CLI

### v2 "Constellation" envelope

```sh
# Create a recipient identity (private key is written 0600, never printed).
atlas-sigil keygen --out alice.key --pub alice.pub

# Recipient mode, signed by a sender identity.
atlas-sigil seal --pub alice.pub --sign-key sender.key --in note.txt --out note.sigil2
atlas-sigil open --key alice.key --pub sender.pub --in note.sigil2 --out note.txt

# Multi-recipient mode: any listed recipient can open the same envelope.
atlas-sigil seal --pub alice.pub --pub bob.pub --in note.txt --out team.sigil2
atlas-sigil open --key bob.key --in team.sigil2 --out note.txt

# Passphrase mode (file must hold 16-256 bytes; one trailing newline ignored).
atlas-sigil seal --seed-file passphrase.txt --in note.txt --out note.pass.sigil2
atlas-sigil open --seed-file passphrase.txt --in note.pass.sigil2 --out note.txt

# Detached signatures, hashing, benchmarks.
atlas-sigil sign --key sender.key --in note.txt --out note.sig
atlas-sigil verify --pub sender.pub --sig note.sig --in note.txt
atlas-sigil inspect --in team.sigil2     # header metadata only; no decryption
atlas-sigil hash --in note.txt
atlas-sigil bench

# Optional: encrypt the private key at rest with a passphrase file.
atlas-sigil keygen --out enc.key --pub enc.pub --passphrase-file keypass.txt
atlas-sigil sign --key enc.key --key-passphrase-file keypass.txt --in note.txt --out enc.sig
atlas-sigil verify --pub enc.pub --sig enc.sig --in note.txt

# Encrypt an existing v2 private key, or rotate its passphrase (in place is fine).
atlas-sigil keywrap --key sender.key --passphrase-file keypass.txt --out sender.enc.key
atlas-sigil keywrap --key sender.enc.key --key-passphrase-file keypass.txt \
    --passphrase-file newpass.txt --out sender.enc.key

# Multi-recipient envelopes can mix plaintext and encrypted recipient keys.
atlas-sigil seal --pub enc.pub --pub alice.pub --in note.txt --out enc-team.sigil2
atlas-sigil open --key enc.key --key-passphrase-file keypass.txt \
    --in enc-team.sigil2 --out note.txt
```

- `--in` / `--out` default to stdin/stdout; `-` means the same.
- `seal` takes exactly one of `--seed-file` (passphrase/Argon2id mode) or
  one or more `--pub` options (one = recipient mode, two or more =
  multi-recipient mode, up to 16; any listed recipient key opens).
  `--sign-key` is valid in recipient and multi-recipient modes.
  `--argon2-mem KiB`, `--argon2-time N` and `--argon2-lanes N` tune seed
  mode only (defaults: 65536 KiB, 3, 1; limits: 8192–262144 KiB, 1–64, 1–16).
  `keygen --passphrase-file` accepts the same `--argon2-*` tunings for the
  encrypted key file; they are rejected without `--passphrase-file`.
- Encrypted private keys are unlocked with `--key-passphrase-file FILE` on
  `seal --sign-key`, `open --key` and `sign --key`. Missing or wrong
  passphrases fail closed with no output file; `--key-passphrase-file` on a
  plaintext `ASK1`/`ASK2` key is rejected. `keywrap --key PRIVATE
  --passphrase-file NEWPASS --out ENCRYPTED [--key-passphrase-file OLDPASS]`
  encrypts an existing v2 key or rekeys it to a new passphrase (fresh
  Argon2id salt/params, atomic write; `--key` may equal `--out`; legacy
  `ASK1` keys and `--out -` are refused; outputs never overwrite passphrase
  files).
- `open` stages plaintext and releases it only after every chunk verifies;
  for multi-recipient envelopes the one `--key` is tried against every slot.
  A signed envelope requires `--pub SIGNER`; an unsigned envelope rejects
  `--pub`. A v2 public identity requires a hybrid trailer/signature; legacy
  Ed25519-only ones need `--allow-legacy-signature` (with a warning). Wrong
  key/passphrase or any tamper exits non-zero and leaves no output file (an
  existing output file is preserved).
- `hash` prints SHA-256, SHA3-256, SHA-512 and BLAKE2b-512.
- `bench` prints measured timings for the primitives and default Argon2id.
- Exit code 0 means success; 1 is a runtime/verification failure; 2 is a usage
  error.

### Legacy text format (`encrypt` / `decrypt`)

```sh
printf 'Aa1_.xY9\n' > seed.txt
chmod 600 seed.txt

printf 'hello' | atlas-sigil encrypt --seed-file seed.txt > message.sigil
atlas-sigil decrypt --seed-file seed.txt < message.sigil
```

> **WARNING: the legacy v0/v0.1 format is cryptographically broken.**
> Its keystream construction lets 32 bytes of known plaintext recover the key
> material, after which the attacker can decrypt other messages and forge
> modified ciphertext. `encrypt` and `decrypt` print this warning on stderr.
> The commands remain only so existing legacy messages can still be read and
> the legacy GUI flow keeps working; use `seal`/`open` for anything real.

The seed file holds 8–32 characters from the 84-character seed alphabet (one
trailing newline ignored); the seed is never accepted in argv. New messages use
envelope format `0x01` and the v0.1 seed-driven key recipe; decryption also
accepts legacy `0x00` messages. Ciphertext is text with two characters per
byte. Unknown versions fail closed, decryption releases plaintext only after
verification, and file outputs are temp-and-rename. `open` does **not** read
this format — use `decrypt` for legacy messages.

```sh
atlas-sigil --version
atlas-sigil --help
atlas-sigil --status [--json]
```

## Desktop app

```sh
./atlas-sigil-gui    # or launch "ATLAS-Sigil" from the menu after make install
```

The GTK3 app is a single window with a sidebar of seven pages over an
animated cyber backdrop (Cairo glyph rain, constellation nodes, perspective
grid, scan sweep). Set `ATLAS_SIGIL_STATIC=1` to freeze the animation.

**01 · Legacy** — the original v0.1 flow, unchanged:

- **Seed card:** type or paste 8–32 characters from the 84-character seed
  alphabet, or press **Random** for a fresh 32-character seed. The seed is
  hidden by default; **Show** reveals it and **Copy** copies it. It stays in
  process memory and is never placed in argv, logs or status files.
- **Encrypt tab:** enter plaintext, press **Encrypt** (or `Ctrl+Enter`), then
  **Copy ciphertext** or **Send to Decrypt**. Every encryption uses a fresh
  random nonce.
- **Decrypt tab:** paste ciphertext (line breaks and spaces are ignored), press
  **Decrypt** (or `Ctrl+Enter`). A wrong seed, changed character or truncated
  text fails closed with no plaintext shown.
- **Binary plaintext:** non-UTF-8 decrypted bytes are shown in a hex view and
  the copy button becomes **Copy hex**.

**02 · Seal** — write a v2 binary envelope: passphrase mode (Argon2id, 16–256
byte passphrase) or recipient mode (one public identity per line, up to 16
for multi-recipient). An optional sign card adds a hybrid Ed25519 + ML-DSA-65
trailer using an ASK2/ASKE signing key.

**03 · Open** — verify and open a v2 envelope with a passphrase or recipient
private key. The plaintext is staged in a temporary file, published
atomically at mode 0600, and the first 256 KiB is previewed (text, or hex for
binary). An optional expected signer (ASP2) requires a hybrid trailer;
legacy Ed25519-only trailers from that v2 identity are refused unless the
explicit allow-legacy checkbox is ticked.

**04 · Sign** — detached hybrid signature over a file (requires an ASK2 or
ASKE key; legacy ASK1 keys are refused with a clear message).

**05 · Verify** — check a detached signature against an ASP1/ASP2 identity.
Legacy 102-byte signatures are refused for v2 identities unless explicitly
allowed.

**06 · Keys** — generate an ASK2 identity (optionally ASKE-encrypted with
Argon2id parameters) and inspect private/public key metadata and SHA-256
fingerprints without showing secret material.

**07 · Inspect** — show v2 header metadata (mode, flags, recipients, chunk
size, header bytes, file size). Payload and signature are not authenticated.

All GUI file outputs are written to a temporary file and renamed atomically;
replacing an existing file requires confirmation, and outputs may never
overwrite their own inputs or keys. Passphrases and keys stay in process
memory and are never placed in argv, logs or status files. The GUI calls the
engine directly and never shells out to the CLI. `make install` writes the
launcher with the absolute installed binary path.

## Design and documents

- [docs/CRYPTO.md](docs/CRYPTO.md) — v2 envelope specification, primitive
  test-vector provenance, CLI summary, honest limits.
- [docs/SPEC.md](docs/SPEC.md) — legacy v0/v0.1 working specification, plus a
  v2 overview and CLI section.
- [docs/HARDENING.md](docs/HARDENING.md) — M8 sanitizer, fuzz, static-analysis and constant-time review notes.
- [docs/DESIGN.md](docs/DESIGN.md) — charter, crypto rules, threat model.
- [docs/ROADMAP.md](docs/ROADMAP.md) — night-shift milestones M1–M10.
- [docs/NIGHT_CHECKPOINT.md](docs/NIGHT_CHECKPOINT.md) — live progress notes.

**Honest status:** experimental, not audited, no formal side-channel review.
The v0.1 legacy format is cryptographically broken (32 known plaintext bytes
recover its key). Passing the included vectors and negative tests is necessary
but not sufficient for security; do not protect real secrets with this release.

## Integration (ATLAS constellation)

- **Publishes:** `<cache>/atlas-sigil/status.json` and `atlas-sigil --status
  [--json]`: `node`, `contract` (1), `version` (`0.9.0`), `present`,
  `updated`, `stage` (`prototype`), `cipher` (`sigil-core-v0.1`) and
  `envelope` (`constellation-0x02`).
- **Consumes:** nothing yet; presence of neighbours is always optional.
- **Hook:** `atlas-sigil --status --json` or read
  `<cache>/atlas-sigil/status.json`; no daemon, socket or broker. Missing or
  corrupt file = treat as absent. Cache root follows `$ATLAS_CACHE_DIR`, else
  `$XDG_CACHE_HOME`, else `~/.cache`.

## License

Copyright (c) 2026 Aariz-Kurotsuki.

ATLAS-Sigil is licensed under the **Bloom-X Community License (BXL-1.0)** — a custom
source-available license, not an OSI-approved open-source license. Free for personal,
educational, research and internal business use; free to use in building commercial
software, applications, games and services; selling or commercially redistributing
ATLAS-Sigil itself on a standalone basis requires prior written permission. See
[LICENSE](LICENSE) for the full terms.
