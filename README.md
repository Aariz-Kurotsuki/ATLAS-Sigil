# ATLAS-Sigil

**The ATLAS constellation's from-scratch post-quantum cryptography node.**
Every byte, round, nonce, padding rule and failure path is owned here — not
wrapped around a borrowed cipher library.

**C99 · 11,558 lines of C · 0 external crypto libraries · NIST ACVP vectors ·
CLI + native GTK3**

> **Stage: v0.9.0 experimental — not audited. Do not use this build to protect
> real secrets.** The v2 "Constellation" envelope is implemented end-to-end
> from standard primitives and checked against published vectors, an
> independent Python differential harness, sanitizers, coverage-guided fuzzing
> and a compiler/flag matrix. Two outside LLM source reviews (ChatGPT and
> Claude, 2026-12-27) examined a trimmed source archive and their confirmed
> findings were fixed. That is engineering evidence, **not a security audit**.
> The legacy v0/v0.1 format is **cryptographically broken** — 32 bytes of known
> plaintext recover its key and allow decryption and forgery — and remains only
> so existing files and the legacy GUI flow keep working.

## Preview

![ATLAS-Sigil desktop app](docs/preview-gui.png "width=760")

*Real screenshot of `./atlas-sigil-gui` running under Xvfb
(`ATLAS_SIGIL_STATIC=1`) — no mockup.*

## Why ATLAS-Sigil

- **From scratch, not glue.** Nine primitives — SHA-2/HMAC/HKDF, Keccak/SHA-3/
  SHAKE, ChaCha20/Poly1305/AEAD, BLAKE2b, Argon2d/i/id, X25519/Ed25519,
  ML-KEM-768 and ML-DSA-65 — live in `src/` and are tested against official
  NIST ACVP sample vectors, RFC/FIPS vectors and independent implementations.
- **Hybrid post-quantum by default.** Recipient mode combines ephemeral X25519
  with ML-KEM-768 through HKDF-SHA512; signatures combine Ed25519 with
  ML-DSA-65. Breaking the envelope requires breaking both halves.
- **Streaming and fail-closed.** 1 MiB XChaCha20-Poly1305 chunks in constant
  memory; every output is staged and atomically renamed; a failed open leaves
  the output file byte-for-byte untouched (including pre-existing data), and
  CLI temporary files are cleaned up on `SIGINT`/`SIGTERM`/`SIGHUP`.
- **Two front ends, one engine.** The GTK3 desktop app and the CLI call the
  library directly; the GUI never shells out. No Electron, WebEngine, OpenSSL,
  bundled runtime or network access.
- **Light and portable.** The CLI needs only C99, libc and POSIX. A portable
  64×64→128 fallback lets 32-bit targets without `__int128` build and pass the
  full suite (the compiler matrix caught this; it is tested with `-m32`).
- **Constellation native.** Publishes `status.json` and `--status --json` so
  other ATLAS nodes can display or react to it without a broker or daemon.

## Evidence you can re-run

Measured on 2026-12-27 (Artix Linux x86-64, gcc 16.2.1, clang 23.1.7, Python
3.14, `cryptography` 51.0.1, PyNaCl 1.6.2). The consolidated truth sheet —
claims, non-claims, threat model, breaking-change policy, known-limits register
and reviewer questions — is [docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md).

| Evidence | Command | Measured result |
| --- | --- | --- |
| Official vectors + unit/regression suite | `make test` | **ALL PASS** — sha2 43/0, keccak 24/0, chacha 35/0, blake2b 21/0, argon2 26/0, mlkem 17/0 (**7 official ACVP**), mldsa 67/0 (**17 official ACVP**), curve 100/0, sigil2 340/0, deterministic fuzz 432/0, legacy CLI/legacy message/v2 CLI/GUI argument tests |
| Independent differential harness | `make differential ROUNDS=1` | **519 checks/round, 0 failed** — every primitive vs Python/OpenSSL/PyNaCl; seed, recipient (unsigned/hybrid/legacy), multi-recipient and ASKE both directions, byte-equal where deterministic |
| Differential soak | `python3 tests/differential.py --rounds 25` | **12,975 passed, 0 failed** over 25 rounds (~138 s) |
| Deterministic fuzz soak | `./tests/test_sigil2_fuzz 500` | **3652 passed, 0 failed** in 56 s (500 recipient, 8 seed, 12 multi-recipient iterations) |
| Coverage-guided fuzzing | `make fuzz FUZZ_SECONDS=180` | **3083 runs, 2299 edges, 4782 features**, corpus 118 (597 KB), **0 crash/leak/UBSan artifacts** |
| ASan + UBSan | `make sanitize` | **rc=0, 0 ASan/UBSan/leak diagnostics** in 150 s — full suite with `-fsanitize=address,undefined`, leak detection and UBSan halt (GUI skipped under sanitizers); release rebuild afterwards warning-free |
| Compiler/flag matrix | `make matrix` | **10/10 combinations pass, 0 warnings** (858 s): gcc and clang × `-O0/-O2/-O3/-Os`, plus `gcc -m32 -O2` and `clang -m32 -O2`; caught and fixed a real 32-bit portability bug (`unsigned __int128` in `curve25519.c`) |
| Outside source reviews | ChatGPT + Claude, 2026-12-27, trimmed archive 251,041 B | Confirmed findings reproduced and fixed; **LLM source review, not a human audit** ([HARDENING §7](docs/HARDENING.md)) |

Full 60-second baseline libFuzzer run: 1474 executions, 2285 edges, 4543
features, 83-input corpus (410 KB), no crash, leak or UBSan report. The
harnesses are test-only and optional; `make test` never requires Python or
clang.

## See it run

Captured verbatim from a real run on 2026-12-27 (Artix Linux x86-64,
`./atlas-sigil 0.9.0`); `[exit N]` shows the process exit code.

```console
$ atlas-sigil keygen --out alice.key --pub alice.pub
keygen: wrote plain private key and public identity (hybrid Ed25519 + ML-DSA-65 signatures)
[exit 0]

$ atlas-sigil keygen --out bob.key --pub bob.pub
keygen: wrote plain private key and public identity (hybrid Ed25519 + ML-DSA-65 signatures)
[exit 0]

$ atlas-sigil keygen --out sender.key --pub sender.pub
keygen: wrote plain private key and public identity (hybrid Ed25519 + ML-DSA-65 signatures)
[exit 0]

$ atlas-sigil seal --pub alice.pub --pub bob.pub --sign-key sender.key --in note.txt --out note.sigil2
[exit 0]

$ atlas-sigil inspect --in note.sigil2
envelope: v2
mode: multi
signed: yes
recipients: 2
header-bytes: 2354
[exit 0]

$ atlas-sigil open --key alice.key --pub sender.pub --in note.sigil2 --out opened.txt
[exit 0]

cmp: opened.txt matches note.txt
$ atlas-sigil open --key bob.key --pub sender.pub --in note.sigil2 --out opened-bob.txt
[exit 0]

cmp: opened-bob.txt matches note.txt
$ atlas-sigil sign --key sender.key --in note.txt --out note.sig
[exit 0]

$ atlas-sigil verify --pub sender.pub --sig note.sig --in note.txt
signature valid
[exit 0]

$ atlas-sigil open --key alice.key --pub sender.pub --in tampered.sigil2 --out should-not-exist.txt
atlas-sigil: open failed: authentication failed (wrong key, corrupted or truncated envelope)
[exit 1]

ls: cannot access 'should-not-exist.txt': No such file or directory

$ atlas-sigil seal --seed-file pass.txt --in note.txt --out note.pass.sigil2
[exit 0]

$ atlas-sigil open --seed-file pass.txt --in note.pass.sigil2 --out note.pass.txt
[exit 0]

cmp: note.pass.txt matches note.txt
$ atlas-sigil hash --in note.txt
sha256:      6d3a3697980a8c50651662b7f185042df799b6ecc637093ac94a6f5777f01f05
sha3-256:    f4223b4cd76f488666df8b9330b5b8c980418784dad0480094b7b380eae18959
sha512:      34c164746608106c7b1a14471972d4a9883d2ffb2bbd25b55e8c94f11263e942e38ee80faf021abd033095ebfd6bfb749c61bef3a6e7e5dd0364e14690342eb0
blake2b-512: 7cb09f58a2164930e6953b762c706181a742bd2383f40e74f6033667778948fc6dbb5e62f4dcfbe6aa5434477c209de707ffc601855f5b0a5b5f08222b6dc1ad
[exit 0]

$ atlas-sigil bench
atlas-sigil 0.9.0 bench (portable C99)
ML-KEM-768 keygen :    0.312 ms/op
ML-KEM-768 encaps :    0.340 ms/op
ML-KEM-768 decaps :    0.405 ms/op
X25519 scalarmult :    0.250 ms/op
Ed25519 keygen    :    0.424 ms/op
Ed25519 sign      :    0.898 ms/op
Ed25519 verify    :    1.019 ms/op
ML-DSA-65 keygen  :    0.927 ms/op
ML-DSA-65 sign    :    1.590 ms/op
ML-DSA-65 verify  :    0.905 ms/op
XChaCha20-Poly1305 :    105.7 MiB/s (seal, 1 MiB chunks)
SHA-256           :     74.1 MiB/s
SHA3-256          :     32.7 MiB/s
Argon2id default  :   1751.7 ms (m=65536 KiB, t=3, p=1)
[exit 0]

$ atlas-sigil --version
atlas-sigil 0.9.0
[exit 0]
```

What it shows: a 2-recipient hybrid-signed envelope (`inspect` mode `multi`,
`signed: yes`, 2354-byte header) opens with either recipient key only when
the expected signer verifies; a single flipped ciphertext byte fails closed
with no output file created; passphrase mode and detached signatures work;
and the benchmark timings are measured on the same machine.

## What is in v0.9

Implemented from scratch in `src/` (11,558 lines of C, 991 lines of headers),
with tests in `tests/`:

| Area | Files | Tests |
| --- | --- | --- |
| SHA-256/512, HMAC, HKDF | `sha2.c` | 43 |
| Keccak, SHA-3, SHAKE | `keccak.c` | 24 |
| ChaCha20, HChaCha20, Poly1305, (X)ChaCha20-Poly1305 | `chacha.c` | 35 |
| BLAKE2b | `blake2b.c` | 21 |
| Argon2d/i/id | `argon2.c` | 26 |
| X25519, Ed25519 | `curve25519.c` | 100 |
| ML-KEM-768 (FIPS 203) | `mlkem.c` | 17 incl. 7 official ACVP |
| ML-DSA-65 (FIPS 204) | `mldsa.c` | 67 incl. 17 official ACVP |
| v2 "Constellation" envelope | `sigil2.c` | 340 library + fuzz + CLI script |

The **v2 envelope (format `0x02`)** provides:

- **Recipient mode:** per-message ephemeral X25519 + ML-KEM-768 encapsulation,
  combined through HKDF-SHA512 with the full header bound as salt and AAD.
  Recovering the key requires breaking both X25519 and ML-KEM-768.
- **Multi-recipient mode (1–16 recipients):** a random content key encrypts
  the stream; each slot wraps it under its own ephemeral X25519 + ML-KEM-768
  exchange, with the whole header bound through HKDF salt and AEAD AAD. Any
  listed recipient private key opens it; tampering with any slot fails for
  everyone.
- **Passphrase mode:** Argon2id (16-byte random salt, default 64 MiB / t=3 /
  p=1, accepted range 8–256 MiB) with passphrases of 16–256 bytes.
- **Streaming AEAD:** 1 MiB XChaCha20-Poly1305 chunks with counter/final-flag
  nonces and header/index/final AAD; reordering, duplication, truncation,
  extension and tampering fail closed in constant memory.
- **Optional sender signature:** hybrid Ed25519 + ML-DSA-65 trailer
  (5363 bytes) by default; legacy Ed25519-only trailers (102 bytes) remain
  readable. Accepted only when opened with the expected signer. A v2 public
  identity refuses legacy Ed25519-only trailers/signatures by default
  (downgrade protection); pass `--allow-legacy-signature` to accept them
  explicitly. Envelope and detached signatures use separate digest domains
  (`ATLAS-SIGIL-V2-SIGN-ENVELOPE` vs `ATLAS-SIGIL-V2-SIGN-DETACHED`), so an
  Ed25519 signature from one context cannot be replayed in the other;
  signatures made before this 2026-12-27 change fail closed and must be
  regenerated.
- **Identities and detached signatures:** `keygen` produces Ed25519 + X25519 +
  ML-KEM-768 + ML-DSA-65 identities (`ASK2`/`ASP2`; refuses to overwrite
  existing key files unless `--force`); hybrid `sign`/`verify` (legacy
  `ASS1` Ed25519 signatures still verify); `hash`; `bench`.
- **Header inspection:** `inspect` prints envelope mode, signed flag,
  recipient count and header size without decrypting. It validates the v2
  header but does not authenticate the payload.
- **Encrypted private keys (opt-in):** `keygen --passphrase-file` writes a
  2574-byte `ASKE` private key wrapped with Argon2id + XChaCha20-Poly1305.
  `keywrap` encrypts an existing v2 key or rotates its passphrase atomically
  (in place allowed). Plain `ASK1`/`ASK2` keys still work; an encrypted key
  without its passphrase file is refused, as is a passphrase option for a
  plaintext key.
- **Atomic, overwrite-safe CLI:** every output is staged and renamed into
  place, and outputs refuse to overwrite the key, seed/passphrase or
  recipient public-key files they read (path aliases and symlinks included).
  `seal`/`open` over `--in` and `keywrap` in place remain allowed.

For the byte-level construction, vector provenance and honest limits, read
[docs/CRYPTO.md](docs/CRYPTO.md).

## Build, test, install

```sh
make                 # ./atlas-sigil and, when GTK3 dev files exist, ./atlas-sigil-gui
make gui             # build only the GTK3 desktop app (clear error if GTK3 is missing)
make test            # official vectors, v2 library + fuzz checks, legacy CLI/GUI checks, v2 CLI script
make sanitize        # ASan + UBSan run of the whole test suite (run make clean afterwards)
make differential    # optional: Python/OpenSSL/PyNaCl differential harness (skips if deps absent)
make fuzz            # optional: clang libFuzzer target (skips if clang/libFuzzer absent)
make matrix          # optional: gcc/clang x -O0/-O2/-O3/-Os + -m32 full-suite matrix
make install         # ~/.local/bin + desktop entry + icon (PREFIX overridable)
make clean
```

If GTK3 development files are not installed, `make` still builds the CLI and
`make install` skips the GUI; `make gui` reports the missing dependency.
Optional harness dependencies (`python3` + `cryptography` + `PyNaCl`, `clang`
with libFuzzer, 32-bit libc) are never required to build or use ATLAS-Sigil.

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

A single GTK3 window with a sidebar of seven pages over an animated cyber
backdrop (Cairo glyph rain, constellation nodes, perspective grid, scan sweep).
Set `ATLAS_SIGIL_STATIC=1` to freeze the animation.

- **01 · Legacy** — the original v0.1 flow, unchanged: random or typed seed
  (hidden by default, never in argv/logs), Encrypt tab with fresh nonce,
  Decrypt tab with fail-closed verification, hex view for binary plaintext.
- **02 · Seal** — write a v2 binary envelope in passphrase mode (Argon2id,
  16–256 byte passphrase) or recipient mode (one public identity per line, up
  to 16 for multi-recipient), with an optional hybrid Ed25519 + ML-DSA-65
  trailer from an ASK2/ASKE signing key.
- **03 · Open** — verify and open a v2 envelope; plaintext is staged in a
  temporary file, published atomically at mode 0600, and the first 256 KiB is
  previewed (text, or hex for binary). An optional expected signer (ASP2)
  requires a hybrid trailer; legacy Ed25519-only trailers are refused unless
  the explicit allow-legacy checkbox is ticked.
- **04 · Sign** — detached hybrid signature over a file (ASK2/ASKE only;
  legacy ASK1 refused).
- **05 · Verify** — check a detached signature against an ASP1/ASP2 identity;
  legacy 102-byte signatures are refused for v2 identities unless explicitly
  allowed.
- **06 · Keys** — generate an ASK2 identity (optionally ASKE-encrypted) and
  inspect metadata and SHA-256 fingerprints without showing secret material.
- **07 · Inspect** — show v2 header metadata (mode, flags, recipients, chunk
  size, header bytes, file size); payload and signature are not authenticated.

All GUI file outputs are written to a temporary file and renamed atomically;
replacing an existing file requires confirmation, and outputs may never
overwrite their own inputs or keys. Passphrases and keys stay in process
memory and are never placed in argv, logs or status files. The GUI calls the
engine directly and never shells out to the CLI. `make install` writes the
launcher with the absolute installed binary path.

## Honest limits

- **Not audited, not formally verified, no side-channel proof.** Experimental
  v0.9.0; do not protect real secrets with it.
- **Legacy v0/v0.1 is broken** (32 known plaintext bytes recover its key);
  compatibility only, never for new data.
- **Signature domain split is a deliberate breaking change** (pre-2026-12-27
  v2 signatures/envelopes fail closed and must be regenerated).
- **Untrusted seed-mode envelopes can request up to 256 MiB / t=64 Argon2id
  work** (~45 s measured); bounds are enforced before allocation, but sandbox
  untrusted files.
- **XChaCha20-Poly1305 is not key-committing**; ML-KEM decapsulation skips the
  FIPS 203 private-key hash check; ML-DSA-65 secret-dependent `%`/branches
  were not reproduced as a timing attack but are not claimed constant-time.
- **Multi-recipient envelopes share one content key**; open tries slots
  sequentially, leaking the matching slot index through timing (slot order is
  already visible). Legacy-trailer opt-in gives classical-only authentication.
- **ASKE protects private keys at rest only**; passphrase strength still
  matters in both seed mode and ASKE.
- **GUI staging does not install a signal handler** (the CLI does).

The complete register with treatments is
[docs/AUDIT_SCOPE.md §7](docs/AUDIT_SCOPE.md).

## Design and documents

- [docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md) — truth sheet: claims,
  non-claims, threat model, use tiers, evidence matrix, breaking-change
  policy, known-limits register, reviewer questions.
- [docs/CRYPTO.md](docs/CRYPTO.md) — v2 envelope specification, primitive
  test-vector provenance, CLI summary, honest limits.
- [docs/SPEC.md](docs/SPEC.md) — legacy v0/v0.1 working specification, plus a
  v2 overview and CLI section.
- [docs/HARDENING.md](docs/HARDENING.md) — sanitizers, analyzers, differential
  harness, deterministic fuzz, libFuzzer, compiler matrix and constant-time
  review notes.
- [docs/DESIGN.md](docs/DESIGN.md) — charter, crypto rules, threat model.
- [docs/ROADMAP.md](docs/ROADMAP.md) — night-shift milestones M1–M10.
- [docs/NIGHT_CHECKPOINT.md](docs/NIGHT_CHECKPOINT.md) — live progress notes.

**Honest status:** experimental, not audited, no formal side-channel review.
Passing the included vectors, differential checks and fuzzers is necessary but
not sufficient for security; do not protect real secrets with this release.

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
