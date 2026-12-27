# ATLAS-Sigil v1 — "Constellation" night-shift roadmap

Owner: Freecode (autonomous night shift, user asleep). Work window: ~7.5 h from 2026-12-27 03:10 +06.
Checkpoint: docs/NIGHT_CHECKPOINT.md (update after EVERY milestone). Done marker: NIGHT_DONE in repo root.

## Mission
Take ATLAS-Sigil from a v0.1 prototype with a home-grown permutation to a **from-scratch, spec-anchored,
vector-verified cryptographic suite** with a new hybrid post-quantum envelope (format 0x02), keeping every
legacy v0/v0.1 ciphertext decryptable. Then add a pure-Bloom-X crypto library, then (stretch) a native AOT
compiler extension for Bloom-X. Follow ~/Projects/AGENTS.md (fastest, safest, lightest, unique, from scratch,
constellation) and atlas-sigil docs/DESIGN.md charter.

## The target (user's directive, 03:15): "make quantum computers cry"
Not a world-changing claim in one night — a **quantum-hard design goal** made real:
- **Harvest-now-decrypt-later proof by construction:** every v2 key exchange is hybrid
  ephem X25519 + ML-KEM-768 -> HKDF-SHA512; an attacker must break BOTH (a 128-bit-class PQ KEM and
  a 25519-class ECDH). No long-term encryption keys: per-message ephemeral keys, forward secrecy.
- **No weak links:** Argon2id (RFC 9106) for passphrase/seed mode (>= 64 MiB memory cost default in v2),
  XChaCha20-Poly1305 256-bit AEAD, domain-separated HKDF with the full header as AAD, suite-tagged and
  downgrade-proof (v2 refuses unknown suites/versions), nonce-misuse-resistant random 192-bit nonces.
- **Unique, ours, not a wrapper:** everything from scratch in C99 (SHA-2, SHA-3/SHAKE, ChaCha/Poly, Argon2id,
  Curve25519/Ed25519, ML-KEM-768), one compact binary, no OpenSSL/GPU/RAM-hungry runtime in the shipped engine.
- **Bend the limits:** constant memory streaming for arbitrarily large files; seed-length/passphrase strength
  raised via measurable Argon2id cost; every test vector official; fuzz + sanitizers; benchmark table in docs.
- Not a prototype: complete CLI (`keygen|seal|open|sign|verify|hash|bench`), GUI still works, legacy v0/v0.1
  decrypts, docs/CRYPTO.md with full derivation + vector provenance, honest status wording.

## Honesty rules (non-negotiable)
- Do NOT claim a new cipher or a break in cryptography. "Changing cryptography" is delivered as: real standards
  implemented from scratch + verified against official vectors, composed into a novel hybrid envelope design.
- Every primitive accepted only with official known-answer tests passing in `make test`.
- Never commit secrets or generated private keys. Vector files are public, with source URL recorded.
- Security status stays honest in README/SPEC/docs until external review exists.
- Commit locally after each verified milestone (never push; no remote configured).

## Constraints / environment
- Repo: /home/artix/Projects/atlas-sigil (C99, Makefile, git, user Aariz-Kurotsuki <blackshores.org@gmail.com>).
- Tools: gcc 16, clang, python3 3.14, curl, openssl, make. Network available (curl http 200).
- No system installs, no root, no heavy deps. C99 + libc/POSIX only in engine; optional OpenSSL use ONLY in
  cross-check scripts/tests, never in the shipped engine.
- Do not touch unrelated projects. Bloom-X edits: additive only (new stdlib file + tests), separate commits.
- Checkpoint discipline: update docs/NIGHT_CHECKPOINT.md before ending each shift turn.

## Milestones (each ends with: build clean with -Wall -Wextra, `make test` green, checkpoint updated, commit)

### M1 — SHA-2 + HMAC + HKDF   (src/sha2.c,h; tests/test_sha2.c)
- SHA-256, SHA-512 per FIPS 180-4 (incremental update/final, streaming file hash).
- HMAC-SHA256/512 (RFC 2104), HKDF-Extract/Expand (RFC 5869).
- Vectors: NIST FIPS 180-4 examples (abc, 448-bit, 896-bit, million 'a'), RFC 4231 HMAC, RFC 5869 HKDF.
- Accept: all vectors pass; cross-check random inputs against `openssl dgst` via a test script.

### M2 — Keccak / SHA-3 / SHAKE   (src/keccak.c,h; tests/test_keccak.c)
- Keccak-f[1600], sponge, SHA3-256, SHA3-512, SHAKE128, SHAKE256 (FIPS 202).
- Vectors: NIST FIPS 202 examples (empty, "abc", etc.) + long-message vector.

### M3 — ChaCha20 / HChaCha20 / Poly1305 / AEAD   (src/chacha.c,h; tests/test_chacha.c)
- ChaCha20 block + XOR (RFC 8439), HChaCha20, Poly1305 (with constant-time verify), ChaCha20-Poly1305 AEAD,
  XChaCha20-Poly1305 (24-byte nonce, draft-irtf-cfrg-xchacha).
- Vectors: RFC 8439 §2.3.2, §2.4.2, §2.5.2, §2.8.2; draft XChaCha20-Poly1305 vector (fetch from
  datatracker/RFC text; store in tests/vectors/xchacha.txt). Negative tests: tag flip, truncation, nonce reuse guard.

### M4 — BLAKE2b + Argon2id   (src/blake2b.c,h, src/argon2.c,h; tests/test_argon2.c)
- BLAKE2b (RFC 7693) incl. keyed; Argon2id v1.3 (RFC 9106) with parameter validation.
- Vectors: RFC 7693 Appendix A/B, RFC 9106 §5.3 (Argon2id, Argon2i, Argon2d). Keep m,t,p modest in tests.

### M5 — Curve25519: X25519 + Ed25519   (src/curve25519.c,h; tests/test_curve.c)
- Field arithmetic mod 2^255-19, X25519 (RFC 7748) + low-order/all-zero rejection; Ed25519 (RFC 8032) sign/verify
  (SHA-512 from M1). Constant-time ladder, no secret-dependent branches.
- Vectors: RFC 7748 §5.2/§6.1, RFC 8032 §7.1 (TEST 1-3 + SHA(abc) vector), iterative X25519 1/1000-step.
- Cross-check: openssl pkeyutl for random X25519/Ed25519 if usable offline.

### M6 — ML-KEM-768 (FIPS 203)   (src/mlkem.c,h; tests/test_mlkem.c)
- Full keygen/encaps/decaps (ML-KEM-768 first, 1024 if trivial), using M1 SHA3/SHAKE. Implicit rejection.
- KAT: fetch NIST ACVP / official vectors with curl (record URL), or if unavailable: deterministic self-tests
  + roundtrip/negative tests, and LABEL the vectors as self-generated (never pretend KAT).
- Cross-check if a local python module exists; do not install packages.

### M7 — Sigil v2 envelope ("Constellation envelope")   (src/sigil2.c,h; tests/test_sigil2.c; CLI wiring)
- Format 0x02, suite-tagged, AAD-bound header. Two unlock modes:
  * passphrase/seed mode: Argon2id(random 16/32-byte salt) -> XChaCha20-Poly1305; minimum seed length raised (new
    v2 messages require >= 16 chars; short seeds still open legacy only).
  * recipient mode: ephemeral X25519 + ML-KEM-768 encaps -> HKDF-SHA512 -> XChaCha20-Poly1305; recipient identity
    = Ed25519 (sign/verify subcommands), envelope signed by sender Ed25519 (optional but verified when present).
- Streaming chunked AEAD for large files (constant memory, 1 MiB chunks, counter nonces, final-chunk flag,
  truncation/reorder fails closed), atomic temp+rename outputs.
- CLI: `keygen`, `seal`, `open`, `sign`, `verify`, `hash`, `bench` (new); existing `encrypt`/`decrypt` keep
  legacy behavior and MAY emit v2 via new flag only. GUI builds untouched (compile-check).
- Update SPEC.md, README (honest status, still "not audited"), docs/CRYPTO.md (full spec + vector provenance).

### M8 — Review/hardening pass
- ASan/UBSan build run of full tests (`make test` + sanitizer target), fuzz-style random roundtrip loop,
  `-fanalyzer`/valgrind if available, constant-time review notes, clean `make clean && make test`.

### M9 — Bloom-X crypto library (pure Bloom-X)
- File: /home/artix/Projects/Bloom-X/bloomx/stdlib/sigil.bx following existing stdlib style (namespaces, header).
- Implement in Bloom-X: SHA-256, SHA-512(optional), HMAC-SHA256, HKDF, ChaCha20, Poly1305, XChaCha20-Poly1305
  seal/open (24-byte nonce), maybe Argon2id-lite if time. Bit ops on signed 64-bit ints must be handled carefully.
- Tests: examples/03-stdlib/test_sigil_*.bx + tools/sigil_test.py (or a test_...bx) with RFC vectors; run with
  installed `bloomx`; commit separately in Bloom-X repo (additive only). Report API in Bloom-X README or docs.

### M10 — Compiler extension for Bloom-X (stretch)
- Standalone AOT extension (e.g. bloomx/tools/bxaot or new dir bloomx-ext-aot): compiles a typed subset of
  Bloom-X (int/float/bool/str basics, letx/assign, if/elif/else, while/cycle N, functions, write, bounds-checked
  list/string ops) to x86-64 ELF directly, safety checks on by default (overflow, bounds, type tags), performance
  target C-like. Differential tests vs VM on generated programs (reuse jit/loop fuzz styles). Docs + honest limits.
- Only start when M1–M9 are complete and green.

## Definition of done (night shift)
M1–M7 verified + committed, M8 done, M9 done, M10 as far as time allows with docs.
Then: write NIGHT_DONE, final summary in docs/NIGHT_REPORT.md, delete/disable the night-shift automation.
(Historical: this happened at 05:10 +06; the user then asked for work to continue, NIGHT_DONE was
removed from the worktree, and M11/M12 below were added.)

### M11 — ML-DSA-65 (FIPS 204) primitive   (src/mldsa.c,h; tests/test_mldsa.c)
- From-scratch ML-DSA-65 keygen/sign/verify in C99 using keccak.c SHAKE128/256; deterministic core
  (caller-supplied seeds/randomness); external, internal and external-mu interfaces; no malloc.
- Official NIST ACVP sample vectors (keyGen, sigGen external/internal/externalMu deterministic+hedged,
  sigVer positive+negative) stored in tests/vectors_mldsa65_acvp.txt with provenance URLs.
- DONE and committed; see docs/NIGHT_CHECKPOINT.md M11 section.

### M12 — Post-quantum signatures in the suite (additive)   [DONE, v0.5.0]
- Wire ML-DSA-65 into identity files (new version carrying an ML-DSA-65 key pair), detached signatures
  (hybrid Ed25519 + ML-DSA-65, new algorithm id) and the v2 envelope trailer (hybrid), while continuing
  to read existing v1 identities, ASS1 Ed25519 signatures and ASG2 alg 1 Ed25519 envelopes unchanged.
- CLI: keygen generates the full hybrid identity; sign/verify and seal/open --sign-key/--pub use hybrid
  by default for new outputs; opening/verifying old Ed25519-only artifacts still works. Bench ML-DSA-65.
- New tests for hybrid round-trips, mixed-key rejection, legacy compatibility and CLI; update docs.
- DONE in v0.5.0: v2 `ASK2`/`ASP2` identities (2501/3205 bytes, 160-byte keygen random), legacy
  `ASK1`/`ASP1` still readable; hybrid 5363-byte `ASG2`/`ASS1` v2 alg 2 signatures (Ed25519 +
  ML-DSA-65, deterministic rnd=0, contexts ENVELOPE/DETACHED), legacy 102-byte v1 alg 1 readable;
  CLI/bench/tests/docs updated. See docs/NIGHT_CHECKPOINT.md M12 section for verification details.
- M12.1 (v0.5.1): hedged ML-DSA-65 signing with OS randomness in the CLI (`sg2_options.sign_mldsa_rnd`,
  library default remains deterministic); wire format unchanged; tests updated.
- M13 (v0.6.0): downgrade protection — a v2 expected identity refuses legacy Ed25519-only
  trailers and detached signatures by default; legacy still works with v1 public keys or explicit
  `--allow-legacy-signature` opt-in (warning on stderr); library callers opt in by passing only the
  bare `expected_signer` Ed25519 key. Tests and docs updated.
- M13.1 (post-review fix): library `sg2_options.allow_legacy_signature` lets callers
  (CLI and GUI included) accept legacy trailers alongside a full v2 identity without
  disabling hybrid verification; previously the CLI flag made hybrid-signed envelopes fail.
  Regression test added to `tests/test_v2_cli.sh`.
- M14 (v0.7.0): encrypted private key files — `keygen --passphrase-file` writes a 2574-byte
  `ASKE` file (Argon2id with seed-mode bounds + XChaCha20-Poly1305 over the `ASK2` bundle,
  header bound as AAD); `seal --sign-key`, `open --key` and `sign --key` unlock it with
  `--key-passphrase-file`. Plain `ASK1`/`ASK2` keys unchanged; wrong passphrase/tamper and
  missing passphrase fail closed; passing `--key-passphrase-file` for a plaintext key is
  rejected. Library wrap/unwrap API, 33 new library checks, CLI tests and docs updated.
- M15 (v0.8.0): `keywrap` command — encrypt an existing plaintext v2 private key, or rekey
  an encrypted `ASKE` key under a new passphrase/fresh Argon2id params, atomically without
  printing plaintext; `--key` may equal `--out` (in place); legacy `ASK1` input, `--out -`
  and outputs equal to passphrase files refused; `keygen` also refuses to overwrite its
  passphrase file. CLI tests and docs updated.
- M16 (v0.9.0): multi-recipient envelopes — new wire mode `0x03` (header 18 + 1168·n
  bytes, 1–16 slots: ephemeral X25519 key, ML-KEM-768 ciphertext, wrapped content key
  + tag). A random content key encrypts the chunk stream; each slot derives
  `kek||nonce = HKDF-SHA512(salt=zeroed-wrap header, IKM=ss_ec||ss_kem, info="ATLAS-SIGIL-V2 multi-wrap", L=56)`
  and wraps the content key with XChaCha20-Poly1305 using the header as AAD. Open tries
  one private key against every slot and stops at the first authenticating wrap; any
  tamper in any slot fails for all recipients. Sender signatures are allowed in
  recipient and multi-recipient modes; still refused in seed mode. CLI `seal` takes
  repeated `--pub` (max 16, one keeps recipient mode, 2+ use multi). Library
  `sg2_options.recipients/recipient_count`, 43 new library checks (284 total), new
  CLI tests, docs updated.
- Post-M16 follow-ups (v0.9.0, additive): multi-recipient fuzz loop (fuzz harness now 432
  checks; soak 2252 checks at 300 recipient iterations), 16-recipient and malformed-header CLI
  tests, encrypted-key + multi interaction tests, output-overwrite guards for all key/seed/
  passphrase inputs (path aliases included), and `inspect` for unauthenticated v2 header
  metadata. Docs/spec updated; all committed locally.
