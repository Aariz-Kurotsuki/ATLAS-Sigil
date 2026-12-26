# NIGHT SHIFT CHECKPOINT — atlas-sigil

Updated: 2026-12-27 04:20 +06
Current phase: M1–M8 complete and verified; next is M9 (Bloom-X pure-language crypto library), then M10 (stretch).
Goal (user directive 03:15): evolve ATLAS-Sigil into a quantum-hard-design, from-scratch suite
(hybrid ML-KEM-768 + X25519, Argon2id, XChaCha20-Poly1305, Ed25519) per docs/ROADMAP.md M1..M10;
Bloom-X pure-language crypto lib; then Bloom-X AOT compiler extension.
Done marker: NIGHT_DONE (repo root)

## State checklist
- [x] M0 recon: v0.1 prototype builds, make test green.
- [x] Roadmap written: docs/ROADMAP.md
- [x] M1 SHA-2/HMAC/HKDF — src/sha2.{c,h}, tests/test_sha2.c, 43/43 pass
- [x] M2 Keccak/SHA-3/SHAKE — src/keccak.{c,h}, tests/test_keccak.c, 24/24 pass
- [x] M3 ChaCha/HChaCha/Poly1305/AEAD — src/chacha.{c,h}, tests/test_chacha.c, 35/35 pass
- [x] M4 BLAKE2b/Argon2id — src/blake2b.{c,h}, src/argon2.{c,h}, test_blake2b (21/21), test_argon2 (22/22)
- [x] M5 X25519/Ed25519 — src/curve25519.{c,h}, tests/test_curve.c, 97/97 pass (RFC 7748/8032 vectors)
- [x] M6 ML-KEM-768 — src/mlkem.{c,h}, tests/test_mlkem.c (17/17 incl. 7 official ACVP vectors),
      tests/vectors_mlkem768_acvp.txt from usnistgov/ACVP-Server (2 keyGen, 3 encap, 2 decap; URLs in header)
- [x] M7 Sigil v2 envelope + CLI — src/sigil2.{c,h}, tests/test_sigil2.c (150/150),
      tests/test_v2_cli.sh, CLI v0.4.0, docs/CRYPTO.md + SPEC/README updated. COMMITTED d716732.
- [x] M8 hardening/sanitizers — ASan/UBSan full suite green, fuzz test, gcc/clang analyzers clean,
      constant-time review notes in docs/HARDENING.md. COMMITTED this turn (see git log).
- [x] M9 Bloom-X sigil.bx library — committed in Bloom-X fc43257 (stdlib/sigil.bx, examples/03-stdlib/test_sigil.bx, docs).
- [ ] M10 Bloom-X AOT compiler extension (stretch)

## M8 delivered
- `tests/test_sigil2_fuzz.c`: fixed-seed deterministic fuzz harness wired into `make test`.
  40 signed recipient iterations (zero/small/1 MiB-boundary/random sizes up to ~2 MiB, exact
  envelope-size formula, 2 random bit flips, random truncation, trailing byte; all negatives must
  fail closed) + 8 seed-mode iterations with Argon2 8192 KiB/t=1/p=1. 312 checks pass in ~4.6 s.
- `Makefile`: fuzz test target; new `sanitize` target (clean + test with ASan+UBSan, leak detection,
  UBSan halt); clean updated; .PHONY updated. `.gitignore` adds fuzz binary.
- `src/sha2.c`: UBSan found zero-length `memcpy` with NULL pointer in streaming update path via HKDF;
  `sg_sha256_update` / `sg_sha512_update` now return early on len 0. Also `sg_ct_equal` uses a volatile
  accumulator; `src/chacha.c` Poly1305 `ct_equal` same.
- `src/main.c`: input_open now always returns an owned fd >= 3 (stdin duplicated with F_DUPFD_CLOEXEC),
  fixing a possible fd leak when stdin is closed at startup (open() returning fd 0 was mistaken for
  stdin); input_close closes all non-negative fds; output_abort decides by kind, not fd number;
  read_small_file rejects NULL/invalid args; consolidated dead have_out stores via cleanup path.
  Smoke-tested hash with stdin closed (file input still works; default stdin input exits 1 cleanly).
- `docs/HARDENING.md` written: sanitizer finding/fix, fuzz scope/results, gcc -fanalyzer + clang analyzer
  results/fixes, constant-time/zeroization review notes and explicit non-coverage (no formal audit,
  no side-channel proof, valgrind unavailable, Argon2 memory access by design, etc.).
- Removed previously committed test binaries from git tracking with `git rm --cached` (tests/test_argon2,
  test_blake2b, test_chacha, test_keccak, test_mlkem, test_sha2); files remain build outputs, now ignored.
- README build section mentions sanitize and links HARDENING.md; CRYPTO known limits links it.

## Tests run (M8)
- `make clean && make test` (normal -O2): core, codec, engine, message; sha2 43, keccak 24, chacha 35,
  blake2b 21, argon2 22, mlkem 17 (7 official ACVP), curve 97, sigil2 150, fuzz 312; CLI, sigil,
  v2 CLI: ALL PASS (exit 0). GUI skipped by make test (not built).
- `make sanitize` (ASan+UBSan, leak detection): ALL PASS, exit 0, no sanitizer diagnostics
  (final log /tmp/opencode/m8_sanitize.log).
- `make clean && make all` -> warning-free; `./tests/test_gui.sh ./atlas-sigil-gui` -> all passed.
- `gcc -fanalyzer` on all 12 src/*.c: clean. `clang --analyze` on sigil2.c and main.c: clean.
- `./atlas-sigil bench` (0.4.0, portable C99): ML-KEM keygen 0.352 ms, encaps 0.395 ms, decaps
  0.410 ms; X25519 0.236 ms; Ed25519 keygen 0.418 ms, sign 0.876 ms, verify 0.976 ms;
  XChaCha20-Poly1305 133.1 MiB/s; SHA-256 90.9 MiB/s; SHA3-256 33.5 MiB/s; Argon2id default
  832.8 ms (65536 KiB, t=3, p=1).
- `date` at start of this continuation: 2026-12-27 04:11 +0600.

## Decisions so far
- Legacy v0/v0.1 ciphertext and CLI behavior stay working; v2 is additive (format 0x02).
- Every primitive has official/RFC or independently cross-checked vectors; self-generated regression digest
  in test_sigil2 is labelled as such (not an external vector).
- ML-KEM API deterministic (caller supplies d, z, m); Argon2 caller-provided memory (no malloc).
- Signed v2 envelopes require expected signer at open (fail closed); embedded signer key alone is not trusted.
- Subagent M5 completed and reviewed; no subagents running now.
- M7 commit d716732; M8 commit follows this checkpoint.

## M9 delivered (Bloom-X repo, commit fc43257)
- `bloomx/stdlib/sigil.bx` (771 lines): pure-BloomX SHA-256, HMAC-SHA256, HKDF-SHA256, HChaCha20,
  ChaCha20 block/xor, Poly1305 (+ verify), ChaCha20-Poly1305 AEAD seal/open, XChaCha20-Poly1305 seal/open
  (24-byte nonce), sigil_hex/unhex/text_bytes. Byte lists (ints 0..255); 65,536-entry XOR table
  (~0.05 s, ~1 MiB); explicit 26-bit-limb Poly1305 safe in signed 64-bit ints; guards return none / /[]
  for bad lengths, bad counter, non-byte lists, counter wrap.
- `bloomx/examples/03-stdlib/test_sigil.bx`: FIPS 180-4 SHA-256, RFC 4231 HMAC cases 1-4/6/7, RFC 5869
  HKDF cases 1-3, RFC 8439 ChaCha/Poly1305/AEAD, draft XChaCha HChaCha + A.1, tamper/truncation/wrong
  key/length negatives, counter-wrap guard, empty/1/64/65/1000-byte round-trips with AAD.
- Docs: bloomx/docs/bloomx_docs.md new `stdlib/sigil.bx` section (status: educational, not constant-time,
  not audited); bloomx/README.md stdlib table row. No core Bloom-X files changed. Not pushed.
- Verification: `BLOOMX_STDLIB=$PWD/bloomx/stdlib bloomx --no-cache --check` module + test ok;
  test run prints `sigil tests: all passed` (~1.0 s, --no-cache and cached modes); namespace import
  `resonate "sigil.bx" as s` and selective import both work; existing test_json.bx still passes.
- Date at M9 completion: 2026-12-27 04:30 +0600. Git status clean in both repos.
- Honest status: educational/experimental pure-language crypto, not constant-time, not audited.

## Next exact step
M10 (stretch): standalone additive AOT compiler under `bloomx/tools/bxaot/` in Bloom-X (do not change
core Bloom-X). Typed subset -> direct x86-64 machine code in an ELF64 binary, safety checks on,
differential tests vs the installed `bloomx` VM, docs with honest limits. Then write NIGHT_DONE and
docs/NIGHT_REPORT.md, update this checkpoint, commit locally in atlas-sigil (and Bloom-X if any change),
and delete automation aut_2b4316072001gIbxQsT6S0HOKc.
