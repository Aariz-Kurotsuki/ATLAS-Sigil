# NIGHT REPORT — atlas-sigil + Bloom-X

Date: 2026-12-27 (night shift; report written 05:10 +0600, updated 2026-12-27 09:18 +0600 through M11–M16 and all follow-ups incl. multi/inspect/header/keyfile boundary tests, a 500-iteration fuzz soak, and final clean-build verification; consolidated single-file report refreshed 12:49 +0600 with the post-shift Bloom-X compiler re-check and final repository state)
Workspaces: `/home/artix/Projects/atlas-sigil` and `/home/artix/Projects/Bloom-X`
All work committed locally; **nothing pushed**. There is no `NIGHT_DONE` marker: the user asked for
work to continue, so the shift carried on past M10. This report was originally the M1–M10 summary;
the M11–M16 continuation is appended below.

## What was built

The night-shift goal was to evolve ATLAS-Sigil into a quantum-hard-design, from-scratch
cryptography suite and then extend Bloom-X with a pure-language crypto library and a standalone
AOT compiler. Everything below was implemented during this shift and verified on this machine.

### atlas-sigil (C99 engine + CLI + GTK3 GUI)

| Milestone | Commit | Delivered |
|-----------|--------|-----------|
| M1–M3 | `4e2c0e0` | From-scratch SHA-256/512, HMAC, HKDF (43 tests); Keccak/SHA-3/SHAKE (24); ChaCha20/HChaCha20/Poly1305/(X)ChaCha20-Poly1305 (35) — RFC/NIST vectors |
| M4 | `ddbc11f` | From-scratch BLAKE2b (21) and Argon2d/i/id (22) — RFC 7693/9106 vectors |
| M5 | `45a4866` | From-scratch X25519 and Ed25519 (97) — RFC 7748/8032 vectors |
| M6 | `cacaed3` | From-scratch ML-KEM-768 (17 incl. 7 official NIST ACVP vectors, seeded from usnistgov/ACVP-Server) |
| M7 | `d716732` | v2 "Constellation" envelope (format 0x02): hybrid X25519 + ML-KEM-768 recipient mode, Argon2id passphrase mode, 1 MiB chunked XChaCha20-Poly1305 streaming AEAD, optional Ed25519 signature, keygen/sign/verify/hash/bench CLI (150 library tests + CLI script) |
| M8 | `a35cbcf` | Hardening: deterministic 312-check fuzz harness, ASan+UBSan green across the suite, gcc `-fanalyzer` and clang analyzer clean, zero-length memcpy UBSan fix, fd-handling fix, `docs/HARDENING.md` review notes |
| M11 | `e517334` | ML-DSA-65 (FIPS 204) from scratch (`src/mldsa.{c,h}`): 67 checks incl. 17 official NIST ACVP sample vectors (keyGen/sigGen/sigVer) |
| M12 | `28860e1` | Hybrid Ed25519 + ML-DSA-65 signatures in v2 identities (`ASK2`/`ASP2`, 2501/3205 bytes), self-framing 5363-byte `ASG2` trailers and `ASS1` detached signatures (alg 2); legacy 102-byte v1 signatures still readable; CLI/bench/docs (v0.5.0) |
| M12.1 | `ba69675` | Hedged ML-DSA-65 signing in the CLI using OS randomness (`sign_mldsa_rnd`); library default stays deterministic; wire format unchanged (v0.5.1) |
| M13 | `14677d3` | Downgrade protection: v2 public identities refuse legacy Ed25519-only trailers/signatures by default; explicit opt-in via bare v1 key or `--allow-legacy-signature` with stderr warning (v0.6.0) |
| M14 | `c1d2005` | Encrypted private key files (`ASKE`, 2574 bytes: Argon2id with seed-mode bounds + XChaCha20-Poly1305 over the `ASK2` bundle, 57-byte header as AAD); `keygen --passphrase-file`, `--key-passphrase-file` on seal/open/sign; wrong passphrase/tamper fail closed (v0.7.0) |
| M15 | `a40a027` | `keywrap` command: encrypt an existing plaintext v2 key or rekey an `ASKE` key under a new passphrase/fresh Argon2id params, atomically, in-place allowed; refuses legacy `ASK1`, `--out -`, and outputs equal to passphrase files; `keygen` also refuses to overwrite its passphrase file (v0.8.0) |
| M16 | `12cc82f` | Multi-recipient envelopes, additive wire mode `0x03`: header `18 + 1168·n` bytes (1–16 slots of `epk(32) || mlkem_ct(1088) || wrapped_ck(32) || tag(16)`); random content key per envelope wrapped per recipient with HKDF-SHA512 (salt = header with wrap/tag fields zeroed, info `ATLAS-SIGIL-V2 multi-wrap`, L=56) + XChaCha20-Poly1305 (AAD = zeroed-wrap header); any listed recipient key opens; signatures allowed in recipient/multi modes; CLI `seal` accepts repeated `--pub` (max 16); 43 new library checks (284 total) + CLI tests (v0.9.0) |
| docs | `fe8e917`, `831ad42` | Night checkpoint through M10 |

Legacy v0/v0.1 ciphertext, CLI and GUI still work; v2 is additive. The engine and CLI depend only
on C99 + libc + POSIX; the GUI uses the existing GTK3. No OpenSSL or third-party crypto is linked
into the shipped engine (OpenSSL/Python were used only for independent cross-checks where noted).

### Bloom-X

| Commit | Delivered |
|--------|-----------|
| `fc43257` (M9) | `bloomx/stdlib/sigil.bx`: pure-BloomX SHA-256, HMAC, HKDF, HChaCha20, ChaCha20, Poly1305, ChaCha20-Poly1305, XChaCha20-Poly1305, hex helpers; RFC/FIPS vector test `examples/03-stdlib/test_sigil.bx` prints `sigil tests: all passed`; docs updated. No core changes. |
| `fc8a842` (M10) | `bloomx/tools/bxaot/`: additive C99 ahead-of-time compiler for a statically typed Bloom-X subset emitting a freestanding Linux x86-64 static ELF directly (own lexer/parser/typechecker/x86-64 emitter/runtime helpers/ELF writer; no assembler, linker, libc). 23 golden, 2 local, 17 trap, 25 compile-error tests + differential runner + deterministic fuzzer; `README.md` documents subset, semantics, safety, limits and honest status. |

M10 supported subset: int (i64), bool, byte-oriented str, int-only lists with value semantics,
void returns, `letx`/assignment/index assignment, `if/elif/else`, `cycle while/N/each`,
`break/continue`, `<~`, up to 6 parameters, hoisted functions incl. mutual recursion, comments,
and built-ins `write`, `str.len/bytes/char`, `list.len/push/pop`. Runtime checks cover bounds
(incl. negative indices), overflow on add/sub/mul/neg, div/mod by zero, `INT64_MIN/-1`, empty
`list.pop`, stack depth >4096 (matching the VM's limit), 1 GiB bump heap OOM; traps print
`bxaot runtime error: ...` to stderr and exit 70. Compiler allocations are leak-tracked and freed
at exit.

## Verification actually run

### M1–M8 (atlas-sigil, from checkpoint)
- `make clean && make test` (-O2): all primitive suites (sha2 43, keccak 24, chacha 35, blake2b 21,
  argon2 22, mlkem 17 incl. 7 official ACVP, curve 97, sigil2 150, fuzz 312), CLI, sigil, v2 CLI
  script — ALL PASS, exit 0. GUI skipped by `make test` (not built in that run).
- `make sanitize` (ASan+UBSan with leak detection): ALL PASS, exit 0, no diagnostics.
- `make clean && make all` warning-free; `./tests/test_gui.sh ./atlas-sigil-gui` all passed;
  `gcc -fanalyzer` on all 12 `src/*.c` clean; `clang --analyze` on `sigil2.c` and `main.c` clean.
- M8 benchmark (`./atlas-sigil bench`, portable C99): ML-KEM keygen 0.352 ms / encaps 0.395 ms /
  decaps 0.410 ms; X25519 0.236 ms; Ed25519 keygen 0.418 ms / sign 0.876 ms / verify 0.976 ms;
  XChaCha20-Poly1305 133.1 MiB/s; SHA-256 90.9 MiB/s; SHA3-256 33.5 MiB/s; Argon2id default
  832.8 ms (65536 KiB, t=3, p=1).

### M9 (Bloom-X, commit fc43257)
- `BLOOMX_STDLIB=$PWD/bloomx/stdlib bloomx --no-cache --check` on module and test, and the vector
  test run, printed `sigil tests: all passed` (~1.0 s; cached and uncached); namespace and selective
  imports work; existing `test_json.bx` still passes.

### M10 (Bloom-X, commit fc8a842)
- `make clean && make`: warning-free with gcc 16.2.1 under
  `-std=c99 -Wall -Wextra -Wpedantic -Wshadow -Wconversion`.
- `make test`: `fuzz: 20 passed, 0 failed (seed base 20261227)`;
  `bxaot tests: 108 passed, 0 failed (differential: yes)`.
  Breakdown: 67 native checks (23 golden, 2 local, 17 traps, 25 compile errors) + 40 differential
  checks against `/usr/local/bin/bloomx --no-cache` (23 golden + 17 traps) + fuzzer.
- Longer differential fuzz: `gen_fuzz.py --seed 20261227 --count 100` → 100 passed, 0 failed.
- `make sanitize` (ASan+UBSan, LSan on): 108 passed, 0 failed, no sanitizer diagnostics.
- Release binary rebuilt after sanitizer run.
- Post-shift re-check (2026-12-27 12:49 +0600): `cd bloomx/tools/bxaot && make test` →
  `fuzz: 20 passed, 0 failed (seed base 20261227)`; `bxaot tests: 108 passed, 0 failed
  (differential: yes)`; working tree clean at `fc8a842`.
- Bugs found and fixed during bring-up (all covered by tests now): RSP/R12 SIB addressing, prologue
  zero-loop patch, `INT64_MIN / -1` and `% -1`, mmap error check, negative string-index reload,
  equality `setcc` inversion, `not` codegen, zero-parameter prologue zeroing saved RBP, `list.push`
  clobbering RDI while evaluating its value argument (caused both a stdout mismatch and a SIGSEGV;
  fixed, regression cases added as `tests/cases/23_list_push_arg_eval.bx` and
  `tests/traps/17_push_value_oob.bx`), and fuzzer generator assigning to loop counters (fixed).

### M11–M16 verification (atlas-sigil)
- M11: `tests/test_mldsa` 67/67 (17 official ACVP sample vectors from NIST's ACVP-Server repository,
  provenance recorded in `tests/vectors_mldsa65_acvp.txt` and `docs/CRYPTO.md` §3); `make test` and
  `make sanitize` green at M11.
- M12/M12.1: `make test` ALL PASS at v0.5.0 and v0.5.1 (sigil2 208/212 checks as of M13; fuzz 312;
  mldsa65 67; mlkem768 17; curve 97; all CLI/GUI scripts); `make sanitize` ALL PASS; release builds
  warning-free. Hedged signing is checked by the CLI script (two signatures of the same message
  differ only after the unsigned prefix, both verify).
- M13: signature checks: legacy trailer/signature refused for a v2 `--pub` by default (no output
  file), accepted with `--allow-legacy-signature` plus warning; v1 `--pub` and bare Ed25519 library
  key remain the explicit legacy paths. `make test` and `make sanitize` ALL PASS.
- M14: `make test` and `make sanitize` ALL PASS (sigil2 241; fuzz 312; mldsa65 67; mlkem768 17;
  curve 97; CLI/GUI scripts); ASKE round-trip, wrong passphrase, header/body tamper, bounds and
  overwrite refusals covered in library and CLI tests.
- M15: `make test` and `make sanitize` ALL PASS; keywrap tests cover plaintext→ASKE, rekey
  old→new, in-place `--key == --out`, wrong/missing old passphrase, `ASK1` refusal, `--out -`,
  passphrase-file overwrite refusal, bad Argon2 params and short passphrase.
- M16 (final state, 2026-12-27 07:04–07:08 +06): clean release build warning-free,
  `atlas-sigil 0.9.0` / `atlas-sigil-gui 0.9.0`; `make test` ALL PASS (sigil2 284, fuzz 312,
  mldsa65 67 incl. 17 ACVP, mlkem768 17 incl. 7 ACVP, curve 97, sha2 43, keccak 24, chacha 35,
  blake2b 21, argon2 22, core/codec/engine/message, legacy CLI, legacy message, v2 CLI, GUI
  argument tests); `make sanitize` (ASan+UBSan+LSan) ALL PASS with 0 sanitizer diagnostics (GUI
  skipped as before); release binaries rebuilt clean afterwards; smoke test (two keygens, `seal`
  with two `--pub`, open with the second key, `cmp` ok) and `tests/test_v2_cli.sh` passed.
- Extra static analysis (07:10 +06): `gcc -fanalyzer` and `clang --analyze` on the modified
  `src/sigil2.c` and `src/main.c` were clean (exit 0, no warnings).
- Post-M16 follow-up (07:11–07:14 +06): `tests/test_sigil2_fuzz.c` was extended with a fixed
  12-iteration multi-recipient loop (2–3 recipients, signed and unsigned, 0 / 1 MiB boundary /
  2 MiB sizes, every recipient opens, non-recipient rejected, random wrap-field bit flip,
  payload flip, truncation, trailing byte). Measured 432 checks passed, 0 failed, ~6.0 s in a
  normal build (was 312 checks); `make test` ALL PASS and `make sanitize` ALL PASS with 0
  sanitizer diagnostics; release binaries rebuilt warning-free; `sh tests/test_v2_cli.sh` passed.
  A longer fuzz run (`./tests/test_sigil2_fuzz 200`) produced 1552 checks, 0 failed (~20 s).
  CLI tests were also added for the 16-recipient maximum boundary (accepted, count byte 16, size
  formula, a late slot opens, non-recipient rejected) and malformed multi headers (header
  truncated to 100 bytes; count bytes set to 0, 3 and 17) — all rejected with no output file and
  clear messages (`invalid multi-recipient count in header`, `truncated v2 header`).
- All counts above are from commands actually run in this workspace on 2026-12-27; nothing was
  pushed and no external service/telemetry was used.

## Honest limits and framing

- **"Quantum-hard" framing:** the design follows standard hybrid post-quantum practice — X25519 +
  ML-KEM-768 for recipient confidentiality, Argon2id for passphrases, XChaCha20-Poly1305 AEAD,
  Ed25519 signatures — with all primitives implemented from scratch and checked against RFC/NIST/
  ACVP vectors. This is **not** a claim of a new cryptographic breakthrough or of a proof that a
  quantum computer cannot break it. The v2 composition ("Constellation" envelope) is novel and has
  **not** been externally reviewed.
- **Not audited, no formal verification, no side-channel proof.** The README, `docs/CRYPTO.md` and
  `docs/HARDENING.md` state this plainly; do not use these builds to protect real secrets. Argon2's
  memory access pattern is data-dependent by design; constant-time review was best-effort only.
- **Legacy v0.1** seeds are short and use a fast custom KDF; kept for compatibility only.
- **ML-KEM-768** vector coverage is the 7 official ACVP cases plus internal consistency checks, not
  an exhaustive validation suite.
- **M10 subset deviations from the roadmap sketch:** no `float` type and no runtime type tags were
  implemented (the compiler is statically typed; floats were left out of the documented subset).
  bxaot deliberately differs from the Bloom-X VM in documented ways (byte-oriented strings vs UTF-8
  codepoint ops; int-only lists; bool-only `and/or`; same-type `==`; hoisted functions; fallthrough
  zero values; `write()` with no args; exit 70 vs exit 1 for runtime errors). No maps, closures,
  imports/stdlib, FFI, GC or nested functions.
- **M10 runtime limits:** Linux x86-64 only; monotonic 1 GiB bump heap with no GC; 32-bit data
  addresses; no extra W^X/RELRO/stack-protector hardening in generated executables beyond RX/RW
  segment permissions; no stack unwinding on trap; 8 MiB input cap; max 6 parameters; loop nesting
  max 64. Built and tested only with gcc 16.2.1 on this machine.
- **Test scope:** all results above are from the commands actually run on 2026-12-27; no coverage
  claim beyond the checked-in suites; GUI not rebuilt in the M8 continuation's final test run (it was
  verified by its script earlier). `make test` intentionally skips the GUI.
- **M11–M16 limits:** ML-DSA-65, hybrid identities/trailers/detached signatures, encrypted `ASKE`
  keys, `keywrap` and multi-recipient mode remain **unaudited**; passing ACVP sample vectors and
  negative tests is not a security proof. ML-DSA-65 vector coverage is 17 official ACVP sample
  cases plus internal checks, not an exhaustive validation suite. Encrypted keys protect keys at
  rest only; an unlocked key and passphrase exist in process memory while a command runs, and weak
  passphrases stay weak. Legacy `ASK1` keys cannot be wrapped. Multi-recipient mode caps at 16
  recipients, adds 1168 bytes of header per recipient, reveals the recipient count, stores no
  recipient public keys, tries slots sequentially on open (work grows linearly, max 16 tries), and
  all recipients share one content key (each slot has its own ephemeral X25519 + ML-KEM-768
  exchange). Downgrade protection (M13) is an explicit policy opt-in, not a new wire version.

### Post-M16 follow-up 4: output-overwrite guards

An audit found `open`, `seal`, `sign`, and legacy `encrypt`/`decrypt` could write output over the
key, seed, or passphrase files they read, including via `./` aliases. A shared `paths_collide`
helper (literal equality plus device/inode comparison) now refuses those collisions in `src/main.c`,
while keeping `keywrap` in-place rekeying and `seal`/`open` in-place over `--in` allowed; `sign`
also refuses to overwrite its input. CLI tests cover each guard, alias cases, positive in-place
roundtrips, and additional option/file error paths. Docs (`CRYPTO.md` §7, `SPEC.md` §6.1,
`README.md`, `HARDENING.md` §6) record the behaviour. Verification: `make test` and `make
sanitize` pass (0 diagnostics), `gcc -fanalyzer`/`clang --analyze` clean on `src/main.c`, release
binaries rebuilt warning-free at 0.9.0, local commit only.

### Post-M16 follow-up 5: `inspect` header metadata + docs consistency

A consistency pass fixed the help wording (`format 0x02, modes 0x01-0x03`) and added the small
`atlas-sigil inspect [--in FILE]` subcommand: it validates and prints v2 header metadata
(envelope, mode, signed flag, recipient count, header size) without decrypting or authenticating
the payload. CLI tests cover valid seed/recipient/multi headers (including stdin), tampered
payload honesty, truncated headers, bad fixed-header fields, signed-in-seed, invalid multi
counts, and non-v2 input. README, SPEC §6.1/§6.2, CRYPTO §7/§8, HARDENING §6 and the checkpoint
were updated. Verification: `make test` and `make sanitize` pass (0 diagnostics),
`gcc -fanalyzer`/`clang --analyze` clean on `src/main.c`, release rebuilt warning-free at
0.9.0, local commit only.

### Post-M16 follow-up 6: long fuzz soak and record cleanup

`./tests/test_sigil2_fuzz 300` passed 2252 checks with 0 failures in ~28.6 s (300 recipient
iterations plus the fixed seed and multi-recipient loops). Two stale statements at the top of
`docs/NIGHT_CHECKPOINT.md` were corrected (the report is current through M16 and follow-ups;
M11 suite wiring happened in M12).

### Post-M16 follow-up 7: signed multi-recipient stdin/stdout test

Added CLI coverage for a signed multi-recipient envelope created and opened purely through
stdin/stdout (header/size checked, roundtrip verified) and confirmed a wrong-signer failure
releases zero bytes to stdout. `make test` remains fully green.

### Post-M16 follow-up 8: CLI synopsis consistency

Corrected the `CRYPTO.md` §7 CLI synopsis for `open` (the key passphrase option belongs with
`--key`, not only with `--pub`) and split `seal` into its seed form (with `--argon2-*`) and
recipient form to match `SPEC.md` and the implementation.

### Post-M16 follow-up 9: library-level 16-recipient maximum test

Added library coverage for the full 16-recipient envelope: exact header/envelope size and
LE32 count, opening from the first, a middle and the last slot, non-recipient rejection, and
exact error strings for header counts 0 and 17 and for a mismatched recipient key. `sigil2`
library checks are now 290; `make test` and `make sanitize` pass.

### Post-M16 follow-up 10: library header-validation error suite

Added `test_header_errors()` covering exact fail-closed errors for empty input, truncated seed/
recipient/multi headers at their boundaries, signed flag in seed mode, signed headers without an
expected signer, and fixed-header field errors; tightened existing signer-requirement checks to
exact messages. `sigil2` library checks are now 310. The first sanitizer run caught a
stack-buffer-overflow read in the new test itself (length 24/16 passed with a 14-byte buffer);
after fixing the test buffers, `make sanitize` reported 0 diagnostics and `make test` passed.

### Post-M16 follow-up 11: library seed-header Argon2 bounds and passphrase length

Extended `test_header_errors()` with exact-error checks for seed-header Argon2id m/t/p bounds
(below/above limits and the minimum accepted boundary) and passphrase length (15/257/missing),
building valid headers with a `mk_seed_hdr()` helper. `sigil2` library checks are now 320;
`make test` and `make sanitize` pass.

### Post-M16 follow-up 12: pre-return fuzz soak

`./tests/test_sigil2_fuzz 500` passed 3652 checks with 0 failures in ~45.7 s (500 recipient
iterations plus the fixed seed and multi-recipient loops). Main docs had no stale test-count
references; working tree clean at `atlas-sigil` / `atlas-sigil-gui` 0.9.0.

### Post-M16 follow-up 13: keyfile ASKE bounds and exact errors

Extended `test_keyfiles()` with Argon2id lower/upper bounds for `sg2_keyfile_wrap` and
`sg2_keyfile_unwrap`, 257-byte passphrase rejection, and exact error-message assertions across
all existing keyfile failure paths. `sigil2` library checks are now 330; `make test` and
`make sanitize` pass.

## Repository state at end of shift

- `atlas-sigil`: M0–M16 are committed locally (M11 `e517334`, M12 `28860e1`, M12.1 `ba69675`,
  M13 `14677d3`, M14 `c1d2005`, M15 `a40a027`, M16 `12cc82f`). Post-M16 follow-ups through
  M16.13 are committed locally (`3ecb65f` records the final clean-build verification); the
  visual companion `docs/night-report.html` was added in `b3adc39` on top of that, and this
  single-file Markdown report is the canonical text record (see `docs/NIGHT_CHECKPOINT.md` for
  each follow-up, commit, and exact state). Final library count is 330 checks; working tree
  clean; remote not pushed.
- `Bloom-X`: M9 `fc43257`, M10 `fc8a842` (bxaot AOT compiler, 108/108 checks re-verified at
  12:49 +0600); working tree clean; remote not pushed.
- Final verification (2026-12-27 09:18 +06): clean-build `make clean && make test` from scratch passed all
  test binaries (sigil2 330/0, fuzz 432/0, mldsa65 67 incl. 17 ACVP, mlkem768 17 incl. 7 ACVP,
  curve 97, primitives, legacy/v2 CLI; GUI argument tests then passed after `make` rebuilt the
  GUI); release rebuilt warning-free at `atlas-sigil 0.9.0` / `atlas-sigil-gui 0.9.0`;
  `make sanitize` ALL PASS, 0 diagnostics at 08:51 +06; fuzz soak `./tests/test_sigil2_fuzz 500`
  3652/0; `gcc -fanalyzer` and `clang --analyze` clean on the unchanged `src/main.c`.
- The original 05:10 shift automation `aut_2b4316072001gIbxQsT6S0HOKc` was deleted after the first
  report; the continuation automation is `aut_2b4d39261001V3TTOAXx7sdYF3` (until 09:23 +06).

## Suggested next steps for the user

1. Read `README.md`, `docs/CRYPTO.md`, `docs/HARDENING.md`, `docs/NIGHT_CHECKPOINT.md` and (for
   Bloom-X) `Bloom-X/bloomx/tools/bxaot/README.md`.
2. Run `make test` and `make sanitize` in atlas-sigil, and `make test` in
   `Bloom-X/bloomx/tools/bxaot` to re-verify on your own time.
3. If you want the work published, review the local commits and push both repos yourself.
4. Treat the crypto and the compiler as educational/experimental until an independent review says
   otherwise. Multi-recipient mode is the newest and least-reviewed part of the envelope.
