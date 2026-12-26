# NIGHT REPORT — atlas-sigil + Bloom-X

Date: 2026-12-27 (night shift; report written 05:10 +0600)
Workspaces: `/home/artix/Projects/atlas-sigil` and `/home/artix/Projects/Bloom-X`
Done marker: `NIGHT_DONE` (atlas-sigil root). All work committed locally; **nothing pushed**.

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
- Bugs found and fixed during bring-up (all covered by tests now): RSP/R12 SIB addressing, prologue
  zero-loop patch, `INT64_MIN / -1` and `% -1`, mmap error check, negative string-index reload,
  equality `setcc` inversion, `not` codegen, zero-parameter prologue zeroing saved RBP, `list.push`
  clobbering RDI while evaluating its value argument (caused both a stdout mismatch and a SIGSEGV;
  fixed, regression cases added as `tests/cases/23_list_push_arg_eval.bx` and
  `tests/traps/17_push_value_oob.bx`), and fuzzer generator assigning to loop counters (fixed).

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

## Repository state at end of shift

- `atlas-sigil`: commits through M8 (`a35cbcf`), checkpoint updates (`fe8e917`, `831ad42`), plus
  this report and `NIGHT_DONE` commit. Working tree clean; remote not pushed.
- `Bloom-X`: M9 `fc43257`, M10 `fc8a842`; working tree clean; remote not pushed.
- Night-shift automation `aut_2b4316072001gIbxQsT6S0HOKc` deleted after this report was written.

## Suggested next steps for the user

1. Read `README.md`, `docs/CRYPTO.md`, `docs/HARDENING.md` and (for M10)
   `Bloom-X/bloomx/tools/bxaot/README.md`.
2. Run `make test` and `make sanitize` in atlas-sigil, and `make test` in
   `Bloom-X/bloomx/tools/bxaot` to re-verify on your own time.
3. If you want the work published, review the local commits and push both repos yourself.
4. Treat the crypto and the compiler as educational/experimental until an independent review says
   otherwise.
