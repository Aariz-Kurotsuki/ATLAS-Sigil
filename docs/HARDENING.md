# Hardening and verification notes (M8)

**Status:** hardening pass for ATLAS-Sigil 0.4.0. This is engineering evidence,
not a security audit or a formal side-channel proof. The project remains
experimental and must not protect real secrets yet.

## 1. Sanitizers

Command:

```sh
make sanitize
```

The target cleans, then rebuilds the whole test suite (except the optional
GTK3 GUI, which `make test` does not build) with
`-fsanitize=address,undefined -fno-omit-frame-pointer -O1 -g`, leak detection
on, and UBSan halting on the first error.

- **Finding fixed:** UBSan reported a zero-length `memcpy` from a null buffer
  in the SHA-2 streaming update path reached through HKDF. The C standard
  treats a null pointer argument to `memcpy` as undefined even when the length
  is zero. `sg_sha256_update` and `sg_sha512_update` now return early on
  `len == 0`; other absorb/update functions were reviewed for the same
  pattern.
- **Result after fix (re-run after the CLI input changes below):** core,
  codec, engine and message tests; SHA-2 43, Keccak 24, ChaCha 35, BLAKE2b 21,
  Argon2 22, ML-KEM-768 17, Curve25519/Ed25519 97, Sigil v2 150, fuzz 312;
  legacy CLI, legacy message and v2 CLI scripts all pass under ASan+UBSan.
  No sanitizer diagnostics or leaks were reported.
- Valgrind is not installed in this workspace, so it was not run.

## 2. Deterministic fuzz-style test

`tests/test_sigil2_fuzz.c` (wired into `make test`):

- Fixed-seed deterministic PRNG. Default: 40 iterations of signed recipient
  mode covering zero length, small sizes, `1 MiB`-boundary sizes and random
  sizes up to just over `2 MiB` (maximum plaintext allocation about 2 MiB).
  Each iteration checks seal success, exact envelope size from the framing
  formula, open round-trip, two random single-bit flips, one random
  truncation and one trailing byte appended; all negative cases must fail
  closed.
- 8 seed-mode iterations with reduced Argon2id cost (`m=8192 KiB, t=1, p=1`)
  covering zero, `1 MiB`, boundary and random lengths plus one bit flip.
- The test prints a summary and exits non-zero on any failure. An optional
  argument selects the recipient iteration count (1–100000).
- **Measured result:** 312 checks passed, 0 failed, about 4.6 s in a normal
  `-O2` build on the development machine.

This is a deterministic regression/fuzz harness, not coverage-guided fuzzing
and not a proof of robustness against arbitrary malformed input.

## 3. Static analysis

- **GCC 16.2.1 `-fanalyzer`** on all engine, CLI and crypto sources
  (`sha2.c`, `keccak.c`, `chacha.c`, `blake2b.c`, `argon2.c`,
  `curve25519.c`, `mlkem.c`, `sigil2.c`, `engine.c`, `codec.c`,
  `core.c`, `main.c`): clean after fixes.
- **Clang static analyzer** on `sigil2.c` and `main.c`: clean after fixes.
- **Findings addressed in `main.c`:**
  - `read_small_file` could be reached in the analyzer's model with a NULL
    path; it now rejects NULL/invalid arguments explicitly.
  - A file descriptor opened for input could be mistaken for stdin when the
    process started with fd 0 closed. `input_open` now always returns an
    owned descriptor `>= 3` (stdin is duplicated with `F_DUPFD_CLOEXEC`),
    and `input_close` closes every non-negative descriptor. This was also
    smoke-tested with stdin closed.
  - `output_abort` now decides whether to close by the output kind rather
    than comparing the fd number with stdout.
  - Three dead stores of `have_out` were removed by consolidating staged
    output cleanup through the existing `cleanup:` path; `output_commit`
    already cleans up on failure and a repeated abort is a no-op.

## 4. Constant-time / secret-handling review

Code-reviewed, not formally verified. There is no guarantee that every
compiler, CPU and microarchitecture preserves these properties.

- **Tag comparison:** Poly1305/AEAD verification and `sg_ct_equal` use an
  OR-accumulated XOR over the full length and compare only at the end. The
  accumulator is `volatile` so the optimizer cannot shorten the loop or
  substitute an early-exit `memcmp`. `sigil_tag_equal` already used a
  `volatile` accumulator. AEAD open verifies the tag before XORing any
  plaintext into the output buffer.
- **Ed25519 verification:** compares the two encoded points with a full XOR
  accumulation; signature and public key are public inputs, and scalar
  canonicality is checked before verification.
- **X25519 / field arithmetic:** fixed field limbs, fixed exponent inversion,
  mask-based conditional swap in the Montgomery ladder; the shared-secret
  routine rejects all-zero output. Low-level limb arithmetic is not audited
  against every compiler optimization.
- **ML-KEM-768 decapsulation:** re-encrypts the recovered message, computes a
  full ciphertext XOR difference, derives the implicit-rejection key from
  `z || ct`, and selects between the two 32-byte secrets with a mask instead
  of branching on the comparison.
- **Curve25519 field-equality helper:** uses `memcmp` only on public encoded
  values during point decoding; it is not used on secret material.
- **Zeroization:** secret buffers in `sigil2.c`, legacy `engine.c` and CLI
  paths are cleared through `volatile` byte writes before return. This
  reduces, but cannot eliminate, copies made by the compiler or OS.
- **Argon2id:** uses standard data-dependent memory addressing in its
  data-dependent passes (by design of Argon2); cache/timing side channels
  from memory access are not mitigated.
- **Not covered:** power/EM side channels, fault injection, speculative
  execution, OS swap/core-dump exposure, malicious shared libraries or a
  compromised RNG. The v2 composition has no independent review.

## 5. Reproducing

```sh
make clean && make test          # normal build
make sanitize                    # ASan + UBSan build, then make clean before normal builds
make all && ./tests/test_gui.sh ./atlas-sigil-gui
./tests/test_sigil2_fuzz 100     # longer deterministic fuzz run
```
