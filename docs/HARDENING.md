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
- 12 fixed multi-recipient (mode `0x03`) iterations added after M16: 2 or 3
  recipients, signed and unsigned alternating, sizes including 0, `1 MiB`−1,
  `1 MiB`, `1 MiB`+1 and `2 MiB`. Each checks the header mode/flags/count and
  exact framing size, that every listed recipient opens the envelope, that a
  non-recipient is rejected (two-slot case), a random bit flip in a random
  slot's wrapped-key field is rejected, a payload bit flip, a random
  truncation and a trailing byte are rejected.
- The test prints a summary and exits non-zero on any failure. An optional
  argument selects the recipient iteration count (1–100000); the seed and
  multi-recipient loops are fixed.
- **Measured result (v0.9.0 with the multi-recipient loop):** 432 checks
  passed, 0 failed, about 6.0 s in a normal `-O2` build on the development
  machine (the pre-M16 harness was 312 checks, about 4.6 s).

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
  routine rejects all-zero output. The Ed25519 scalar reduction carry loop now
  always runs all four iterations (external review F4) instead of looping on a
  secret-dependent `carry`. Low-level limb arithmetic is not audited against
  every compiler optimization.
- **ML-KEM-768 decapsulation:** re-encrypts the recovered message, computes a
  full ciphertext XOR difference, derives the implicit-rejection key from
  `z || ct`, and selects between the two 32-byte secrets with a mask instead
  of branching on the comparison. After the external review (F3),
  `addq`/`subq`, `mulq`, `compress_d` and `byte_encode` are branchless
  (mask-based conditional reduction and 64-bit Barrett multiply-shift instead
  of `%`/`/`); the implicit-rejection intermediates (including the flag) are
  volatile-wiped. The ML-DSA-65 secret-dependent `%`/branches note was not
  reproduced as a timing attack and remains unmitigated.
- **Curve25519 field-equality helper:** uses `memcmp` only on public encoded
  values during point decoding; it is not used on secret material.
- **Zeroization:** secret buffers in `sigil2.c`, legacy `engine.c`, CLI
  paths, HMAC/HKDF temporaries in `sha2.c` and one-shot Keccak contexts in
  `keccak.c` are cleared through `volatile` byte writes before return (the
  SHA-2/Keccak wiping was added after external review F5, since plain
  `memset` was being optimized away). ML-KEM null-pointer arithmetic on
  `dk` was also fixed (order of pointer validation) and the 32-bit Argon2id
  `m_prime * 1024` overflow is preprocessor-guarded. This reduces, but cannot
  eliminate, copies made by the compiler or OS.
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


## 6. Addendum: v0.9.0 (M11–M16) re-check

**Status:** re-run of the existing checks after the ML-DSA-65, hybrid signature, encrypted key,
keywrap and multi-recipient milestones. Still engineering evidence, not an audit.

- **Sanitizers (2026-12-27 07:04–07:07 +06):** `make test` and `make sanitize` pass on v0.9.0
  (sigil2 284, fuzz 312, mldsa65 67 incl. 17 official ACVP sample vectors, mlkem768 17 incl. 7
  official ACVP vectors, curve 97, all primitive/CLI/legacy/v2 CLI/GUI argument checks; GUI
  skipped under sanitizers as before). No sanitizer diagnostics or leaks were reported.
- **Red-team review re-check (2026-12-27 evening +06):** after the primitive and envelope
  fixes, `make test` and `make sanitize` (ASan/UBSan) both pass with sigil2 336/0,
  fuzz 432/0, curve 100/0, argon2 26/0 and all CLI/legacy/v2 CLI checks (GUI argument tests
  skipped under sanitizers); normal release binaries were rebuilt warning-free afterwards.
  See docs/NIGHT_CHECKPOINT.md "Red-team review fixes" for the finding list.
- **Static analysis (07:10 +06):** `gcc -fanalyzer` and `clang --analyze` on the modified
  `src/sigil2.c` and `src/main.c` were clean (exit 0, no warnings). The other sources were not
  re-run through the analyzers at M16.
- **Multi-recipient review notes (code review, not formal verification):**
  - Header buffers in `sg2_seal_fd` / `sg2_open_fd` are fixed `SG2_MAX_HDR_SIZE` (18706 bytes =
    `18 + 1168 * 16`), and the recipient count is validated as `1..16` before `hdrlen` is computed
    or any entry is read, so a hostile count cannot overrun the buffer; the wrapped-key AAD buffer
    adds 9 bytes for the chunk length/final fields.
  - The per-slot wrap AAD is built by copying the complete header and zeroing every
    `wrapped_ck`/`tag` field, identically on seal and open; wrapped-key tags and chunk tags are
    verified before plaintext is released (AEAD open checks its tag before writing plaintext);
    later failures (truncated/corrupt chunk, bad or missing signature trailer, trailing data)
    discard the unlinked staging file without writing to the caller's output (the later
    always-stage fix in section 7 replaced the original seekable-file rollback).
  - Seal random input is checked against `32 + 64*n`; all slots' `epk` and ML-KEM ciphertexts are
    staged before wrapping so the AAD is complete. Per-slot shared secrets and the unwrapped key
    attempt are wiped after every try, including failed slots; low-order X25519 slots are skipped
    on open. Open tries at most 16 slots and fails closed if none authenticates.
  - Tests cover wrong/non-recipient keys, count 0/17, tamper in every slot field (for both a
    matching and a non-matching slot), tampered chunk tag, trailing data, truncation, signed and
    unsigned multi envelopes, and wrong/missing expected signers. These are regression tests, not a
    proof against arbitrary malformed input.
  - Constant-time properties of the new paths rely on the same primitives reviewed in §4; the
    multi-slot loop itself is intentionally early-exiting on the first authenticating slot, which
    reveals only which slot matched (already implicit in which key succeeds) and not key material.
- **Fuzz extension (post-M16):** `tests/test_sigil2_fuzz.c` was extended with a fixed
  12-iteration multi-recipient loop (2–3 recipients, signed and unsigned, special sizes across the
  1 MiB boundary, all-recipient round-trips, non-recipient rejection, header wrap-field bit flip,
  payload flip, truncation, trailing byte). Measured 432 checks passed in ~6.0 s (was 312);
  `make test` and `make sanitize` re-run green with 0 sanitizer diagnostics, release binaries
  rebuilt warning-free (2026-12-27 07:11–07:14 +06). A longer run (`./tests/test_sigil2_fuzz 200`,
  200 recipient iterations plus the fixed seed/multi loops) produced 1552 checks, 0 failed, about
  20 s in a normal build. A final soak with 300 recipient iterations produced 2252 checks, 0
  failed, about 28.6 s in a normal build (2026-12-27 07:48 +06). A pre-return soak with 500
  recipient iterations produced 3652 checks, 0 failed, about 45.7 s in a normal build
  (2026-12-27 08:38 +06).
- **Output-overwrite guards (post-M16.4 review):** `paths_collide` compares literal names and
  device/inode so outputs cannot replace the key, seed/passphrase, or recipient public-key files
  read by `keygen`, `keywrap`, `seal`, `open`, `sign`, or legacy `encrypt`/`decrypt`; `sign`
  also refuses to replace its input. `keywrap` in-place over `--key` and `seal`/`open` in-place
  over `--in` remain allowed through the atomic staging/rename path. This is a path-level safety
  check, not a defence against a hostile process racing or renaming files during a command.
- **`inspect` header parser (post-M16.5 review):** `cmd_inspect` reads at most
  `SG2_MAX_HDR_SIZE` (18706) bytes into a fixed stack buffer, stopping at the computed header
  length; it validates magic/version/suite/mode/flags/chunk-size/reserved, rejects signed+seed,
  bounds the multi recipient count to 1..16 before computing `18 + 1168*n`, and fails closed on
  truncation. It reports metadata only and is explicitly not an authenticity check. CLI tests
  cover valid seed/recipient/multi headers, stdin, truncated headers at several lengths,
  tampered fixed-header fields, signed+seed, counts 0/17, and non-v2 inputs.
- **Multi-recipient maximum boundary (post-M16.9 library review):** `tests/test_sigil2.c`
  `test_multi()` now exercises the full 16-recipient header (`SG2_MULTI_HDR_SIZE(16)` = 18706
  bytes) at library level: exact envelope size and LE32 count, open from the first slot,
  a middle slot (slot 14) and the last slot (slot 15), rejection of a non-recipient with the
  exact error string, and exact `"invalid multi-recipient count in header"` errors for header
  counts 0 and 17 (also asserted on the 2-recipient envelope).
- **Library header-validation errors (post-M16.10):** `tests/test_sigil2.c` `test_header_errors()`
  asserts exact fail-closed errors for empty input, truncated fixed headers (5/13 bytes), seed
  header missing its body and one byte short of 46 bytes with valid Argon2 parameters, recipient
  header short and 1133 bytes, multi header short in count/entries, signed flag in seed mode
  (library `sg2_open_fd`), signed recipient/multi headers without an expected signer, and
  bad magic/version/suite/mode/flags/chunk-size/reserved fields. Existing unsigned-with-expected-
  signer and signed-without-signer checks in recipient and multi modes now assert exact messages.
  Sanitizer value: the first `make sanitize` run caught a stack-buffer-overflow read in the new
  test itself (two truncation cases passed 24/16 as length with a 14-byte stack array); fixed
  with correctly sized buffers and the sanitizer rerun was clean.
- **Seed header Argon2id bounds and passphrase length (post-M16.11):** `tests/test_sigil2.c`
  `test_header_errors()` builds valid seed headers with `mk_seed_hdr()` and asserts exact
  `"invalid Argon2id parameters in header"` for m below min / above max, t=0 / above max, p=0 /
  above max; verifies the minimum accepted bounds (m=8192 KiB, t=1, p=16) pass header validation
  and fail only at the missing chunk; and asserts exact `"passphrase must be 16-256 bytes"` for
  15-byte, 257-byte and missing passphrases after header validation. Header layout per
  `src/sigil2.c`: fixed(14) || salt(16) || m(8) || t(4) || p(4) = 46 bytes.
- **Keyfile (ASKE) bounds and exact errors (post-M16.13):** `tests/test_sigil2.c`
  `test_keyfiles()` now adds upper/lower Argon2id bounds for `sg2_keyfile_unwrap` (m=8191 /
  262145, t=65, p=17) and `sg2_keyfile_wrap` (m=262145, t=65, p=0, p=17), 257-byte passphrase
  rejection on wrap and unwrap, and asserts exact messages across all existing keyfile failure
  paths: `"not a valid encrypted key file"` (short/long/bad magic), `"unsupported encrypted key
  file version"`, `"invalid Argon2id parameters in key file"`, `"invalid Argon2id parameters"`,
  `"passphrase must be 16-256 bytes"`, `"wrong passphrase or corrupted key file"` (wrong
  passphrase and salt/nonce/ciphertext/tag tamper), `"only v2 identities can be encrypted"`, and
  `"invalid argument"` (NULL output/secret/passphrase).
- **Not covered:** no independent audit, no formal verification, no power/EM/fault side-channel
  work, no coverage-guided fuzzing, and the GUI was not rebuilt under sanitizers.

## 7. Addendum: outside review round (ChatGPT + Claude, 2026-12-27)

Two outside reviewers received a trimmed source archive (251,041 bytes; the
large ML-DSA ACVP vector file was omitted to fit the upload limit) and
returned findings with reproductions. All confirmed findings were fixed in the
working tree; this remains source review, not an audit.

- **Fail-closed output (ChatGPT P2 / Claude F8):** `sg2_open_fd` now always
  stages plaintext in an unlinked `tmpfile()` and copies to `out_fd` only
  after the whole envelope and signature verify. The old rollback
  `ftruncate` could destroy pre-existing output data after partial
  authentication. Regression test in `tests/test_sigil2.c` asserts
  `PREFIXTAIL` is preserved and the output offset untouched on failure
  (sigil2 now 340 checks).
- **ML-KEM hardening (ChatGPT P2/P3, Claude F3):** implicit-rejection
  intermediates and flag wiped via volatile helper; null-pointer arithmetic on
  `dk` fixed; branchless `addq`/`subq`/`mulq`/`byte_encode`/`compress_d`
  using a Barrett reciprocal; ACVP vectors still pass (17/0, 7 ACVP).
- **Argon2id 32-bit overflow (ChatGPT P3):** `m_prime * 1024` size overflow
  guarded only when `SIZE_MAX < 0xffffffff * 1024` so 64-bit builds don't warn.
- **Ed25519 secret carry (Claude F4):** carry loop always runs four
  iterations; curve tests 100/0.
- **Wiping (Claude F5):** volatile wipes in `sha2.c` HMAC/HKDF/final paths and
  `keccak.c` SHA3/SHAKE one-shot contexts; chacha/blake2b tests unchanged.
- **Cross-context signature replay (Claude F2):** envelope trailers and
  detached signatures now use distinct digest domains
  (`ATLAS-SIGIL-V2-SIGN-ENVELOPE` and `ATLAS-SIGIL-V2-SIGN-DETACHED`).
  This is a deliberate breaking change: signatures/envelopes made by older v2
  builds fail closed and must be regenerated. Regression tests in
  `tests/test_v2_cli.sh` replay a detached Ed25519 signature as a legacy
  trailer and an envelope Ed25519 signature as detached; both are rejected.
- **Interrupted CLI open (Claude F7):** `main.c` tracks named staging
  temporaries and a `SIGINT`/`SIGTERM`/`SIGHUP` handler unlinks them before
  `_exit`. Regression test holds a FIFO open and sends SIGTERM, asserting no
  `*.tmp.*` plaintext remains and no output is published. (GUI staging does
  not yet install a signal handler.)
- **Keygen overwrite (Claude F9):** `keygen` now refuses to overwrite an
  existing `--out` or `--pub` file unless `--force` is given; regression
  tests cover refusal (files unchanged, no partial key) and `--force`.
- **Legacy format break (Claude F1, Critical):** 32 bytes of known plaintext
  recover the legacy key and allow decryption and forgery. Legacy encryption
  is kept because compatibility and the legacy GUI flow are required, but
  `encrypt`/`decrypt` print a prominent warning and docs now call the format
  **cryptographically broken**. `encrypt` was not removed; this is an explicit
  compatibility trade-off, not a fix of the legacy cipher.
- **Accepted limits not changed:** Argon2id hostile-header cost (bounded to
  256 MiB / t=64, ~45 s measured; documented in CRYPTO.md §8),
  XChaCha20-Poly1305 not key-committing, ML-KEM decapsulation skipping the
  FIPS 203 private-key hash check, ML-DSA secret-dependent `%`/branches not
  reproduced as an attack, multi-recipient shared content key, and
  re-signing without decryption semantics (documented in CRYPTO.md §8).
- **Verification after this round:** `make test` passed after the fixes
  (sha2 43/0, keccak 24/0, chacha 35/0, blake2b 21/0, argon2 26/0, mlkem
  17/0 incl. 7 ACVP, mldsa 67/0 incl. 17 ACVP, curve 100/0, sigil2 340/0,
  fuzz 432/0, legacy/v2 CLI and GUI argument tests); `make sanitize`
  (ASan+UBSan) passed with rc=0 after the ChatGPT fixes and F3/F4/F5 edits;
  see NIGHT_CHECKPOINT.md for the final post-doc/build verification.
- **Reviewer coverage gaps:** Claude did not build/run the GUI and skipped
  passphrase-mode/pipe-output fuzzing; ChatGPT could not run the omitted
  ML-DSA ACVP vector file (it passes in the local full tree). Neither review
  is a substitute for a human cryptographic audit.

## 8. Addendum: evidence sprint (2026-12-27 late night)

New test-only tooling (optional; never needed for `make test` or normal
builds; skip cleanly with exit 0 when dependencies are missing):

- `tests/differential.py` + `tests/diff_runner.c` — independent Python
  re-encoding of every primitive and the v2 envelope, cross-checked against
  `cryptography`, PyNaCl and `openssl` where deterministic (519 checks per
  round): hashes/HMAC/HKDF, ChaCha20/HChaCha20/Poly1305/AEAD, Argon2id,
  X25519/Ed25519, ML-KEM-768, ML-DSA-65, identity encoding, seed-mode
  envelopes (both directions, byte equality, boundaries 0/1/1000/1 MiB ± 1),
  recipient envelopes (unsigned, hybrid-signed, legacy trailer),
  multi-recipient envelopes (2–3 recipients, signed/unsigned), ASKE keyfiles.
  Enabled as `make differential [ROUNDS=N]`.
- `tests/fuzz_sigil2.c` — libFuzzer target (7 selectors: v2 open for
  recipient unsigned/signed/legacy-signer, seed, multi; ASKE unwrap; identity
  decode/encode) with Argon2 parameters clamped and a failed-open
  output-untouched invariant. `tests/run_fuzz.sh [SECONDS]` builds with
  clang + ASan/UBSan + libFuzzer; enabled as `make fuzz FUZZ_SECONDS=N`.
- `tests/run_matrix.sh` — full `make test` per compiler/flag combination,
  checks warning counts, restores the normal release build and verifies
  versions. Enabled as `make matrix`.

Measured results (2026-12-27, Artix Linux x86-64, gcc 16.2.1, clang 23.1.7,
Python 3.14, `cryptography` 51.0.1, PyNaCl 1.6.2):

| Check | Result |
| --- | --- |
| Differential soak, 25 rounds (seeds 20261227+), isolated copy | **12,975 passed, 0 failed** in 138 s |
| Deterministic fuzz soak, `./tests/test_sigil2_fuzz 500` | **3652 passed, 0 failed** in 56 s (recipient 500, seed 8, multi 12) |
| libFuzzer soak, 180 s | **3083 runs, 2299 edges, 4782 features**, corpus 118 (597 KB), ~16 exec/s, 351 MB RSS, no crash/leak/timeout/OOM artifacts |
| libFuzzer baseline, 60 s | 1474 runs, 2285 edges, 4543 features, corpus 83 (410 KB) |
| `make sanitize` (ASan + UBSan + leak detection, UBSan halt) | **rc=0, 0 diagnostics** in 150 s; GUI skipped under sanitizers |
| Compiler/flag matrix | **10 passed, 0 failed, 0 skipped** (858 s), 0 warnings per combo: gcc and clang × `-O0/-O2/-O3/-Os`, plus `gcc -m32 -O2` and `clang -m32 -O2` |
| Post-sanitize release build + `make test` | 0 warnings; ALL PASS including GUI argument tests (`atlas-sigil 0.9.0`, `atlas-sigil-gui 0.9.0`) |

Issues found and what they were:

- **Real portability bug (fixed):** `src/curve25519.c` used `unsigned
  __int128` unconditionally, so `-m32` failed to compile under gcc and clang.
  Fixed with a `__SIZEOF_INT128__`-guarded portable two-limb fallback
  (`u128` struct + add/mul/mul_small/shr51 helpers and portable
  `fe_mul`/`sc_muladd` branches); the native 64-bit code path is unchanged.
  An independent read-only review checked overflow bounds, borrow logic, the
  64×64→128 split and warning-free compilation on both paths, and a targeted
  native-vs-fallback differential across 992 boundary/random lines was
  byte-identical. `test_curve` 100/0 on native, forced fallback and `-m32`.
  The fallback is slower than `__int128` on 32-bit targets; no timing claim
  is made.
- **Harness-only edge cases (fixed, not library bugs):**
  `differential.py` `chacha_xor` randomly paired a near-wrapping counter
  (`0xfffffffd`) with a 513-byte input; the C code correctly rejected the
  32-bit counter wrap, and the test now asserts both the accept and the
  reject path. During libFuzzer bring-up, the harness `run_identity` passed
  a secret-identity-sized stack buffer to the public-id encoder; the harness
  buffer was resized. No library defect was found by either harness.
- `run_matrix.sh` runs in the main tree and restores the release build at
  the end; the long soaks ran in isolated copies (`/tmp/opencode/soak-*`)
  to avoid concurrent edits to shared build outputs.

Remaining limits: the differential harness is our own independent Python
encoding of the same spec (not a third-party implementation of v2 envelope
semantics); fuzzing time is bounded, not exhaustive; the matrix covers only
x86-64 and x86-32 on one machine; no valgrind, AFL, liboqs or constant-time
measurement tool (dudect) was available; the outside reviews were LLM
source reviews, not a human audit. Status remains **not audited**.

Reproduce:

```sh
make differential ROUNDS=25   # needs python3 + cryptography + PyNaCl
make fuzz FUZZ_SECONDS=180    # needs clang with libFuzzer
make matrix                   # gcc, clang, python3; -m32 combos skipped if unavailable
make sanitize                 # then make clean && make atlas-sigil atlas-sigil-gui
make test
```
