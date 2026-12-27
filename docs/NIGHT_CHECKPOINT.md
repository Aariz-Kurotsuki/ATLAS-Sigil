# NIGHT SHIFT CHECKPOINT — atlas-sigil

Updated: 2026-12-27 09:10
Current phase: M0–M16 complete (v0.9.0 multi-recipient envelopes); everything committed locally, nothing pushed.
The earlier NIGHT_DONE marker was removed from the worktree after the user said work should continue
("did i told you to ever stop?"); docs/NIGHT_REPORT.md is kept current through M16 and the
later follow-ups (no NIGHT_DONE marker exists).
Goal (user directive 03:15, extended): evolve ATLAS-Sigil into a quantum-hard-design, from-scratch
suite (hybrid ML-KEM-768 + X25519, Argon2id, XChaCha20-Poly1305, and now post-quantum ML-DSA-65
signatures alongside Ed25519); Bloom-X pure-language crypto lib; Bloom-X AOT compiler extension.
No stop marker while the user is away. Self-resume automation: aut_2b4d39261001V3TTOAXx7sdYF3
(every 10 min, expires 2026-12-27 09:23 +06).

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
- [x] M10 Bloom-X AOT compiler extension (stretch) — committed in Bloom-X fc8a842.
- [x] M11 ML-DSA-65 (FIPS 204) primitive — src/mldsa.{c,h}, tests/test_mldsa.c (67/67 incl. 17 official
      ACVP sample vectors), tests/vectors_mldsa65_acvp.txt; wired into Makefile (test + sanitize + clean).
      Committed in atlas-sigil this turn (see git log). Wired into the v2 suite in M12.
- [x] M12 hybrid Ed25519 + ML-DSA-65 signatures in v2 envelope/detached sigs + identities + CLI (v0.5.0).
- [x] M12.1 hedged ML-DSA signing in CLI (v0.5.1); M13 downgrade protection (v0.6.0);
      M14 encrypted ASKE private keys (v0.7.0); M15 keywrap command (v0.8.0);
      M16 multi-recipient envelopes, mode 0x03 (v0.9.0, committed locally).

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

## M10 delivered (Bloom-X repo, commit fc8a842)
- Additive standalone AOT compiler `bloomx/tools/bxaot/` (C99, ~3,700 lines incl. tests, 7 source files):
  lexer -> parser -> static typechecker -> direct x86-64 emitter + runtime helpers (raw Linux syscalls,
  no libc) -> static ELF64 with two PT_LOAD segments (RX code at 0x401000, RW data page-aligned after it).
  No assembler, linker or external binary. Core Bloom-X untouched; only `.gitignore` changed outside
  the new directory (ignores the built bxaot binary; re-includes committed golden `tests/**/*.out` files,
  which the root `*.out` rule would otherwise hide).
- Supported subset: int (signed i64), bool, str (byte-oriented), list of int (value semantics), void
  function returns; letx/assign/index-assign, if/elif/else, cycle while/N/each (with optional index),
  break/continue, `<~`, up to 6 params, hoisted functions incl. mutual recursion, comments `//` and
  `/// ... ///`; built-ins write, str.len, str.bytes, str.char, list.len, list.push, list.pop.
  Unsupported: maps, floats, nested lists, `none`, switch, imports/stdlib, closures, nested functions,
  FFI, GC. Deliberate differences from the VM documented in `README.md`: byte-oriented strings,
  int-only lists, bool-only and/or, same-type ==, hoisted functions, fallthrough zero values,
  write() with no args, exit 70 + `bxaot runtime error:` lines vs VM exit 1.
- Safety model: full static typecheck before codegen; runtime checks for list/str bounds (incl. negative
  indices), int overflow add/sub/mul/neg, div/mod by zero, INT64_MIN/-1 div and mod, list.pop empty,
  call-depth > 4096 (script frame counts as 1, matching VM), 1 GiB bump heap mmap with OOM trap,
  8 MiB input cap, atomic executable output (temp + fsync + rename), no output on compile
  error, checked compiler allocator with atexit leak sweep. Known limits: Linux x86-64 only, no GC
  (monotonic bump heap), 32-bit data addresses, no extra W^X/relro/stack-protector in generated code,
  no stack unwinding on trap, loop nesting max 64, single translation unit — README says not audited,
  no formal verification.
- Tests in `bloomx/tools/bxaot/tests/`: 23 golden cases (VM-checked .out), 2 bxaot-only local semantics
  cases, 17 runtime trap cases (exit 70, exact .err, .out before trap), 25 compile-error cases (exit 1,
  message substring, no output file); `run_tests.sh` always runs these 67 checks and, when a VM is
  found (or BLOOMX= set, skippable --no-diff), 40 differential checks + deterministic differential
  fuzzer `gen_fuzz.py` (seed-based; 20 generated programs by default).
- Bugs found and fixed during bring-up: RSP/R12 SIB addressing, prologue zero-loop patch, INT64_MIN
  div/mod handling, mmap error check, negative string index reload, list/string equality setcc,
  `not` codegen, zero-parameter prologue zeroing saved RBP, `list.push` clobbering RDI while evaluating
  its value argument (found by the differential fuzzer; both a stdout mismatch and an a SIGSEGV;
  regression cases added at tests/cases/23_list_push_arg_eval.bx and tests/traps/17_push_value_oob.bx),
  fuzzer generator assigning to loop counters (fixed by keeping loop counters non-assignable).
- Verification (at 2026-12-27 05:05 +0600): `make clean && make` warning-free (gcc 16.2.1, strict flags);
  `make test` -> fuzz 20/20, `bxaot tests: 108 passed, 0 failed (differential: yes)`;
  differential fuzz `--seed 20261227 --count 100` -> 100 passed, 0 failed; `make sanitize` (ASan+UBSan,
  LSan on) -> 108 passed, 0 failed, no sanitizer diagnostics; release binary rebuilt afterwards.
  Bloom-X repo working tree clean; commit fc8a842 on top of M9 fc43257. Nothing pushed.
- Honest status: educational/experimental compiler, not audited, no formal verification; roadmap's
  illustrative "float basics" and "type tags" were not implemented (no floats; static typing means no
  runtime tags needed); tests cover only this machine/toolchain. M1-M10 are complete to the extent
  documented above.
- Time at M10 completion: 2026-12-27 05:07 +0600.

## M11 delivered (atlas-sigil, committed this turn)
- `src/mldsa.h` / `src/mldsa.c` (846 lines): from-scratch ML-DSA-65 (FIPS 204), C99, no malloc,
  using `src/keccak.h` (SHAKE128/256). Deterministic core; plain modular arithmetic.
  Sizes: pk 1952, sk 4032, sig 3309 bytes. API: `sg_mldsa65_keygen(pk, sk, xi[32])`;
  `sg_mldsa65_sign(sig, sk, msg, msglen, ctx, ctxlen, rnd[32])` (external, M' = 0x00 || len(ctx) || ctx || msg,
  ctx <= 255, zero rnd = deterministic); `sg_mldsa65_sign_internal`; `sg_mldsa65_sign_mu`;
  `sg_mldsa65_verify`, `sg_mldsa65_verify_internal`, `sg_mldsa65_verify_mu` (1 valid, 0 invalid
  incl. malformed hints / out-of-range z, -1 bad args). Secret intermediates wiped (best effort).
  Parameters: q=8380417, n=256, k=6, l=5, eta=4, tau=49, beta=196, gamma1=2^19, gamma2=261888,
  omega=55, lambda=192, d=13. ZETAS table = 1753^BitRev8(m) mod q in plain form.
- `tests/vectors_mldsa65_acvp.txt` (283,938 bytes): 17 official NIST ACVP **sample** (isSample=true)
  cases pulled 2026-12-27 from usnistgov/ACVP-Server raw URLs (recorded in header): 2 KEYGEN
  (tc 26, 27), 6 SIGGEN (tc 31 external_det, 121 internal_mu_det, 136 internal_det,
  211 external_hedged, 301 internal_mu_hedged, 316 internal_hedged), 9 SIGVER
  (tc 32 pass / 31,33 fail external; 122 pass / 121,123 fail internal_mu; 136 pass / 138,139 fail internal).
- `tests/test_mldsa.c`: ACVP loader + 67 checks total (17 official vectors: byte-exact keygen,
  siggen, sigver; plus keygen determinism, different seed, det/hedged sign, ctx 0/5/255/256,
  external==internal==externalMu, tamper (message, ctilde, z, z out of range, 3 malformed hint
  cases, pk), wrong pk, bad args, empty message).
- `Makefile`: mldsa added to CRYPTO_SRC/CRYPTO_HDR, new `tests/test_mldsa` target, added to
  `test` deps/run list and `clean`. Header copy warning in test loader fixed (memcpy, warning-free).
- Docs: docs/CRYPTO.md (primitive table, ACVP provenance, new section 5.8, honest limits),
  README.md (table, status note), docs/ROADMAP.md (M11/M12 outline).
- Verification (2026-12-27 ~06:18 +06): `make test` ALL PASS (mldsa65 67 passed, 0 failed, 17 official
  ACVP vectors; all earlier suites + CLI/GUI argument tests pass). `make sanitize` ALL PASS
  (ASan+UBSan+LSan, including mldsa65 67/67; GUI skipped in sanitizer run). Ad-hoc strict compile of
  mldsa.c with -Wpedantic -Wshadow -Wconversion clean.
- Honest status: ML-DSA-65 is a standard from-scratch implementation verified against official
  ACVP sample vectors; not audited, no formal verification, no side-channel proof; not yet wired
  into the suite. Passing sample vectors is not exhaustive CAVP validation.
- Time at M11 completion: 2026-12-27 06:20 +06.

## M12 delivered (atlas-sigil, v0.5.0, committed this turn)
- Identity bundles: new v2 `ASK2` (2501 bytes = v1 + 32-byte ML-DSA-65 seed xi at offset 2469) and
  `ASP2` (3205 bytes = v1 + 1952-byte ML-DSA-65 pk at offset 1253). Keygen reads 160 CSPRNG bytes
  (first 128 unchanged v1 order, then xi). Decoders accept exact v1 (ASK1 2469 / ASP1 1253) or v2;
  v1 decode zeroes ML-DSA fields and sets has_mldsa=0. Encoders emit v2 iff has_mldsa==1, else v1;
  invalid has_mldsa rejected. Public key derived from seed via ML-DSA.KeyGen_internal at sign time;
  ML-DSA secret key wiped after use.
- Signature layouts: `SG2_SIG_OFF_VERSION=4`, `ALG=5`, `ED_PUB=6`, `PQ_PUB=38`, `ED_SIG=1990`,
  `PQ_SIG=2054`; legacy trailer/detached 102 bytes (`version 1`, `alg 1`), hybrid 5363 bytes
  (`version 2`, `alg 2`). Envelope trailer magic `ASG2`, detached magic `ASS1` unchanged. Both
  sign digest SHA-512("ATLAS-SIGIL-V2-SIGN" || data); Ed25519 signs digest directly; ML-DSA-65
  external interface, deterministic rnd=0, context `ATLAS-SIGIL-V2-ENVELOPE` or
  `ATLAS-SIGIL-V2-DETACHED`.
- Library API: `sg2_options` adds `sign_mldsa_seed` (seal; hybrid iff both sign seeds set, ML-DSA
  seed alone rejected) and `expected_hybrid_signer` (open; required for hybrid trailers, must
  has_mldsa=1; if both expected signer fields set their ed_pub must match). Legacy Ed25519-only
  signing keys still write v1 trailers; open accepts v1 and v2 trailers, rejects unsigned with any
  expected signer, requires v2 identity for hybrid, constant-time compares embedded Ed25519 and
  ML-DSA-65 keys. Verification evaluates both signatures without short-circuit.
- CLI: `keygen` writes v2 hybrid identities; `seal --sign-key` and `sign` produce hybrid outputs
  for v2 keys (legacy v1 keys produce Ed25519-only outputs with a stderr note); `open` and
  `verify` accept old and new formats; hybrid `verify` requires v2 public identity; help text
  updated. `bench` now times ML-DSA-65 keygen/sign/verify. VERSION 0.4.0 -> 0.5.0.
- Tests: `tests/test_sigil2.c` 197 checks (up from 150) — identity v1/v2 codec and error cases,
  hybrid and legacy trailer round-trips, per-region tampering, expected-signer mismatches
  (Ed25519/ML-DSA-65/inconsistent/legacy-identity), legacy open with both signer forms, seed
  validation. `tests/test_sigil2_fuzz.c` 312 checks (40 hybrid-signed recipient iterations + 8 seed).
  `tests/test_v2_cli.sh` updated for 2501/3205 key sizes, ASK2/ASP2 magic, 6539-byte hybrid signed
  envelope, full trailer tamper offsets, 5363-byte detached signature, plus a legacy v1 section
  (derived ASK1/ASP1 fixtures, Ed25519-only 102-byte signatures/1278-byte envelope, legacy verify
  with v1 and v2 public keys, hybrid rejection with v1 identity). test_sigil.sh / test_gui.sh
  version strings updated.
- Verification (2026-12-27 ~06:21-06:29 +06): `make clean && make` warning-free; `make test` ALL
  PASS (mldsa65 67 incl. 17 ACVP; sigil2 197/197; fuzz 312/312; CLI, legacy, v2 CLI and GUI
  argument tests pass); `make sanitize` ALL PASS (ASan+UBSan+LSan; GUI skipped as before);
  release binary rebuilt afterwards. `bench` (v0.5.0, this machine): ML-DSA-65 keygen 0.944 ms,
  sign 1.653 ms, verify 0.905 ms; ML-KEM keygen 0.358 / encaps 0.373 / decaps 0.450 ms; X25519
  0.238 ms; Ed25519 keygen 0.426 / sign 0.886 / verify 0.984 ms; XChaCha20-Poly1305 138.9 MiB/s;
  SHA-256 93.1 MiB/s; SHA3-256 30.1 MiB/s; Argon2id default 794.9 ms.
- Docs updated: `docs/CRYPTO.md` (sections 1-2, 3, 4, 5.5-5.8, 6-8), `README.md`, `docs/SPEC.md`
  (section 6), `docs/ROADMAP.md` (M12 DONE).
- Honest status: hybrid signature composition and ML-DSA-65 implementation are not audited; hybrid
  uses deterministic rnd=0 (not hedged); v2 identities are seed-based; sample ACVP vectors are not
  exhaustive CAVP validation. Legacy v1 formats remain readable but legacy keys only produce
  Ed25519-only signatures.
- Time at M12 completion: 2026-12-27 06:29 +06.

## M12.1 delivered (atlas-sigil, v0.5.1)
- Hedged ML-DSA-65 signing exposed without changing the wire format: `sg2_options` adds
  `const uint8_t *sign_mldsa_rnd` (32 bytes, optional). NULL = deterministic rnd=0 (existing
  library behavior/tests unchanged); non-NULL = hedged signing and requires `sign_mldsa_seed`
  (rejected otherwise, as is rnd in seed mode). Explicit all-zero rnd is byte-identical to NULL.
- CLI: `seal --sign-key` and `sign` read 32 bytes of OS randomness for v2 keys (hedged);
  verification is unchanged because verification recomputes with the signature's own randomness.
  `verify` accepts both deterministic and hedged signatures. Legacy v1 keys remain Ed25519-only.
- Tests: `tests/test_sigil2.c` 207 checks (+10): default deterministic, explicit zero rnd equals
  default, hedged seal changes only the ML-DSA-65 signature region, hedged opens with expected
  identity, wrong expected identity rejected, rnd without hybrid seed rejected.
  `tests/test_v2_cli.sh` signs twice with the same key/message and checks the files differ only
  after offset 2054 (Ed25519 sig/keys unchanged) and both verify.
- VERSION 0.5.1 (Makefile, src/main.c, tests, README JSON, CRYPTO/SPEC headers).
- Verification (2026-12-27 ~06:30-06:34 +06): `make test` ALL PASS (sigil2 207, fuzz 312,
  mldsa65 67, all others + CLI/GUI); `make sanitize` ALL PASS; release binary rebuilt.
- Honest status: hedging is a fault-injection countermeasure using OS randomness; it is not a
  proof against all side-channel/fault attacks. The format, composition and implementation remain
  unaudited.
- Time at M12.1 completion: 2026-12-27 06:34 +06.

## M13 delivered (atlas-sigil, v0.6.0)
- Downgrade protection found while reviewing M12: a v2 public identity previously accepted a
  legacy Ed25519-only trailer/signature, so an attacker could strip the ML-DSA-65 half. Fixed
  additively without a wire-format change:
  - Library (`src/sigil2.c`): `expected_hybrid_signer` must reference an identity with an
    ML-DSA-65 key (else `"expected hybrid signer identity has no ML-DSA-65 key"`); a legacy v1
    trailer is refused when `expected_hybrid_signer` is set (`"legacy Ed25519-only trailer refused
    for v2 expected identity (downgrade protection)"`). Legacy trailers remain accepted via the
    bare Ed25519 `expected_signer` field, which is the library's explicit opt-in.
  - CLI (`src/main.c`): `open` and `verify` add `--allow-legacy-signature`. With a v2 `--pub`,
    legacy Ed25519-only trailers/signatures are refused by default and accepted with that flag
    plus a stderr warning. Without the flag the CLI passes both `expected_signer` and
    `expected_hybrid_signer`; with it, only the bare Ed25519 key. Help text updated.
  - Tests: `tests/test_sigil2.c` 208 checks (+1 net: legacy trailer with v2 expected identity
    now expected to fail, including both expected fields set). `tests/test_v2_cli.sh`: legacy
    detached signature and legacy trailer with v2 `--pub` fail by default (no output file left),
    succeed with `--allow-legacy-signature`, and emit a warning. Legacy v1 public-key paths
    unchanged.
  - Honest status: policy-level mitigation, not a format change; users who pass
    `--allow-legacy-signature` or a bare Ed25519 key explicitly give up post-quantum sender
    authentication for those artifacts. Everything remains unaudited.
- VERSION 0.6.0 (Makefile, src/main.c, tests, README, CRYPTO, SPEC).
- Verification (2026-12-27 ~06:36-06:39 +06): `make test` ALL PASS (sigil2 208, fuzz 312,
  mldsa65 67, mlkem768 17, curve 97, CLI/legacy/v2 CLI/GUI); `make sanitize` ALL PASS (GUI
  skipped as before); release binary rebuilt warning-free afterwards.
- Time at M13 completion: 2026-12-27 06:39 +06.

## M14 delivered (atlas-sigil, v0.7.0)
- Encrypted private key files ("ASKE"), opt-in and additive; plaintext ASK1/ASK2 keys unchanged:
  - Layout (2574 bytes): "ASKE" || version(1) || m_kib LE32 || t LE32 || p LE32 ||
    salt(16) || nonce(24) || ct(2501) || tag(16). Argon2id (same passphrase rules 16-256 bytes
    and bounds/defaults as seed mode) derives a 32-byte key; XChaCha20-Poly1305 seals the
    canonical 2501-byte ASK2 bundle with AAD = the 57-byte header.
  - Library (`src/sigil2.h/.c`): `sg2_keyfile_is_encrypted`, `sg2_keyfile_wrap`,
    `sg2_keyfile_unwrap`. Wrap requires has_mldsa=1 and valid bounds/passphrase. Unwrap requires
    exact magic/version/length, validates Argon2id bounds before allocating (cap 256 MiB),
    derives with header params (all header bytes AAD), decrypts, decodes ASK2 (has_mldsa=1) and
    zeroes the output identity on any failure. Heap working memory and plaintext/key buffers are
    wiped; no plaintext is written on failure.
  - CLI (`src/main.c`): `keygen --passphrase-file FILE [--argon2-mem/time/lanes]` writes ASKE
    (argon2 options rejected without --passphrase-file). `seal --sign-key`, `open --key` and
    `sign --key` accept `--key-passphrase-file FILE` (rejected when not applicable or when the
    key is plaintext). Missing passphrase on an encrypted key prints a message naming the option
    and exits non-zero; wrong passphrase/tamper fail closed with no output file left. Help text
    and configurable passphrase reader updated (shared common reader with labels).
  - Tests: `tests/test_sigil2.c` 241 checks (+33): wrap/unwrap roundtrip, deterministic with
    fixed salt/nonce, fresh salt/nonce changes output, secret seed bytes absent from wrapped
    file, wrong passphrase rejected and identity zeroed, short/long input, short passphrase,
    bad magic/version, low/excessive m, zero t/p, salt/nonce/ciphertext/tag tamper, v1 identity
    rejected, invalid args/NULL. `tests/test_v2_cli.sh`: encrypted keygen (size 2574, magic
    ASKE/v1 41534b4501, mode 0600, public 3205), argon options/tunings rejected without/with bad
    passphrase file, sign with encrypted key + verify, missing/wrong passphrase fail closed,
    plaintext key with --key-passphrase-file rejected, tampered encrypted key rejected, seal
    with encrypted signing key, encrypted recipient key seal/open, missing/wrong recipient
    passphrase rejected, argument errors. Also smoke-tested default Argon2id params (64 MiB)
    keygen + sign + verify manually.
  - Docs: CRYPTO section 5.6.1 + fail-closed/CLI/limits/coverage updates (heading v0.7), SPEC
    section 6/6.1/6.2, README bullets + example, ROADMAP M14, this checkpoint.
  - Honest status: protects keys at rest only; weak passphrases stay weak; unlocked key and
    passphrase exist in process memory during a command; no rekey/convert command; legacy ASK1
    cannot be wrapped; everything remains unaudited.
- VERSION 0.7.0 (Makefile, src/main.c, tests, README, CRYPTO, SPEC).
- Verification (2026-12-27 ~06:42-06:49 +06): release build warning-free, atlas-sigil/gui 0.7.0;
  `make test` ALL PASS (sigil2 241, fuzz 312, mldsa65 67 incl. 17 ACVP, mlkem768 17 incl. 7 ACVP,
  curve 97, all primitive/CLI/legacy/v2 CLI/GUI); `make sanitize` ALL PASS (GUI skipped as
  before); release binary rebuilt warning-free afterwards.
- Time at M14 completion: 2026-12-27 06:49 +06.

## M15 delivered (atlas-sigil, v0.8.0)
- `keywrap` command (additive; CLI-only, reuses M14 wrap/unwrap library):
  `keywrap --key PRIVATE --passphrase-file NEWPASS --out ENCRYPTED [--key-passphrase-file
  OLDPASS] [--argon2-mem KiB] [--argon2-time N] [--argon2-lanes N]`.
  - Plaintext v2 key -> ASKE; encrypted ASKE key + old passphrase -> rekeyed ASKE with fresh
    salt/nonce/params. Input is loaded via the shared `load_secret_id` path (wrong/missing old
    passphrase fails closed), new passphrase is read with the shared key reader (16-256 bytes),
    OS randomness supplies salt||nonce, output is built fully in memory and written atomically
    (0600). `--key` and `--out` may be the same path (in-place convert/rekey replaces the file
    only on success).
  - Refusals: legacy ASK1 input (no ML-DSA-65 key), `--out -`, `--out` equal to
    `--passphrase-file` or `--key-passphrase-file`, missing required args/unknown options,
    out-of-range Argon2 parameters or short passphrase (no output left). `keygen` additionally
    refuses `--out` or `--pub` equal to `--passphrase-file` so inputs can never be clobbered.
  - Buffers (passphrase, random, wrapped key, secret identity) wiped after use; no plaintext
    key is ever printed.
  - Tests (`tests/test_v2_cli.sh`): wrap plaintext key (size 2574, magic ASKE/v1, mode 0600,
    ciphertext region != plaintext ASK2), sign+verify with wrapped key, encrypted input without
    old passphrase or with wrong old passphrase rejected (no output), rekey old->new (old
    passphrase stops working, new signs and verifies), in-place rekey (--key == --out),
    legacy ASK1 rejected, `--out -` rejected, `--out` equal to passphrase files rejected with
    passphrase files unchanged, bad Argon2 params and short passphrase rejected, keygen output
    overwrite of passphrase file rejected, usage errors. Existing ASKE section and all other
    tests unchanged.
  - Docs: CRYPTO section 5.6.1 + CLI summary + fail-closed + known limits (heading v0.8), SPEC
    section 6/6.1/6.2 (v0.8.0), README bullets + examples, ROADMAP M15.
  - Honest status: keys at rest only; unlocked key/passphrase exist in process memory while a
    command runs; legacy ASK1 cannot be wrapped; everything remains unaudited.
- VERSION 0.8.0 (Makefile, src/main.c, tests, README, CRYPTO, SPEC).
- Verification (2026-12-27 ~06:50-06:55 +06): release build warning-free, atlas-sigil/gui 0.8.0;
  `make test` ALL PASS (sigil2 241, fuzz 312, mldsa65 67 incl. 17 ACVP, mlkem768 17 incl. 7 ACVP,
  curve 97, all primitive/CLI/legacy/v2 CLI/GUI); `make sanitize` ALL PASS (GUI skipped);
  release binary rebuilt warning-free afterwards.
- Time at M15 completion: 2026-12-27 06:55 +06.

## M16 delivered (atlas-sigil, v0.9.0)
- Multi-recipient envelope mode, additive wire mode `0x03` (v2 envelope unchanged for modes 1/2):
  - Header: fixed 14 bytes (mode 0x03, flags as usual, chunk size, reserved) || LE32 recipient
    count n || n entries of 1168 bytes. Entry = epk(32) || mlkem_ct(1088) || wrapped_ck(32) ||
    tag(16). Header size 18 + 1168*n; 1 <= n <= 16 (max 18706 bytes, SG2_MAX_HDR_SIZE).
  - Key schedule: caller supplies 32 + 64*n random bytes (CK32, then per-recipient eph32||mlm32).
    Slot i: X25519 ephemeral + ML-KEM-768 encaps to recipient i. A = full header with all
    wrapped_ck/tag fields zeroed; kek||nonce = HKDF-SHA512(salt=A, IKM=ss_ec||ss_kem,
    info="ATLAS-SIGIL-V2 multi-wrap", L=56); wrapped_ck||tag = XChaCha20-Poly1305.Seal(kek,
    nonce, AAD=A, plaintext=CK). Chunk stream keyed by CK with full header as chunk AAD, so any
    tamper in any slot fails for every recipient.
  - Open: validates count 1..16 and header; tries the single recipient_sk against each slot in
    order (low-order X25519 slots skipped, ML-KEM decaps + AEAD open); first authenticating wrap
    yields CK; otherwise fails closed ("recipient private key does not match this envelope").
  - Signatures are now allowed in recipient and multi-recipient modes (same hybrid/legacy
    trailers, same expected-signer rules); seed mode still refuses the signed flag. Because the
    header is in the chunk AAD, signatures cover the header and all slots.
  - Library (src/sigil2.h/.c): SG2_MODE_MULTI, SG2_MULTI_* constants/macros, sg2_options adds
    `recipients` (contiguous array) and `recipient_count`; seal multi branch, open multi branch.
  - CLI (src/main.c): `seal` accepts repeated `--pub` (max 16; error "too many --pub recipients
    (max 16)"); one --pub keeps mode 0x02 (64 rnd bytes), 2+ use mode 0x03 (32+64n rnd bytes).
    Recipient array calloc'd, wiped and freed; open stays one `--key` tried against all slots.
    Help text updated.
  - Tests: tests/test_sigil2.c new test_multi() +43 checks -> 284 passed (both recipients open,
    third/wrong/non-recipient key failed, no-key, determinism/freshness, reversed recipient order,
    1 MiB multi-chunk, count 0 and 17, tamper epk/kemct/wrapped-key in slots A and B, tampered
    chunk tag, trailing byte, truncation, option validation for NULL/zero/17 recipients, short
    randomness, ML-DSA seed without Ed25519 seed, count-1 envelope, legacy and hybrid signed multi,
    no/wrong expected signer, tampered trailer, unsigned with expected signer). CLI
    tests/test_v2_cli.sh multi section: header 415302010300, size formula, count byte, alice/bob
    open, carol rejected with no output, unsigned with expected signer rejected, 3 recipients
    incl. encrypted key, signed multi header 415302010301 + size with trailer, missing/wrong
    signer rejected, 17 recipients rejected (no output), plus `expect_usage` for `--pub` missing
    value and bogus option.
  - Docs: CRYPTO (v0.9 heading, table 284, §5.1 mode list, new §5.3.1 spec, §5.5 heading,
    fail-closed, limits, CLI summary 0.9.0, known-limits bullet), SPEC (v0.9.0, mode list,
    multi-recipient bullet, signature heading, CLI, limits), README (v0.9 bullets/example/notes,
    test table 284), ROADMAP M16, this checkpoint.
  - Honest status: new and unaudited; 1168 bytes overhead per recipient, open work grows linearly
    with recipient count (max 16 tries), recipient count visible, recipient public keys not stored,
    all recipients share one content key (each slot has its own X25519 + ML-KEM-768 exchange).
- VERSION 0.9.0 (Makefile, src/main.c, tests, README, CRYPTO, SPEC).
- Verification (2026-12-27 07:04-07:08 +06): clean release build warning-free, atlas-sigil/gui
  0.9.0; `make test` ALL PASS (sigil2 284, fuzz 312, mldsa65 67 incl. 17 ACVP, mlkem768 17
  incl. 7 ACVP, curve 97, all primitive/CLI/legacy/v2 CLI/GUI); `make sanitize` ALL PASS
  (0 sanitizer diagnostics, GUI skipped as before); release rebuilt warning-free; smoke:
  keygen x2, seal --pub A --pub B, open with B, cmp ok; sh tests/test_v2_cli.sh passed.
- Time at M16 completion: 2026-12-27 07:07 +06.

## M16 follow-up (docs/hardening, 2026-12-27 07:10–07:12 +06)
- `gcc -fanalyzer` and `clang --analyze` on modified `src/sigil2.c` and `src/main.c`: clean
  (exit 0, no warnings); other sources not re-run at M16.
- `docs/HARDENING.md` §6 addendum: v0.9.0 sanitizer/test re-check results and code-review notes
  for the multi-recipient paths (buffer sizes, AAD construction, slot validation, wiping, early
  exit, test coverage, explicit non-coverage).
- `docs/NIGHT_REPORT.md` updated through M16 (header no longer implies a NIGHT_DONE marker
  exists, M11–M16 milestone table, verification section, limits, repository state, next steps).
- Committed locally as a docs follow-up (commit 21cc423); nothing pushed.

## M16.1 follow-up (fuzz coverage for multi-recipient mode, 2026-12-27 07:11–07:14 +06)
- `tests/test_sigil2_fuzz.c`: added a fixed 12-iteration multi-recipient (mode 0x03) loop:
  2 or 3 recipients (sec_a/sec_b/sec_c), signed (hybrid by sec_a) and unsigned alternating,
  sizes 0, CH-1, CH, CH+1, 2*CH, 2*CH+7 then random up to 2*CH+123. Per iteration: seal ok,
  exact framing size (SG2_MULTI_HDR_SIZE(n) + optional 5363 trailer), header mode/flags/count
  bytes, open roundtrip for every listed recipient, non-recipient rejected (two-slot case),
  random bit flip in a random slot's wrapped-key field rejected, payload bit flip rejected,
  random truncation rejected, trailing byte rejected. Summary now prints multi-recipient count.
- Fuzz result: 432 passed, 0 failed (was 312; +120), ~6.0 s normal build. `make test` ALL PASS
  (sigil2 284, fuzz 432, mldsa65 67 incl. 17 ACVP, mlkem768 17 incl. 7 ACVP, curve 97, all
  CLI/legacy/v2 CLI/GUI); `make sanitize` ALL PASS with 0 diagnostics (GUI skipped); release
  rebuilt warning-free at 0.9.0; `sh tests/test_v2_cli.sh` passed.
- Docs updated: HARDENING §2 harness description + measured result and §6 addendum; NIGHT_REPORT
  verification; this checkpoint. Historical mentions of fuzz 312 in earlier sections remain
  accurate for those milestones.
- Time at M16.1 completion: 2026-12-27 07:14 +06.
- Longer fuzz run: `./tests/test_sigil2_fuzz 200` -> 1552 passed, 0 failed (recipient iterations
  200; fixed 8 seed + 12 multi), ~19.7 s real.

## M16.2 follow-up (CLI boundary/error tests, 2026-12-27 07:15 +06)
- `tests/test_v2_cli.sh`:
  - 16-recipient maximum accepted: `seal` with 16 `--pub` (alice, bob, carol, ..., bob last);
    count byte 16, size = 18 + 16*1168 + 4 + MSGLEN + 16, opening with bob's key (late slot)
    roundtrips, opening with a non-recipient (`signer.key`) fails with no output.
  - Truncated multi header (first 100 bytes of the 2-recipient envelope) fails closed with no
    output.
  - Tampered recipient count (LE32 at offset 14 set to 0, 3, 17): all fail closed with no output;
    manual check showed messages "invalid multi-recipient count in header" (0, 17) and "truncated
    v2 header" (3, where the header claims 3 slots but only 2 exist).
  - No application code changes needed; `sh -n` and `sh tests/test_v2_cli.sh ./atlas-sigil` pass
    (all passed).
- Docs updated: NIGHT_REPORT follow-up paragraph, HARDENING §6 long-run line, this checkpoint.

## M16.3 follow-up (encrypted-key/multi interaction tests + honest limits, 2026-12-27 07:22 +06)
- `tests/test_v2_cli.sh` new block after the signed-multi checks:
  - Signed multi envelope with an encrypted signer (`enc.key` + `--key-passphrase-file`) AND
    an encrypted recipient (`encalice.pub`/`encalice.key`) alongside a plaintext recipient
    (`carol`): header 415302010301, size 18 + 2*1168 + 4 + MSGLEN + 16 + 5363; opens as
    encrypted recipient with passphrase and as plaintext recipient with signer `enc.pub`;
    wrong recipient-key passphrase fails with no output; missing passphrase for the encrypted
    recipient key fails with no output; wrong signer identity (`signer.pub`) fails with no
    output.
  - `keywrap`-derived key as a multi slot: keygen `dave`, keywrap `dave.key` -> `dave.wrapped.key`
    under KEYPASS2 (8192 KiB/t=1/p=1), seal multi to `dave.pub` + `carol.pub`; open with
    `dave.wrapped.key` + KEYPASS2 roundtrips; open without passphrase fails with no output;
    open as carol roundtrips. (keywrap prints its normal "wrote encrypted private key" line.)
  - No application code changes needed; `sh tests/test_v2_cli.sh ./atlas-sigil` passed.
- Docs: `docs/CRYPTO.md` §8 multi-recipient bullet now states the slot-order timing visibility
  (open stops at the first matching slot, so a local observer can learn the matching slot index;
  count/order are not hidden, identities are not stored) and that multi envelopes may use
  encrypted ASKE recipient/signer keys (unlocked in process memory; wrong/missing passphrase
  fails closed). `README.md` CLI examples add a multi-recipient + encrypted recipient key snippet.
- Verification (2026-12-27 07:22 +06): `make test` ALL PASS (sigil2 284, fuzz 432, mldsa65 67 incl. 17 ACVP,
  mlkem768 17 incl. 7 ACVP, curve 97, primitives, legacy CLI/sigil, v2 CLI, GUI argument tests);
  `make sanitize` ALL PASS, 0 sanitizer diagnostics (GUI skipped); release rebuilt warning-free,
  atlas-sigil / atlas-sigil-gui 0.9.0; working tree committed locally, nothing pushed.

## M16.4 follow-up (output-overwrite guards + CLI error-path tests, 2026-12-27 07:35 +06)
- Audit found `open`/`seal`/`sign` and legacy `encrypt`/`decrypt` could write their output over
  the key/seed/passphrase file they read (e.g. `open --key alice.key --in ct --out alice.key`,
  or an alias like `--out "$TMP/./alice.key"`), which would replace a private key with plaintext
  on success. `keygen`/`keywrap` already had literal-string guards.
- `src/main.c`: added `paths_collide(a, b)` (NULL/`-` never collide; string equality first for
  not-yet-created outputs, then `stat` device/inode equality to catch `./` aliases and symlinks).
  Applied to:
  - `cmd_encrypt`/`cmd_decrypt`: refuse `--out` colliding with `--seed-file` ("--out must not
    overwrite the seed file").
  - `cmd_keygen`/`cmd_keywrap`: replaced literal `strcmp` checks with `paths_collide` (keywrap
    keeps its documented `--key`==`--out` in-place exception; keygen keeps `--out`!=`--pub`).
  - `cmd_seal`: refuse `--out` colliding with `--seed-file`, `--sign-key`,
    `--key-passphrase-file`, or any `--pub` recipient.
  - `cmd_open`: refuse `--out` colliding with `--seed-file`, `--key`, `--key-passphrase-file`,
    or `--pub`.
  - `cmd_sign`: refuse `--out` colliding with `--key`, `--key-passphrase-file`, or `--in`
    (signing over the input message would destroy it).
  `seal`/`open` (and legacy `encrypt`/`decrypt`) may still write in place over `--in` via the
  atomic staging/rename path.
- `tests/test_v2_cli.sh`:
  - New output-overwrite block: every colliding case above tested with real matching inputs,
    confirming non-zero exit and byte-identical input files; alias case (`$TMP/./file`) for
    open key, legacy encrypt seed, keygen and keywrap passphrase files; positive in-place
    `seal`/`open` over `--in` roundtrip still works.
  - More option/file error paths: second `--pub` missing file leaves no output and preserves an
    existing output; private key passed as recipient pub fails; plaintext `--sign-key` with
    `--key-passphrase-file` fails; `keywrap` missing key file, `--argon2-mem` missing value, and
    `--argon2-time 0` fail with no output; three extra `expect_usage` combinations (`open` with
    both seed-file and key; `seal --seed-file` with `--sign-key`; `seal --seed-file` with
    `--key-passphrase-file`).
  - Legacy `encrypt`/`decrypt` refuse `--out` over the seed file (direct and alias), seed intact.
- Docs: `docs/CRYPTO.md` §7, `docs/SPEC.md` §6.1 CLI paragraph and `README.md` v2 bullets now
  state atomic outputs and the overwrite guards + in-place exceptions; `docs/HARDENING.md` §6
  addendum records the guard review.
- Verification (2026-12-27 07:35 +06): `sh tests/test_v2_cli.sh ./atlas-sigil` passed; `make test` ALL PASS
  (sigil2 284, fuzz 432, mldsa65 67 incl. 17 ACVP, mlkem768 17 incl. 7 ACVP, curve 97,
  primitives, legacy CLI/sigil, v2 CLI, GUI argument tests); `make sanitize` ALL PASS, 0
  sanitizer diagnostics (GUI skipped); `gcc -fanalyzer` and `clang --analyze` on `src/main.c`
  exit 0 with 0 lines of output; release rebuilt warning-free, atlas-sigil / atlas-sigil-gui
  0.9.0; working tree committed locally, nothing pushed.

## M16.5 follow-up (CLI docs consistency + `inspect` header metadata, 2026-12-27 07:46 +06)
- Docs consistency read: fixed help wording "v2 binary envelope (format 0x02)" to
  "(format 0x02, modes 0x01-0x03)"; SPEC/CRYPTO/README otherwise matched the implemented
  M14–M16 CLI behaviour (guards, defaults, in-place rules, passphrase handling).
- New additive CLI subcommand `atlas-sigil inspect [--in FILE]` (`cmd_inspect` in `src/main.c`,
  dispatched before legacy options; stdin when `--in` omitted/`-`):
  - Reads only the v2 header and prints: `envelope: v2`, `mode: seed|recipient|multi`,
    `signed: yes|no`, `recipients: N` (recipient/multi only), `header-bytes: N`.
  - Validates magic `AS`, version 0x02, suite 0x01, mode 1/2/3, unknown flag bits, signed flag
    in seed mode ("signed flag invalid in seed mode"), chunk size/reserved LE32 fields, multi
    count 1..16, and complete header length (46 / 1134 / 18+1168*n; truncated -> "truncated v2
    header"); errors are prefixed `inspect failed:` and return 1, usage errors return 2.
  - Does NOT decrypt, verify signatures or authenticate the payload; documented explicitly.
    Uses a bounded stack buffer of `SG2_MAX_HDR_SIZE` and reads only the header (stops before
    chunk data even on stdin).
- `tests/test_v2_cli.sh` inspect block: exact metadata output for seed (46), recipient (1134),
  signed recipient, signed multi (2 recipients, 2354 bytes), multi from stdin (3 recipients,
  3522 bytes); tampered payload still inspects (header-only honesty check); rejects empty/10/20/
  1000-byte/truncated multi headers, text and legacy ciphertexts ("not a v2 envelope"), version/
  suite/mode/chunk-size/reserved byte flips, flag byte 0x02, signed+seed flag, multi count 0
  and 17 ("invalid multi-recipient count in header"), unknown option; stdout empty on failure;
  `expect_usage inspect --bogus` and `inspect --in`.
- Docs: README (feature bullet + CLI example), SPEC §6.1 synopsis/paragraph and §6.2 limits,
  CRYPTO §7 synopsis/bullet and §8 unauthenticated-metadata limit, HARDENING §6 review note.
- Verification (2026-12-27 07:46 +06): `make test` ALL PASS (sigil2 284, fuzz 432, mldsa65 67 incl. 17 ACVP,
  mlkem768 17 incl. 7 ACVP, curve 97, primitives, legacy CLI/sigil, v2 CLI, GUI argument tests);
  `make sanitize` ALL PASS, 0 sanitizer diagnostics (GUI skipped); `gcc -fanalyzer` and
  `clang --analyze` on `src/main.c` exit 0 with 0 output; release rebuilt warning-free,
  atlas-sigil / atlas-sigil-gui 0.9.0; committed locally, nothing pushed.

## M16.6 follow-up (long fuzz soak + checkpoint stale-claim review, 2026-12-27 07:49 +06)
- Longer fuzz soak: `make tests/test_sigil2_fuzz` then `./tests/test_sigil2_fuzz 300` ->
  **2252 passed, 0 failed** (recipient iterations 300, fixed seed 8, fixed multi 12), real
  28.6 s, exit 0. No code changes needed.
- Review of checkpoint top summary found two stale statements: the header said
  `docs/NIGHT_REPORT.md` was historical "(M1–M10 only)" (it is kept current through M16 and all
  follow-ups), and the M11 checklist line said suite wiring was still pending in M12 (it was
  wired in M12). Both corrected.
- Verification (2026-12-27 07:49 +06): fuzz soak as above; docs-only edits this step, so no rebuild needed;
  working tree committed locally, nothing pushed.

## M16.7 follow-up (signed multi-recipient stdin/stdout test, 2026-12-27 07:51 +06)
- `tests/test_v2_cli.sh`: added signed multi-recipient `seal --pub alice --pub encalice
  --sign-key signer --in - --out -` (stdin message, stdout envelope): header 415302010301,
  size 18 + 2*1168 + 4 + MSGLEN + 16 + 5363; `open --key alice --pub signer` from stdin to
  stdout roundtrips; opening the same stdin envelope with wrong signer `enc.pub` to stdout
  fails and writes zero bytes to stdout (unlinked-temp staging path for multi+signed).
- Verification (2026-12-27 07:51 +06): `sh tests/test_v2_cli.sh ./atlas-sigil` passed; `make test` ALL PASS
  (sigil2 284, fuzz 432, mldsa65 67 incl. 17 ACVP, mlkem768 17 incl. 7 ACVP, curve 97,
  primitives, legacy CLI/sigil, v2 CLI, GUI argument tests); no C changes this step, release
  binaries unchanged (0.9.0); committed locally, nothing pushed.

## M16.8 follow-up (CLI synopsis consistency + final pre-return check, 2026-12-27 07:58 +06)
- Fixed `docs/CRYPTO.md` §7 synopsis drift: `open` had `--key-passphrase-file` nested under
  `--pub` (it is valid with `--key` alone), and `seal` listed `--argon2-*` in a combined form
  (it applies only to `--seed-file`). Now matches `docs/SPEC.md` §6.1 and `src/main.c`.
- Read-through of README/SPEC/CRYPTO for `inspect`, stdin/stdout and overwrite guards found no
  further drift.
- Pre-return state (2026-12-27 07:58 +06): working tree clean after this docs commit; `atlas-sigil 0.9.0`
  and `atlas-sigil-gui 0.9.0`; last full `make test` at 07:51 +06 ALL PASS; last `make sanitize`
  at 07:45 +06 ALL PASS (0 diagnostics); no C changes since then. Nothing pushed.

## M16.9 follow-up (library-level 16-recipient maximum boundary, 2026-12-27 08:11 +06)
- Found a library-level gap: `tests/test_sigil2.c` `test_multi()` covered only 1-2 recipient
  envelopes and count 0/17 rejection, not the 16-recipient maximum or exact error strings
  (CLI tests/fuzz covered related cases).
- Added a bounded block in `test_multi()`: 16 recipients (`pub_a` in slots 0-13, `pub_c` at
  slot 14, `pub_b` at slot 15), random content key + per-slot randomness (32 + 64*16 bytes),
  signed fields cleared; asserts exact size `SG2_MULTI_HDR_SIZE(16) + 4 + msglen + 16`
  (18706-byte header), mode/flags and LE32 count 16; opens with sec_a (slot 0), sec_c
  (slot 14) and sec_b (last slot 15); rejects a fourth identity `sec_d` with exact
  `"recipient private key does not match this envelope"`; header count 0 and 17 on the
  2-recipient envelope now assert exact `"invalid multi-recipient count in header"`; wrong
  recipient on the 2-recipient envelope asserts its exact message.
- 6 new checks -> **290 passed, 0 failed** (`make tests/test_sigil2 && ./tests/test_sigil2`,
  ~3.0 s). Updated README and CRYPTO test tables (284 -> 290) and HARDENING §6.
- Verification (2026-12-27 08:11 +06): `make test` ALL PASS (sigil2 290, fuzz 432, mldsa65 67 incl. 17
  ACVP, mlkem768 17 incl. 7 ACVP, curve 97, primitives, legacy CLI/sigil, v2 CLI, GUI
  argument tests); `make sanitize` ALL PASS with 0 diagnostics; release rebuilt warning-free
  (0.9.0); static analyzers not rerun (no `src/` changes). Committed locally, nothing pushed.

## M16.10 follow-up (library header-validation error suite, 2026-12-27 08:21 +06)
- Added `mk_fixed_hdr()` and `test_header_errors()` in `tests/test_sigil2.c` (called from main
  before `test_multi()`), 20 new checks -> **310 passed, 0 failed**:
  - empty input exact `"empty input (not a v2 envelope)"`; 5-byte and 13-byte headers ->
    `"truncated v2 header"`; 14-byte seed header missing its body -> truncated; 45-byte seed
    header with valid Argon2 parameters (m=65536, t=3, p=1) -> truncated;
  - recipient 24-byte header and 1133-byte header -> truncated; multi 14-byte (no count),
    16-byte (short count) and count=2 with only one full entry -> truncated;
  - library `sg2_open_fd` rejects signed flag in seed mode with exact
    `"signed flag invalid in seed mode"`; signed recipient/multi without expected signer ->
    `"signed envelope requires the signer public key"`;
  - fixed-header field errors: bad magic, bad version, bad suite, bad mode, bad flags, bad
    chunk size, nonzero reserved byte, each with exact message.
  - Tightened existing checks to assert exact messages: unsigned recipient with expected signer
    (both variants) and unsigned multi with expected signer -> `"signature required but envelope
    is not signed"`; signed recipient and signed multi without expected signer ->
    `"signed envelope requires the signer public key"`.
- Updated README and CRYPTO test tables (290 -> 310) and HARDENING §6.
- Verification sequence: first `make tests/test_sigil2 && ./tests/test_sigil2` 310/0 and
  `make test` ALL PASS at 08:20-08:21 +06; first `make sanitize` at 08:21-08:22 +06 **caught a
  real test bug** (ASan stack-buffer-overflow read in `write_full` from `open_buf`): the
  recipient 24-byte and multi 16-byte truncation checks passed 24/16 as length with the 14-byte
  stack buffer `h`. Fixed by copying the fixed header into correctly sized `r24[24]` / `m16[16]`
  buffers; test logic/expected errors unchanged.
- Clean verification after fix (08:24-08:27 +06): `./tests/test_sigil2` 310/0 (normal and
  sanitizer builds); `make sanitize` ALL PASS, 0 diagnostics; `make test` ALL PASS (sigil2 310,
  fuzz 432, mldsa65 67 incl. 17 ACVP, mlkem768 17 incl. 7 ACVP, curve 97, primitives, legacy
  CLI/sigil, v2 CLI, GUI argument tests); release rebuilt warning-free (`atlas-sigil 0.9.0`,
  `atlas-sigil-gui 0.9.0`); no `src/` changes so static analyzers not rerun. Committed locally,
  nothing pushed.

## M16.11 follow-up (library seed-header Argon2 bounds + passphrase length, 2026-12-27 08:32 +06)
- Added `mk_seed_hdr()` in `tests/test_sigil2.c` (header layout per `src/sigil2.c`: fixed(14) ||
  salt(16) || m LE64(8) || t LE32(4) || p LE32(4) = 46 bytes) and extended `test_header_errors()`,
  10 new checks -> **320 passed, 0 failed**:
  - exact `"invalid Argon2id parameters in header"` for m below min (8191) / above max
    (262145), t=0 / above max (65), p=0 / above max (17);
  - minimum accepted bounds (m=8192 KiB, t=1, p=16) pass header validation and fail only at
    `"truncated envelope (missing chunk)"`;
  - exact `"passphrase must be 16-256 bytes"` for 15-byte, 257-byte and missing passphrase
    after header validation.
  - Replaced the hand-built 45-byte seed header check with a `mk_seed_hdr`-built valid header
    truncated by one byte (same expected `"truncated v2 header"`).
- First local run of the new checks failed 4 assertions because my helper initially placed
  salt/m/t/p at wrong offsets (layout reality check); fixed the helper and the 45-byte setup,
  then 320/0 passed. No `src/` changes.
- Updated README and CRYPTO test tables (310 -> 320) and HARDENING §6.
- Verification (2026-12-27 08:32 +06): `./tests/test_sigil2` 320/0; `make test` ALL PASS (sigil2 320, fuzz
  432, mldsa65 67 incl. 17 ACVP, mlkem768 17 incl. 7 ACVP, curve 97, primitives, legacy
  CLI/sigil, v2 CLI, GUI argument tests); `make sanitize` ALL PASS, 0 diagnostics; release
  rebuilt warning-free (`atlas-sigil 0.9.0`, `atlas-sigil-gui 0.9.0`); no `src/` changes so
  static analyzers not rerun. Committed locally, nothing pushed.

## M16.12 follow-up (pre-return fuzz soak + clean-tree check, 2026-12-27 08:39 +06)
- Fuzz soak: `make tests/test_sigil2_fuzz` then `./tests/test_sigil2_fuzz 500` -> **3652 passed,
  0 failed** (500 recipient iterations + fixed seed 8 + fixed multi 12), 45.7 s real, exit 0.
- Docs check: no stale `310` test-count references in README/CRYPTO/SPEC/HARDENING (current
  library count 320 in README and CRYPTO tables; HARDENING §6 covers M16.9-M16.11).
- Pre-return state (2026-12-27 08:39 +06): working tree clean after this docs commit; `atlas-sigil 0.9.0`
  and `atlas-sigil-gui 0.9.0`; last full `make test` at 08:30 +06 ALL PASS (sigil2 320, fuzz
  432); last `make sanitize` at 08:31-08:32 +06 ALL PASS, 0 diagnostics; no `src/` changes since
  static analyzers were clean at 07:45 +06. Nothing pushed.
- Verification (2026-12-27 08:39 +06): 500-iteration fuzz soak as above; docs-only edits, so no rebuild.

## M16.13 follow-up (keyfile ASKE bounds + exact error messages, 2026-12-27 08:52 +06)
- Extended `tests/test_sigil2.c` `test_keyfiles()`, 10 new checks -> **330 passed, 0 failed**:
  - `sg2_keyfile_unwrap` rejects m=8191 (one below min) and m=262145 (above max), t=65, p=17
    with exact `"invalid Argon2id parameters in key file"`; 257-byte passphrase rejected with
    exact `"passphrase must be 16-256 bytes"`;
  - `sg2_keyfile_wrap` rejects m=262145, t=65, p=0, p=17 with exact
    `"invalid Argon2id parameters"`; 257-byte passphrase rejected with exact
    `"passphrase must be 16-256 bytes"`;
  - existing keyfile failure checks now assert exact messages: short/long input and bad magic
    `"not a valid encrypted key file"`, bad version `"unsupported encrypted key file version"`,
    low/excessive m and zero t/p `"invalid Argon2id parameters in key file"`, short passphrase
    `"passphrase must be 16-256 bytes"`, wrong passphrase and salt/nonce/ciphertext/tag tamper
    `"wrong passphrase or corrupted key file"`, v1 identity
    `"only v2 identities can be encrypted"`, wrap low m/zero t `"invalid Argon2id parameters"`,
    and NULL output/secret/passphrase `"invalid argument"`.
- Updated README and CRYPTO test tables (320 -> 330) and HARDENING §6. No `src/` changes.
- Verification (2026-12-27 08:52 +06): `./tests/test_sigil2` 330/0; `make test` ALL PASS (sigil2 330, fuzz
  432, mldsa65 67 incl. 17 ACVP, mlkem768 17 incl. 7 ACVP, curve 97, primitives, legacy
  CLI/sigil, v2 CLI, GUI argument tests); `make sanitize` ALL PASS, 0 diagnostics; release
  rebuilt warning-free (`atlas-sigil 0.9.0`, `atlas-sigil-gui 0.9.0`); static analyzers not
  rerun (no `src/` changes). Committed locally, nothing pushed.

## Final pre-return state check (2026-12-27 08:58 +06)
- Working tree clean (HEAD `b734ae9`); `atlas-sigil 0.9.0` and `atlas-sigil-gui 0.9.0` release
  binaries present and rebuilt warning-free at 08:51 +06; library tests 330/0; fuzz soak
  3652/0; last `make sanitize` 08:50-08:51 +06 ALL PASS, 0 diagnostics; no `src/` changes since
  static analyzers were clean at 07:45 +06. Bloom-X untouched at `fc8a842`, clean. Nothing
  pushed; no NIGHT_DONE marker written.
- Clean-build verification (2026-12-27 09:10 +06): `make clean && make test` (clean_test_rc=0) rebuilt and
  passed all test binaries from scratch (sigil2 330/0, fuzz 432/0, mldsa65 67 incl. 17 ACVP,
  mlkem768 17 incl. 7 ACVP, curve 97, primitives, legacy/v2 CLI; GUI argument tests skipped
  because the clean removed the GUI binary), then `make` rebuilt release warning-free
  (`atlas-sigil 0.9.0`, `atlas-sigil-gui 0.9.0`) and a follow-up `make test` passed including
  the GUI argument tests. `/tmp/opencode/acvp` official FIPS 204 files present (fips204.pdf/txt,
  ML-DSA keyGen prompt/expectedResults JSON) as used by the ACVP vector tests.

## Next exact step
M0–M16 plus all follow-ups through M16.13 are complete (v0.9.0, library tests 330, fuzz soak
3652/0) and committed locally. Automation expires 09:23 +06; keep NIGHT_DONE absent and never
push. The plan is complete and clean-build verified; no NIGHT_DONE marker is written. Keep records
truthful, stay available for small high-value fixes only if something concrete appears, and
otherwise keep status current without pushing.


## GUI v2 workspace redesign (2026-12-27 ~13:35-14:00 +06)
- Scope: `atlas-sigil-gui` only (plus docs). `src/gui.c` rewritten as shell (sidebar, custom header,
  Cairo backdrop/logo with ~20 fps animation and `ATLAS_SIGIL_STATIC` opt-out, cyber theme, shared
  widgets, file helpers, atomic output staging with overwrite confirmation, legacy flow preserved);
  new `src/gui.h` and `src/gui_v2.c` add v2 pages Keys, Seal, Open, Sign, Verify, Inspect calling
  the library directly. Makefile GUI target now links `src/gui_v2.c` and `-lm`.
- Behaviour: GUI signing requires an ASK2/ASKE key (legacy ASK1 refused); Open with an ASP2 expected
  signer requires a hybrid trailer and only retries with the bare Ed25519 key after explicit
  allow-legacy; Verify applies the same downgrade rule; all outputs stage via temp + atomic rename;
  Inspect parses v2 headers only and labels itself unauthenticated.
- Bug fixed during smoke test: GTK wraps non-scrollable page bodies in a GtkViewport, so
  `gtk_bin_get_child` on the scrolled page was not the body box; added `sgui_page_body()` storing
  the body as page data. Removed an invalid `line-height` CSS property.
- Verification: `make gui` warning-free; `./atlas-sigil-gui --version` → 0.9.0; `--help` shows
  `Usage: atlas-sigil-gui`; full `make test` ALL PASS (all primitives, sigil2 330/0, fuzz 432/0,
  CLI, legacy, v2 CLI, GUI args). Manual scripted run under Xvfb (GDK_BACKEND=x11, xdotool +
  screenshot) exercised: Keygen (ASK2+ASKE, 0600/0644), Keys inspect, Seal recipient+signed
  (6566 bytes; CLI open matches plaintext, CLI inspect agrees), Open (49 bytes 0600, plaintext
  matches, hex preview), Sign via GUI (5363 bytes; CLI verify valid), Verify valid hybrid,
  Verify legacy refusal with ASP2 then allow-legacy VALID with warning, Sign legacy ASK1 refusal
  with no output, Inspect matching CLI, legacy Encrypt → Send to Decrypt → Decrypt round-trip,
  overwrite dialog Cancel (hash unchanged) and Replace (new signature). GUI stderr empty for the
  whole session; no stray temp files. Not exercised: Passphrase-mode Seal/Open, multi-recipient
  Seal/Open, GUI Open's allow-legacy retry path, file chooser dialogs, small-window layout.
- Docs updated: README Desktop app, docs/SPEC.md §5.6/§5.6.1 and §6 summary, docs/CRYPTO.md GUI
  limit bullet. Committed locally; nothing pushed.


## Red-team review fixes (2026-12-27 evening +06)
- Scope: independent read-only subagent reviews of the primitives (F1-F8) and the v2 envelope,
  plus a manual parent audit of CLI/GUI path-collision guards. No Critical or High primitive
  findings; all primitives matched the Python/OpenSSL/PyNaCl cross-checks.
- Primitive fixes: volatile secret wiping on all return paths (`chacha.c`, `curve25519.c`,
  `mlkem.c`, `mldsa.c`, `argon2.c`); Argon2 `valid_m_cost` clamps to `8p` and rounds down to a
  multiple of `4p`; Ed25519 verification rejects small-order A/R (identity-key trivial
  signature); BLAKE2b buffer-overflow guard fixed to `len > 128 - buflen`.
- Envelope fixes: `sg2_open_fd` is fail-closed on output (regular seekable files roll back to
  their starting offset on failure; pipes/sockets stage through an unlinked `tmpfile()` until
  the whole envelope and trailer verify). `sg2_options.allow_legacy_signature` makes
  `--allow-legacy-signature` widen acceptance to legacy trailers without disabling hybrid
  verification; CLI `open` and GUI Open use it (the GUI retry path was removed).
- Path safety: CLI `canonical_target_path`/`paths_collide` and GUI `sgui_canonical_target`/
  `sgui_paths_collide` compare canonical parent directory + basename for not-yet-created
  outputs, closing keygen/write-over-key alias holes (`dir/new.key` vs `dir/./new.key`).
- Regression tests: `tests/test_curve.c` (small-order/identity rejection), `tests/test_argon2.c`
  (`valid_m_cost` cases), `tests/test_sigil2.c` (stripped-trailer fail-closed regular and pipe
  outputs), `tests/test_v2_cli.sh` (keygen alias collisions; hybrid open with
  `--allow-legacy-signature`).
- Verification (2026-12-27 evening +06): `make atlas-sigil atlas-sigil-gui` warning-free;
  `make test` ALL PASS (curve 100/0, argon2 26/0, sigil2 336/0, fuzz 432/0, CLI, legacy, v2 CLI,
  GUI argument tests); `make sanitize` ALL PASS with ASan/UBSan (GUI argument test skipped as
  the GUI is not built in sanitize), then normal binaries rebuilt warning-free.
- Honest gaps: no independent CLI/GUI subagent report (the agent failed on capacity; parent
  audited manually); status remains "not audited". External browser review requests were sent
  to ChatGPT and Claude with the source archive; results pending at checkpoint time.
- Docs: SPEC, CRYPTO, ROADMAP and HARDENING updated for `allow_legacy_signature`, fail-closed
  output and verification numbers. Bloom-X untouched (still at fc8a842).

## Outside review round: ChatGPT + Claude (2026-12-27 late evening +06)
- Scope: two independent outside source reviews of a trimmed source archive (251,041 bytes,
  omitting the large ML-DSA ACVP vector file to fit the upload limit). Both returned findings;
  all accepted and fixed in the working tree on top of local commit `24f3119`.
- ChatGPT findings fixed:
  - P2 `sg2_open_fd` rollback `ftruncate` destroyed a pre-existing output suffix; replaced with
    always-stage plaintext in an unlinked `tmpfile()`, copied to `out_fd` only after complete
    envelope + signature verification. New `tests/test_sigil2.c` regression preserves
    `PREFIXTAIL` and the output offset on failure (sigil2 now 340 checks).
  - P2 ML-KEM implicit-rejection intermediates/flag now volatile-wiped; P3 null-pointer
    arithmetic on `dk` moved after validation; P3 Argon2id 32-bit `m_prime * 1024` overflow
    preprocessor-guarded to avoid 64-bit `-Wtype-limits` warnings.
- Claude findings:
  - F1 Critical legacy format: 32 known plaintext bytes recover the key and allow forgery.
    Compatibility requirement keeps legacy encrypt/decrypt, but CLI now prints a prominent
    warning, docs and GUI call the format cryptographically broken; not a cipher fix.
  - F2 Medium Ed25519 cross-context replay: split digest domains into
    `ATLAS-SIGIL-V2-SIGN-ENVELOPE` and `ATLAS-SIGIL-V2-SIGN-DETACHED` (deliberate breaking
    change for pre-fix v2 signatures/envelopes; documented in README, SPEC, CRYPTO).
  - F3 Medium ML-KEM secret-dependent branches/divisions: branchless `addq`/`subq`/`mulq`/
    `byte_encode`/`compress_d` with 64-bit Barrett reciprocal; ML-KEM ACVP 17/0 (7 ACVP).
  - F4 Low Ed25519 secret-carry loop: always 4 iterations; curve 100/0.
  - F5 Low SHA-2/Keccak wiping: volatile wipes in HMAC/HKDF/final and one-shot contexts.
  - F7 Low SIGTERM during CLI open: tracked named staging temps unlinked by
    SIGINT/SIGTERM/SIGHUP handler; FIFO regression test asserts no temp/output remains.
  - F8 already fixed by ChatGPT always-stage change.
  - F9 Low keygen overwrite: refuses existing `--out`/`--pub` unless `--force`; regression
    tests cover refusal (unchanged files, no partial key) and `--force`.
  - Accepted/document only: F6 hostile header Argon2 cost (bounded 256 MiB / t=64, ~45 s
    measured), XChaCha20-Poly1305 not key-committing, ML-KEM decapsulation skips FIPS 203
    private-key hash check, ML-DSA secret-dependent `%`/branches not reproduced as timing,
    multi-recipient shared content key, re-signing without decryption under legacy acceptance.
- Tests added: `tests/test_v2_cli.sh` (cross-context Ed25519 replay in both directions,
  keygen overwrite refusal/--force, SIGTERM-during-open temp cleanup); `tests/test_sigil2.c`
  (existing-output preservation on trailing-data failure).
- Doc/GUI follow-ups: updated README, SPEC, CRYPTO, HARDENING and checkpoint docs; GUI legacy
  page/warning now says the legacy format is cryptographically broken; GUI Sign hint and
  hash domain updated to `ATLAS-SIGIL-V2-SIGN-DETACHED` (previously stale `SG2_SIG_DOMAIN`
  broke the GUI build after the domain split).
- Verification during round: `make test` passed (sigil2 340/0, fuzz 432/0, curve 100/0,
  argon2 26/0, mlkem 17/0 incl. 7 ACVP, mldsa 67/0 incl. 17 ACVP, sha2 43/0, keccak 24/0,
  chacha 35/0, blake2b 21/0, legacy/v2 CLI, GUI argument tests); final `make sanitize`
  (ASan+UBSan) passed rc=0 with 0 diagnostics after all source and test edits (GUI skipped under
  sanitizers); `make atlas-sigil atlas-sigil-gui` rebuilt warning-free (0.9.0). Final
  post-sanitize release verification (2026-12-27 21:26 +0600): build warning-free; `make test` ALL PASS
  including GUI argument tests (`atlas-sigil 0.9.0`, `atlas-sigil-gui 0.9.0`); `git diff --check`
  clean.
- Reviewer coverage gaps: Claude did not build/run the GUI and skipped passphrase-mode/pipe
  fuzzing; ChatGPT could not run the omitted ML-DSA ACVP vectors (local full tree passes).
  Neither review is an audit; status remains "not audited".
- Bloom-X untouched (`fc43257` local, `bloomx/stdlib/sigil.bx`, not pushed).

## Evidence sprint: differential, fuzz, matrix, truth sheet, README preview (2026-12-27 late night +06)

- Goal: make the v0.9.0 evidence independently reproducible and present the
  project honestly in README with real output and a real screenshot.
- New files: `docs/AUDIT_SCOPE.md` (truth sheet, 10 sections incl. known-limits
  register L1–L16 and reviewer questions), `docs/preview-gui.png` (real
  screenshot of the Seal page under Xvfb, 1190x886 PNG, 165,978 B),
  `tests/differential.py`, `tests/diff_runner.c`, `tests/run_fuzz.sh`,
  `tests/fuzz_sigil2.c`, `tests/fuzz_seed_gen.c`, `tests/fuzz_keys.h`,
  `tests/run_matrix.sh`.
- Changed: `src/curve25519.c` (portable 128-bit fallback for 32-bit targets
  without `__int128`; native path unchanged), `Makefile` (`differential`,
  `fuzz`, `matrix` targets, updated `clean`/`.PHONY`), `.gitignore`
  (harness binaries, corpus, crash artifacts), `README.md` (rewritten:
  measured evidence table, real CLI transcript, preview PNG, honest limits),
  `docs/CRYPTO.md` and `docs/SPEC.md` (differential/fuzz mention,
  AUDIT_SCOPE links), `docs/HARDENING.md` (§8 evidence sprint).
- Measured evidence:
  - Differential soak 25 rounds: **12,975 passed, 0 failed**, 138 s
    (soak found a harness-only `chacha_xor` counter-wrap test edge; both
    accept and reject paths now tested).
  - Deterministic fuzz `./tests/test_sigil2_fuzz 500`: **3652 passed,
    0 failed**, 56 s.
  - libFuzzer 180 s: **3083 runs, cov 2299, ft 4782**, corpus 118/597 KB,
    no crash/leak/timeout/OOM artifacts; 60 s baseline 1474 runs, cov 2285,
    ft 4543, corpus 83/410 KB; harness-only stack-buffer bug found and fixed
    during bring-up.
  - `make sanitize`: rc=0, 0 ASan/UBSan/leak diagnostics, 150 s; GUI skipped
    under sanitizers.
  - `make matrix`: **10/10 PASS, 0 warnings**, 858 s — gcc 16.2.1 and
    clang 23.1.7 at `-O0/-O2/-O3/-Os`, gcc `-m32 -O2`, clang `-m32 -O2`;
    release build restored and verified. The matrix found the real 32-bit
    `unsigned __int128` portability bug, fixed as above and independently
    reviewed (no defects; native/fallback differential identical).
- Final verification (main tree, release binaries): `make clean && make
  atlas-sigil atlas-sigil-gui` 0 warnings in 30 s; versions 0.9.0;
  `make test` ALL PASS including GUI argument tests; `git diff --check`
  clean; no crash/leak artifacts.
- CLI demo transcript captured verbatim from `./atlas-sigil` (keygen, seal,
  inspect, open with both recipients, verify, tampered open fails closed with
  no output, passphrase mode, hash, bench, version) and inserted into README.
- CATF-NTU email draft updated at `/tmp/opencode/catf-email-draft.md`
  (bounded source critique request, not an audit; not sent).
- Next: commit evidence sprint to `main`, push `origin main` after local
  verification; then ready for the next project. Bloom-X untouched.
