# ATLAS-Sigil audit scope and evidence sheet

**Status: experimental, not audited. Do not use this build to protect real
secrets.** This sheet is a single-page truth sheet for a reviewer: it separates
what ATLAS-Sigil claims, what has actually been run, and what is explicitly
not covered. It is not a certificate, a security proof or a substitute for an
independent audit. Base commit for the evidence below: `1566a99` plus the
test-only evidence sprint committed with this document (v0.9.0,
2026-12-27).

## 1. What the project is

ATLAS-Sigil is a from-scratch C99 cryptography node in the ATLAS
constellation, built with no external cryptographic library linked into the
shipped binaries (OpenSSL, Python `cryptography` and PyNaCl are used only as
independent cross-checks in test-only harnesses).

- **Legacy format (v0/v0.1, CLI `encrypt`/`decrypt`, GUI page 01):**
  compatibility only. **Cryptographically broken** — 32 bytes of known
  plaintext recover the key material and allow decryption and forgery. The
  commands remain so existing legacy files and the legacy GUI flow keep
  working; this is not a fix of the legacy cipher.
- **v2 "Constellation" envelope (format `0x02`, CLI `seal`/`open`/
  `keygen`/`sign`/`verify`/`keywrap`/`inspect`/`hash`/`bench`, GUI pages
  02–07):** hybrid X25519 + ML-KEM-768 recipient mode, multi-recipient mode
  (1–16 slots, one shared content key wrapped per slot), Argon2id passphrase
  mode, 1 MiB chunked XChaCha20-Poly1305 streaming AEAD, optional hybrid
  Ed25519 + ML-DSA-65 signatures (legacy Ed25519-only trailers readable only
  with explicit opt-in for v2 identities), and Argon2id + XChaCha20-Poly1305
  encrypted private key files (`ASKE`, 2574 bytes).
- **Primitives, all implemented in `src/`:** SHA-256/512/HMAC/HKDF,
  Keccak/SHA-3/SHAKE, ChaCha20/HChaCha20/Poly1305/(X)ChaCha20-Poly1305,
  BLAKE2b, Argon2d/i/id, X25519/Ed25519, ML-KEM-768 (FIPS 203), ML-DSA-65
  (FIPS 204).

## 2. Claims and non-claims

**Claimed and supported by the evidence in §5:**

1. Every primitive matches its published standard vectors and, where an
   independent implementation is available, matches it bit-for-bit
   (Python `hashlib`/`hmac`/`cryptography`/PyNaCl and OpenSSL).
2. The v2 envelope byte layout, both directions of seal/open, keyfile wrap/
   unwrap and negative paths agree with an independent Python implementation
   built from `docs/CRYPTO.md`.
3. Failed v2 opens fail closed: the output file descriptor is left
   byte-for-byte untouched (always-stage contract), including via CLI and GUI
   atomic outputs.
4. The shipped CLI and GUI link no external cryptography library and call the
   in-tree library directly.
5. The official ACVP sample vectors for ML-KEM-768 (7) and ML-DSA-65 (17)
   pass unchanged.

**Explicitly not claimed:**

1. Not audited by an independent human cryptographer; no certification.
2. Not formally verified and not proven constant-time or side-channel free.
3. Not safe for production secrets in this release. Passing tests is
   necessary, not sufficient.
4. No claim that the v2 composition is novel or superior to standardized
   envelope schemes; it is a careful composition of standard primitives.
5. No external standard or official vector exists for the v2 envelope; its
   tests are self-consistency, negative tests and differential tests against
   our own independent Python encoding of the spec.
6. Passing fuzzing is not a memory-safety proof for arbitrary malformed input.

## 3. Threat model and scope

**Assets:** plaintext and files being sealed/opened, private keys and
passphrases, signer authenticity, and the integrity of the output path.

**In scope (attacker capabilities considered):**

- Passive and active network/storage attackers who can read, modify, reorder,
  truncate, extend, duplicate or drop envelopes.
- Chosen-ciphertext-style attempts against the AEAD and header binding.
- Wrong recipient keys, wrong signers, wrong passphrases, malformed identity
  and key files, and hostile envelope headers.
- Non-recipients attempting to open multi-recipient envelopes, and slot
  tampering intended to break every recipient.
- Local process state left behind by failures (partial plaintext, temp files).

**Out of scope / not covered:**

- Timing, cache, power, EM and fault-injection side channels; speculative
  execution; compiler transformations that break constant-time intent.
- A compromised host, malicious shared libraries, ptrace, core dumps, swap
  or memory disclosure while keys are unlocked.
- Compromised RNG or entropy failure.
- Key management, endpoint compromise before/after encryption, or
  re-signing semantics (an Ed25519 key holder can sign an envelope without
  decrypting it).
- Security of the legacy v0/v0.1 format (known broken, compatibility only).
- The GUI was not built under sanitizers and its signal-handler-less staging
  path is a documented limit.

## 4. Use tiers

| Tier | What | Guidance |
| --- | --- | --- |
| Compatibility | Legacy `encrypt`/`decrypt`, legacy GUI flow | Read/convert old files only. Broken; never use for new data. |
| Experimental | Everything in v0.9.0 (v2 envelope, CLI, GUI) | Research, teaching and evaluation only. Not for real secrets. |
| Production | — | Would require an independent human audit, side-channel review, operational key-management review and resolution/acceptance of the register in §7. |

## 5. Evidence matrix

All commands are run from the repository root. Times are measured on the
development machine (Artix Linux, x86-64, gcc 16.2.1, clang 23.1.7, Python
3.14, `cryptography` 51.0.1, PyNaCl 1.6.2). Optional harness targets are
test-only and skip cleanly with exit 0 when their dependencies are missing;
`make test` never requires them.

| # | Check | Command | Coverage | Measured result |
| --- | --- | --- | --- | --- |
| 1 | Official vectors + unit/regression suite | `make test` | All primitives (ACVP, RFC, FIPS vectors), v2 library (340 checks), deterministic fuzz (432 checks), legacy CLI, legacy message, v2 CLI, GUI argument tests | **ALL PASS** — sha2 43/0, keccak 24/0, chacha 35/0, blake2b 21/0, argon2 26/0, mlkem 17/0 (7 ACVP), mldsa 67/0 (17 ACVP), curve 100/0, sigil2 340/0, fuzz 432/0; GUI tests run when the GUI binary exists |
| 2 | ASan + UBSan | `make sanitize` | Same suite (GUI not built under sanitizers) with `-fsanitize=address,undefined`, leak detection, UBSan halt | TBD |
| 3 | Independent differential harness | `make differential ROUNDS=1` or `python3 tests/differential.py --rounds N` | Primitives vs Python/OpenSSL/PyNaCl; identities; seed, recipient (unsigned/hybrid/legacy), multi-recipient envelopes both directions; byte-equality; boundary sizes 0/1/1000/1 MiB±1; negatives; ASKE keyfiles | **519 passed, 0 failed** per round (~7.5 s/round). 25-round soak: **12,975 passed, 0 failed** in 138 s (one harness-only edge case found and fixed during the soak: `chacha_xor` test randomly paired a near-wrapping counter with a multi-block input; C correctly rejected the counter wrap and the harness now tests both accept and reject paths). |
| 4 | Deterministic fuzz soak | `./tests/test_sigil2_fuzz 500` | Recipient, seed and multi-recipient round-trips, exact framing sizes, bit flips, truncation, trailing bytes, wrong keys/signers | **3652 passed, 0 failed** in 56 s (recipient iterations 500, seed iterations 8, multi-recipient iterations 12) |
| 5 | Coverage-guided fuzzing | `./tests/run_fuzz.sh 60` (or `make fuzz FUZZ_SECONDS=...`) | libFuzzer + ASan/UBSan over 7 selectors: v2 open (recipient unsigned/signed/legacy signer, seed, multi), ASKE unwrap, identity decode/encode; Argon2 parameters clamped; failed-open output-untouched invariant | 60 s baseline: 1474 runs, 2285 edges, 4543 features, corpus 83 (410 KB), ~24 exec/s, no crashes/leaks/UBSan. 180 s soak: **3083 runs, 2299 edges, 4782 features, corpus 118 (597 KB)**, ~16 exec/s, no crash/leak/timeout/OOM artifacts. One harness-only bug found during bring-up (stack buffer sized for a secret identity passed to the public-id encoder) was fixed; no library issue was found. |
| 6 | Compiler/flag matrix | `make matrix` | Full `make test` per combination, warning count checked | **10 passed, 0 failed, 0 skipped** (858 s): gcc and clang at `-O0`, `-O2`, `-O3`, `-Os`, plus `gcc -m32 -O2` and `clang -m32 -O2`; 0 warnings in every combo; release build restored and checked (`atlas-sigil 0.9.0`, `atlas-sigil-gui 0.9.0`). The matrix found a real portability bug: `src/curve25519.c` used `unsigned __int128` unconditionally, breaking 32-bit; fixed with a `__SIZEOF_INT128__`-guarded portable two-limb fallback (native 64-bit path unchanged), independently reviewed and tested (`test_curve` 100/0 on native, forced fallback and `-m32`). |
| 7 | Outside source reviews | ChatGPT and Claude, 2026-12-27, trimmed source archive (251,041 bytes) | Independent LLM source review; findings reproduced and fixed | Confirmed findings fixed (see `docs/HARDENING.md` §7). **Not an audit**; reviewer coverage gaps recorded there. |

Notes:

- The 60 s fuzzer run found one issue during bring-up, in the new test harness
  itself (a stack buffer sized for a secret identity passed to the public-id
  encoder), not in the library; fixed and re-run. Earlier `make sanitize`
  and `make test` runs found and fixed a zero-length `memcpy` UB and a
  stack-buffer-overflow in a test, respectively (see HARDENING.md §1, §6).
- The differential harness uses OpenSSL-backed `cryptography` / PyNaCl only
  as the independent oracle; the shipped binaries do not link them.

## 6. Breaking-change and compatibility policy

- **Legacy v0/v0.1 ciphertext** remains readable and `encrypt` still writes
  v0.1 format for compatibility, with a prominent warning; the format is
  documented as cryptographically broken. Removing it would break existing
  users/files; this is an explicit compatibility trade-off, not a fix.
- **Signature digest domain split (2026-12-27):** envelope trailers and
  detached signatures use separate domains
  (`ATLAS-SIGIL-V2-SIGN-ENVELOPE` / `ATLAS-SIGIL-V2-SIGN-DETACHED`).
  Signatures and signed envelopes made by pre-fix v2 builds fail closed and
  must be regenerated. This was deliberate to close a cross-context Ed25519
  replay finding.
- **Downgrade protection:** a v2 public identity refuses legacy Ed25519-only
  trailers/signatures by default. Accepting one requires the explicit
  `--allow-legacy-signature` flag (or library opt-in) and is warned; it never
  disables hybrid verification when a hybrid trailer is present.
- Any future incompatible wire change should bump the format version or
  domain constant and be recorded here and in `docs/CRYPTO.md`.

## 7. Known-limits register

| ID | Limit | Status / treatment | Where |
| --- | --- | --- | --- |
| L1 | Not audited; no formal side-channel analysis | Open; status says so everywhere | README, CRYPTO §8, HARDENING |
| L2 | Legacy v0/v0.1 broken (32 known plaintext bytes recover the key; decryption + forgery) | Accepted compatibility trade-off; warning printed; not for new data | README, CRYPTO, SPEC |
| L3 | Pre-2026-12-27 v2 signatures/envelopes fail after signature-domain split | Deliberate breaking change; regenerate | CRYPTO §4, §8 |
| L4 | XChaCha20-Poly1305 is not key-committing | Documented; keys bound to headers/slots | CRYPTO §8 |
| L5 | ML-KEM decapsulation skips FIPS 203 private-key hash check | Documented; keygen keys consistent; keys file/ASKE protected | CRYPTO §8 |
| L6 | ML-DSA-65 has secret-dependent `%`/branches; not reproduced as a timing attack | Open; not claimed constant-time | CRYPTO §8, HARDENING §4 |
| L7 | Hostile seed-mode header can request up to 256 MiB / t=64 Argon2id (~45 s measured) | Bounds enforced before allocation; documented local DoS exposure; sandbox untrusted files | CRYPTO §8 |
| L8 | Multi-recipient envelopes share one content key; open tries slots sequentially | Documented; slot-index timing leaks match position (order already visible); AEAD break would affect all slots | CRYPTO §8 |
| L9 | Explicit legacy-signature opt-in gives classical-only sender authentication | Documented; requires explicit flag, warns | CRYPTO §8, README |
| L10 | Passphrase strength still matters; Argon2id does not create entropy | Documented | CRYPTO §8 |
| L11 | ASKE protects private keys at rest only; weak passphrase remains weak | Documented | CRYPTO §8 |
| L12 | Secret wiping is best-effort (`volatile` writes) | Accepted; compiler/OS copies remain possible | HARDENING §4 |
| L13 | GUI staging does not install a signal handler (CLI does) | Open; documented | HARDENING §7 |
| L14 | No external vector exists for the v2 envelope composition | Mitigated by differential harness + negative tests; still self-defined | CRYPTO §3, §8 |
| L15 | Fuzzing/regression tests are not a proof for arbitrary malformed input | Open; fuzz corpus/harness is evidence only | HARDENING |
| L16 | Compromised host/RNG, side channels, fault injection, key management | Out of scope; documented | CRYPTO §8, §3 above |

## 8. Questions for an external reviewer

1. **Envelope composition:** Is binding the full fixed header as HKDF salt and
   AEAD AAD, with per-chunk nonces built from a 16-byte prefix plus
   counter/final-flag, sufficient to prevent reorder, duplication, truncation,
   extension and cross-envelope splicing? Review §5.1–5.4 of `docs/CRYPTO.md`
   against `src/sigil2.c`.
2. **Hybrid key exchange:** Is combining X25519 + ML-KEM-768 shared secrets
   through HKDF-SHA512 with distinct info strings and the header as salt sound
   for recipient and multi-recipient modes? Any concern with the multi-slot
   wrapped-content-key construction and per-slot AAD?
3. **Signatures:** Is the hybrid Ed25519 + ML-DSA-65 trailer/detached
   construction (contexts, digest domains, expected-signer requirement,
   legacy opt-in) free of cross-protocol replay or downgrade pitfalls? Comment
   on re-signing without decryption semantics.
4. **Passphrase mode:** Are the Argon2id parameter bounds, 16-byte salt,
   passphrase length rule (16–256 bytes) and hostile-header cost handling
   reasonable? Any KDF/encoding issue?
5. **Implementation risk:** Given from-scratch C99 primitives, where would you
   focus a manual review (ML-KEM/ML-DSA arithmetic and packing, X25519/Ed25519
   field/scalar code, secret wiping, constant-time gaps noted in L6)? Is the
   differential harness missing an independent oracle you consider important?
6. **Legacy compatibility boundary:** Is keeping broken legacy
   `encrypt`/`decrypt` with loud warnings and explicit v2 downgrade opt-in an
   acceptable compatibility posture, or would you recommend further
   restrictions?
7. **Review feasibility:** A short, bounded source critique or a referral to
   someone who reviews C cryptography would be more useful than a
   certification request; what scope would you be willing to cover?

## 9. Reproduce

```sh
git clone git@github.com:Aariz-Kurotsuki/ATLAS-Sigil.git
cd ATLAS-Sigil
make test                                     # official vectors + full suite (all pass)
make sanitize                                 # ASan + UBSan suite (then make clean)
make differential ROUNDS=1                    # optional: scripts/differential.py (519 checks/round)
python3 tests/differential.py --rounds 10     # optional soak
make fuzz FUZZ_SECONDS=60                     # optional: clang libFuzzer target
./tests/run_fuzz.sh 60                        # same, direct
make matrix                                   # optional: gcc/clang x -O0/-O2/-O3/-Os + -m32
./tests/test_sigil2_fuzz 500                  # longer deterministic fuzz soak
make all                                      # rebuild normal release binaries warning-free
```

Optional dependencies for the extra harnesses (not needed for normal builds):

- `python3` + `cryptography` + `PyNaCl` for `make differential`
- `clang` with libFuzzer and ASan/UBSan runtimes for `make fuzz`
- `gcc`, `clang` and 32-bit libc (for the `-m32` rows) for `make matrix`

Missing optional dependencies print a clear skip message and exit 0; they are
never required to build, run or test the shipped CLI/GUI.

## 10. Provenance

- **Project:** ATLAS-Sigil v0.9.0, remote
  `git@github.com:Aariz-Kurotsuki/ATLAS-Sigil.git`, branch `main`
  (SHA-256 object format).
- **License:** Bloom-X Community License (BXL-1.0), copyright
  2026 Aariz-Kurotsuki (not an OSI-approved license; see `LICENSE`).
- **Specification:** `docs/CRYPTO.md` (v2 envelope, primitives, limits),
  `docs/SPEC.md` (legacy v0/v0.1 and CLI summary).
- **Hardening detail:** `docs/HARDENING.md` (sanitizers, analyzers,
  deterministic fuzz, constant-time notes, outside review round).
- **Review history:** `docs/NIGHT_CHECKPOINT.md` (chronological log,
  including red-team review fixes and the ChatGPT/Claude outside review).
- **External vectors:** `tests/vectors_mlkem768_acvp.txt` (7 official NIST
  ACVP sample cases), `tests/vectors_mldsa65_acvp.txt` (17 official NIST
  ACVP sample cases), URLs recorded in their headers.
