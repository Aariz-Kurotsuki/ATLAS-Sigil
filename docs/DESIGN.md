# ATLAS-Sigil design charter

## Mandate

Build cryptography from scratch: implement the primitives ourselves in C,
derive each step, prove each step with known-answer tests and our own attacks.
No borrowed cipher library and no unexplained "magic" in the core.

We do not invent unproven ciphers for production use. "From scratch" means
owning the implementation, architecture and understanding of established
principles; claims of security require evidence and review, never confidence.

## Crypto rules

1. **Understand before implement.** Write down the mathematical definition,
   test vectors and failure modes before code.
2. **One primitive at a time.** A primitive is accepted only when it passes
   published known-answer tests and our own adversarial tests.
3. **Authenticate.** Prefer authenticated encryption (AEAD); decryption must
   fail closed on tampering, truncation or wrong key.
4. **Nonces are sacred.** Never reuse a nonce with the same key; generate
   randomly and check length/entropy.
5. **Keys are not passwords.** Derive keys with a slow salted KDF (memory-hard
   where possible); erase temporary key material carefully.
6. **Constant time where it matters.** No secret-dependent branches or table
   lookups on key/plaintext in core operations.
7. **No secret leaks.** Do not print keys, plaintext or passwords in errors,
   logs, argv or status files.
8. **Fail safe.** Bad lengths, corrupt headers, truncated files, allocation
   failure or I/O errors must return an error and leave no partial plaintext.
9. **Atomic outputs.** Write encrypted/decrypted files to a temp file and
   rename only after full verification.
10. **Test vectors are law.** RFC/NIST vectors plus round-trip, negative and
    fuzz-style tests in `make test`.

## ATLAS standard

- **Fastest:** measure; avoid needless copies; stream files rather than loading
  everything; no polling.
- **Safest:** validate every length and index; overflow-checked arithmetic;
  bounded allocations; atomic writes.
- **Lightest:** C99 + libc/POSIX for the engine and CLI; optional native GTK3
  desktop front end with no Electron/WebEngine or bundled runtime; source
  readable in one sitting.
- **Unique:** a compact, self-contained, from-scratch cipher suite and file
  format designed for the ATLAS constellation, with a teaching-grade
  derivation notebook and deterministic self-tests.
- **Constellation:** publish `<cache>/atlas-sigil/status.json`; never depend
  on another node.

## Milestones

- **M0 Foundation (done):** C build, CLI, status contract, test harness.
- **M1 Arithmetic lab (done):** ARX round primitives, rotations, XOR and
  little-endian word helpers with known-answer tests.
- **M2 Symmetric core (v0 done):** Sigil Core v0 permutation, independent
  reference cross-check, known-answer and avalanche tests.
- **M3 Modes and authentication (v0 done):** seed-to-key derivation, nonce
  handling, streaming keystream, authentication tag, fail-closed decryption.
- **M3.1 Seed-driven recipe (v0.1 done):** Candidate C forward/reverse recipe
  selected in the recipe lab, known-answer vectors for 8- and 32-character
  seeds, mutation checks, format `0x01` envelope, with legacy `0x00`
  ciphertext still decryptable.
- **M4 File format and CLI (v0 done):** `encrypt`/`decrypt` commands with
  pair codec, `--seed-file`, atomic outputs and CLI negative tests.
- **M5 Desktop GUI (v0 done):** native GTK3 front end linked directly to the
  engine, with seed generation, encrypt/decrypt tabs, clipboard actions,
  binary-plaintext hex display, desktop launcher and icon.
- **M6 Review and integration (current):** adversarial review, fuzzing,
  side-channel and format review, slow KDF, longer minimum seed length,
  optional ATEX/Lyra hook.

## Non-goals for now

- Claiming production security before audit.
- Live-system or boot-disk encryption.
- Custom crypto presented as safe without external review.
