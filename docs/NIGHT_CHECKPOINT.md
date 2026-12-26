# NIGHT SHIFT CHECKPOINT — atlas-sigil

Updated: 2026-12-27 03:12 +06
Current phase: setup complete, about to start M1
Goal (user directive 03:15): evolve ATLAS-Sigil into a genuinely quantum-hard, from-scratch suite
(hybrid ML-KEM-768 + X25519, Argon2id, XChaCha20-Poly1305, Ed25519; no prototype shortcuts) per
docs/ROADMAP.md M1..M10; Bloom-X pure-language crypto lib; then Bloom-X AOT compiler extension.
Do not stop until the user returns or all milestones are verified.
Done marker: NIGHT_DONE (repo root)

## State checklist
- [x] M0 recon: v0.1 prototype builds, make test green (core, codec, engine, message, CLI, gui args).
- [x] Roadmap written: docs/ROADMAP.md
- [ ] M1 SHA-2/HMAC/HKDF
- [ ] M2 Keccak/SHA-3/SHAKE
- [ ] M3 ChaCha/HChaCha/Poly1305/AEAD
- [ ] M4 BLAKE2b/Argon2id
- [ ] M5 X25519/Ed25519
- [ ] M6 ML-KEM-768
- [ ] M7 Sigil v2 envelope + CLI
- [ ] M8 hardening/sanitizers
- [ ] M9 Bloom-X sigil.bx library (separate repo, additive, separate commits)
- [ ] M10 Bloom-X AOT compiler extension (stretch)

## Decisions so far
- v0/v0.1 ciphertext and CLI behavior stay working; new v2 is additive (format 0x02).
- Test vectors fetched from RFC/NIST/draft sources -> tests/vectors/ with source URLs recorded in README.
- OpenSSL only for cross-check scripts, never linked into the engine.

## Next exact step
Start M1: download/record FIPS 180-4 + RFC 4231 + RFC 5869 vectors needed, write src/sha2.{c,h} and
tests/test_sha2.c, wire into Makefile, run make test, update this checkpoint, commit.

## Notes for resumed turns
- Read docs/ROADMAP.md and this file first. Work only inside atlas-sigil (and additive Bloom-X files in M9/M10).
- Never ask the user anything; they are asleep. Make reversible choices and record them here.
- End each turn with: tests run + results, checkpoint update, git commit.
