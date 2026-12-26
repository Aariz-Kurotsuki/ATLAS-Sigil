# NIGHT SHIFT CHECKPOINT — atlas-sigil

Updated: 2026-12-27 04:00 +06
Current phase: M1–M4 complete; M5 delegated to subagent in parallel; starting M6 (ML-KEM-768)
Goal (user directive 03:15): evolve ATLAS-Sigil into a genuinely quantum-hard, from-scratch suite
(hybrid ML-KEM-768 + X25519, Argon2id, XChaCha20-Poly1305, Ed25519; no prototype shortcuts) per
docs/ROADMAP.md M1..M10; Bloom-X pure-language crypto lib; then Bloom-X AOT compiler extension.
Done marker: NIGHT_DONE (repo root)

## State checklist
- [x] M0 recon: v0.1 prototype builds, make test green.
- [x] Roadmap written: docs/ROADMAP.md
- [x] M1 SHA-2/HMAC/HKDF — src/sha2.{c,h}, tests/test_sha2.c, 43/43 pass
- [x] M2 Keccak/SHA-3/SHAKE — src/keccak.{c,h}, tests/test_keccak.c, 24/24 pass
- [x] M3 ChaCha/HChaCha/Poly1305/AEAD — src/chacha.{c,h}, tests/test_chacha.c, 35/35 pass
- [x] M4 BLAKE2b/Argon2id — src/blake2b.{c,h}, src/argon2.{c,h}, tests/test_blake2b.c (21/21),
      tests/test_argon2.c (22/22) — matches all RFC 9106 §5.3 Argon2d/i/id vectors exactly
- [ ] M5 X25519/Ed25519 — delegated to subagent (files: src/curve25519.{c,h}, tests/test_curve.c)
- [ ] M6 ML-KEM-768 — starting now (files: src/mlkem.{c,h}, tests/test_mlkem.c)
- [ ] M7 Sigil v2 envelope + CLI
- [ ] M8 hardening/sanitizers
- [ ] M9 Bloom-X sigil.bx library (separate repo, additive, separate commits)
- [ ] M10 Bloom-X AOT compiler extension (stretch)

## Tests run this turn
- `make test` -> core, codec, engine, message, sha2 (43), keccak (24), chacha (35),
  blake2b (21), argon2 (22), CLI, sigil, GUI args: ALL PASS (exit 0).

## Decisions so far
- v0/v0.1 ciphertext and CLI behavior stay working; v2 is additive (format 0x02).
- Argon2: no malloc, caller-provided working memory of m_cost*1024 bytes; work_mem_bytes checked
  against rounded m_prime; convenience wrapper sg_argon2id defaults documented in header.
- Test vectors cross-checked with Python hashlib (sha2, blake2b) / RFC texts; provenance in test comments.
- Subagent M5 gets exclusive ownership of src/curve25519.{c,h}, tests/test_curve.c; it must not
  edit Makefile or other files; I review, wire Makefile, test, commit.

## Next exact step
M6: implement src/mlkem.{c,h} ML-KEM-768 per FIPS 203 using src/keccak.{c,h}; write
tests/test_mlkem.c with official NIST ACVP vectors if downloadable (record URL) else deterministic
self-test labeled self-generated; wire Makefile; make test; commit. Then integrate M5 when subagent finishes.
