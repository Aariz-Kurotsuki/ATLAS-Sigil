# NIGHT SHIFT CHECKPOINT — atlas-sigil

Updated: 2026-12-27 04:15 +06
Current phase: M1–M4 + M6 complete; M5 (Curve25519) running in subagent; next M7 once M5 lands.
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
- [x] M4 BLAKE2b/Argon2id — src/blake2b.{c,h}, src/argon2.{c,h}, test_blake2b (21/21), test_argon2 (22/22)
- [ ] M5 X25519/Ed25519 — subagent ses_d4bb73160ffetf3KESvByNQsjL (src/curve25519.{c,h}, tests/test_curve.c)
- [x] M6 ML-KEM-768 — src/mlkem.{c,h}, tests/test_mlkem.c (17/17 incl. 7 official ACVP vectors),
      tests/vectors_mlkem768_acvp.txt extracted from usnistgov/ACVP-Server (URLs in file header)
- [ ] M7 Sigil v2 envelope + CLI
- [ ] M8 hardening/sanitizers
- [ ] M9 Bloom-X sigil.bx library (separate repo, additive, separate commits)
- [ ] M10 Bloom-X AOT compiler extension (stretch)

## Tests run this turn
- `make test` -> core, codec, engine, message, sha2 (43), keccak (24), chacha (35),
  blake2b (21), argon2 (22), mlkem (17), CLI, sigil, GUI args: ALL PASS (exit 0).

## Decisions so far
- v0/v0.1 ciphertext and CLI behavior stay working; v2 is additive (format 0x02).
- ML-KEM-768 API is deterministic: caller supplies d, z, m from CSPRNG. Encaps performs the
  FIPS 203 encapsulation-key modulus check (raw 12-bit coeffs < q). Decaps implicit rejection
  Kbar = SHAKE256(z || ct) with constant-time compare/select. Matrix A_hat[i][j] = SampleNTT(rho||j||i);
  K-PKE keygen uses G(d || k=0x03). Verified against official ACVP keyGen/encapDecap vectors.
- Argon2: caller-provided memory (no malloc), m_cost*1024 bytes checked against rounded m_prime.
- Subagent owns src/curve25519.{c,h}, tests/test_curve.c only; I review/wire/test/commit.

## Next exact step
Check subagent M5 result; review src/curve25519.{c,h} + tests/test_curve.c, run test_curve, wire
Makefile, commit. Then design and implement M7 (src/sigil2.{c,h}, tests/test_sigil2.c, CLI wiring)
per docs/ROADMAP.md: hybrid X25519+ML-KEM-768 -> HKDF-SHA512 -> XChaCha20-Poly1305, Argon2id
passphrase mode, Ed25519 sign/verify, chunked streaming AEAD (1 MiB, counter nonces, final flag,
truncation/reorder fail-closed), atomic temp+rename outputs, legacy decrypt preserved.
