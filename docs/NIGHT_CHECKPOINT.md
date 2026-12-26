# NIGHT SHIFT CHECKPOINT — atlas-sigil

Updated: 2026-12-27 03:37 +06
Current phase: M1–M3 complete, starting M4 (BLAKE2b + Argon2id)
Goal (user directive 03:15): evolve ATLAS-Sigil into a genuinely quantum-hard, from-scratch suite
(hybrid ML-KEM-768 + X25519, Argon2id, XChaCha20-Poly1305, Ed25519; no prototype shortcuts) per
docs/ROADMAP.md M1..M10; Bloom-X pure-language crypto lib; then Bloom-X AOT compiler extension.
Do not stop until the user returns or all milestones are verified.
Done marker: NIGHT_DONE (repo root)

## State checklist
- [x] M0 recon: v0.1 prototype builds, make test green (core, codec, engine, message, CLI, gui args).
- [x] Roadmap written: docs/ROADMAP.md
- [x] M1 SHA-2/HMAC/HKDF — src/sha2.{c,h}, tests/test_sha2.c, 43/43 pass
- [x] M2 Keccak/SHA-3/SHAKE — src/keccak.{c,h}, tests/test_keccak.c, 24/24 pass
- [x] M3 ChaCha/HChaCha/Poly1305/AEAD — src/chacha.{c,h}, tests/test_chacha.c, 35/35 pass
- [ ] M4 BLAKE2b/Argon2id
- [ ] M5 X25519/Ed25519
- [ ] M6 ML-KEM-768
- [ ] M7 Sigil v2 envelope + CLI
- [ ] M8 hardening/sanitizers
- [ ] M9 Bloom-X sigil.bx library (separate repo, additive, separate commits)
- [ ] M10 Bloom-X AOT compiler extension (stretch)

## Tests run this turn
- `make test` -> core, codec, engine, message, sha2 (43), keccak (24), chacha (35),
  CLI, sigil, GUI args: ALL PASS (exit 0). New crypto sources compile clean under project
  warning set (-Wall -Wextra -Wshadow -Wformat=2 -Wstrict-prototypes -Wmissing-prototypes ...).

## Decisions so far
- v0/v0.1 ciphertext and CLI behavior stay working; new v2 is additive (format 0x02).
- Test vectors cross-checked with Python hashlib/hmac and cited RFC/FIPS sections in test comments
  (RFC 8439, draft-irtf-cfrg-xchacha-03, FIPS 202, FIPS 180-4, RFC 4231, RFC 5869); raw RFC text
  cached in /tmp/opencode/vec (not committed; vectors themselves live in tests/).
- OpenSSL only for cross-check scripts, never linked into the engine.
- Subagent launches failed (infrastructure busy / connection error); all work done directly.
- M3 counter guard: at counter 0xffffffff exactly 64 bytes allowed; 65+ rejected (-1).
- Poly1305 empty-message test fixed: tag = pad s (key[16..32]).

## Next exact step
M4: write src/blake2b.{c,h} (RFC 7693 BLAKE2b incl. keyed + variable outlen) and
src/argon2.{c,h} (RFC 9106 Argon2id, no malloc, caller-provided memory buffer, validated params,
min m_cost 8 KiB), tests/test_blake2b.c + tests/test_argon2id.c with RFC 7693 / RFC 9106 vectors
(cross-check with python hashlib.blake2b and reference values), wire Makefile, make test, commit.

## Notes for resumed turns
- Read docs/ROADMAP.md and this file first. Work only inside atlas-sigil (and additive Bloom-X files in M9/M10).
- Never ask the user anything; they are asleep. Make reversible choices and record them here.
- End each turn with: tests run + results, checkpoint update, git commit.
