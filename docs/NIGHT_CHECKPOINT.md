# NIGHT SHIFT CHECKPOINT — atlas-sigil

Updated: 2026-12-27 04:02 +06
Current phase: M1–M7 complete and verified; next is M8 (sanitizers/hardening), then M9/M10.
Goal (user directive 03:15): evolve ATLAS-Sigil into a quantum-hard-design, from-scratch suite
(hybrid ML-KEM-768 + X25519, Argon2id, XChaCha20-Poly1305, Ed25519) per docs/ROADMAP.md M1..M10;
Bloom-X pure-language crypto lib; then Bloom-X AOT compiler extension.
Done marker: NIGHT_DONE (repo root)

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
      tests/test_v2_cli.sh, CLI v0.4.0, docs/CRYPTO.md + SPEC/README updated
- [ ] M8 hardening/sanitizers (ASan/UBSan full suite, fuzz roundtrip loop, analyzer/valgrind if available)
- [ ] M9 Bloom-X sigil.bx library (separate repo, additive, separate commits)
- [ ] M10 Bloom-X AOT compiler extension (stretch)

## M7 delivered (commit pending at checkpoint write)
- Wire format format 0x02: 14-byte fixed header (AS, ver 2, suite 1, mode 1 seed / 2 recipient, flags
  bit0=signed, LE32 chunk 1 MiB, LE32 reserved 0). Seed header 46 bytes (salt16, LE64 m KiB, LE32 t, LE32 p);
  recipient header 1134 bytes (X25519 epk 32, ML-KEM ct 1088).
- Seed key: Argon2id(pass 16–256 bytes) -> HKDF-SHA512(salt=full header, info "ATLAS-SIGIL-V2 seed") -> 32B.
  Params bounds m 8192..262144 KiB, t 1..64, p 1..16, m >= 8p; defaults 65536/3/1.
- Recipient key: ephemeral X25519 (reject zero shared) + ML-KEM-768 encaps (reject non-canonical ek) ->
  HKDF-SHA512(salt=full header, IKM=ss_ec||ss_kem, info "ATLAS-SIGIL-V2 recipient") -> 32B.
- Chunks: LE32 ct_len || ct || tag16; ct_len < 1 MiB is final; exact 1 MiB multiples get extra empty final
  record. Nonce = "ATLAS-V2-CHUNK!!" || final || 3x00 || LE32 idx. AAD = header || LE64 idx || final.
  Index cap 0xffffffff. Open requires EOF after last record/trailer.
- Signature trailer (recipient only, flags bit0): "ASG2"||ver1||alg1||pub32||sig64; sig = Ed25519 over
  SHA-512("ATLAS-SIGIL-V2-SIGN" || envelope bytes before trailer). Signed open requires expected signer;
  unsigned + expected signer rejected; signed flag in seed mode rejected.
- Identities: ASK1 secret 2469 bytes (magic+ver+ed_seed32+x_secret32+mlkem_dk2400); ASP1 public 1253 bytes
  (magic+ver+ed_pub32+x_pub32+mlkem_ek1184); keygen random 128 bytes (ed seed, x secret, mlkem d, z).
  keygen writes atomic files, private 0600, refuses "-" and identical --out/--pub paths.
- CLI: keygen/seal/open/sign/verify/hash/bench added; encrypt/decrypt legacy unchanged. open stages plaintext
  in temp/unlinked temp until full verify, preserves existing output on failure. seal rejects --sign-key in
  seed mode and --argon2-* in recipient mode. Detached sig file ASS1 (102 bytes), same domain over message.
- Version 0.4.0; status JSON adds "envelope":"constellation-0x02" while keeping stage "prototype" and
  cipher "sigil-core-v0.1"; plain --status adds envelope line. GUI untouched and still legacy v0.1 only.
- Docs: docs/CRYPTO.md (full spec, provenance, limits, honest not-audited status); SPEC.md v2 overview/CLI;
  README v0.4 rewrite; vector header corrected to 7 total vectors.

## Tests run this turn
- `make clean && make test` -> core, codec, engine, message, sha2 (43), keccak (24), chacha (35),
  blake2b (21), argon2 (22), mlkem (17, 7 official ACVP), curve (97), sigil2 (150), CLI, sigil,
  v2 CLI: ALL PASS (exit 0). GUI skipped by make test because it was not built.
- `make all && ./tests/test_gui.sh ./atlas-sigil-gui` -> GUI builds warning-free, tests pass.
- `./atlas-sigil bench` -> ML-KEM keygen 0.354 ms, encaps 0.372 ms, decaps 0.416 ms; X25519 0.244 ms;
  Ed25519 keygen 0.427 ms, sign 0.902 ms, verify 1.006 ms; XChaCha20-Poly1305 139.9 MiB/s;
  SHA-256 92.7 MiB/s; SHA3-256 34.3 MiB/s; Argon2id default 848.8 ms (65536 KiB, t=3, p=1).
- `./atlas-sigil --status --json` and `--version` checked (0.4.0, envelope field present).

## Decisions so far
- Legacy v0/v0.1 ciphertext and CLI behavior stay working; v2 is additive (format 0x02).
- Every primitive has official/RFC or independently cross-checked vectors; self-generated regression digest
  in test_sigil2 is labelled as such (not an external vector).
- ML-KEM API deterministic (caller supplies d, z, m); Argon2 caller-provided memory (no malloc).
- Signed v2 envelopes require expected signer at open (fail closed); embedded signer key alone is not trusted.
- Subagent M5 completed and was reviewed/wired by main agent; no subagents running now.

## Next exact step
M8: build and run full test suite under ASan+UBSan (e.g. override CFLAGS/LDFLAGS:
`make clean && make test CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -O1" LDFLAGS="-fsanitize=address,undefined"`),
fix any findings; run a randomized round-trip/tamper fuzz loop in /tmp (seal/open random sizes incl chunk
boundaries, random byte flips must fail without output); try `gcc -fanalyzer` or valgrind if installed;
record constant-time review notes in docs (CRYPTO.md or new docs/HARDENING.md); run clean `make clean && make test`
and `make all` + GUI test again; add sanitizer target if useful; update checkpoint and commit M8.
Then M9 in /home/artix/Projects/Bloom-X (separate repo, additive stdlib/sigil.bx + tests, separate commits).
