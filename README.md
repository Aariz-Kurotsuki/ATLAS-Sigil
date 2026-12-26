# ATLAS-Sigil

**ATLAS-Sigil** (`atlas-sigil`) is the ATLAS constellation's from-scratch
cryptography project. It exists to understand and build encryption, decryption
and authentication from first principles — every byte, round, padding rule,
nonce and failure path owned and proven by us, not wrapped around a borrowed
cipher.

> **Stage: v0 prototype (unreviewed).** Encryption, decryption and
> authentication work end-to-end for experiments. The cipher is custom, the
> KDF is fast rather than password-hardened, and the default seed is short.
> **Do not use it to protect real secrets.**

## Why

Cryptography is one of the highest-risk areas in software: a wrong bit can
silently destroy confidentiality. ATLAS-Sigil is deliberately small, readable
and test-first, and follows the ATLAS standard: fastest without lies, safest
without exceptions, lightest without bloat, unique in design and written from
scratch.

## Build, test, install

```sh
make                 # builds ./atlas-sigil (C99, libc + POSIX only)
make test            # core, codec, engine, CLI and status tests
make install         # ~/.local/bin/atlas-sigil (PREFIX overridable)
make clean
```

## Usage

```sh
printf 'Aa1_.xY9\n' > seed.txt
chmod 600 seed.txt

printf 'hello' | atlas-sigil encrypt --seed-file seed.txt > message.sigil
atlas-sigil decrypt --seed-file seed.txt < message.sigil
```

`encrypt` and `decrypt` also accept `--in FILE` and `--out FILE`;
`-` or an omitted option means stdin/stdout. The seed file holds 8–32
characters from the 84-character seed alphabet (one trailing newline is
ignored). The seed is **never** accepted in argv.

Ciphertext is text: every payload byte becomes two characters from
`A–Z a–z 0–9`. Hidden inside the payload are a magic/version header, a fresh
16-byte nonce, the ciphertext and a 16-byte authentication tag. Decryption
verifies the tag before releasing plaintext; wrong seed, tampering, truncation
or invalid pairs fail closed. File outputs are written to a temporary file and
renamed only on success.

```sh
atlas-sigil --version
atlas-sigil --help
atlas-sigil --status [--json]
```

`--status` publishes `status.json` atomically under
`<cache>/atlas-sigil/` and prints it. Cache root resolution follows the
ATLAS family contract: `$ATLAS_CACHE_DIR`, else `$XDG_CACHE_HOME`, else
`~/.cache`. A status write failure never makes the command fail.

## Design

- [docs/SPEC.md](docs/SPEC.md) — locked v0 specification: alphabet, pair
  mapping, Sigil Core v0, seed-to-key derivation, keystream, tag and wire
  envelope.
- [docs/DESIGN.md](docs/DESIGN.md) — charter, crypto rules, threat model and
  milestone roadmap.

## Integration (ATLAS constellation)

- **Publishes:** `<cache>/atlas-sigil/status.json` and `atlas-sigil --status
  [--json]`: `node`, `contract` (1), `version`, `present`,
  `updated`, `stage`, `cipher`.
- **Consumes:** nothing yet; presence of neighbours is always optional.
- **Hook:** `atlas-sigil --status --json` or read
  `<cache>/atlas-sigil/status.json`; no daemon, socket or broker. Missing or
  corrupt file = treat as absent.

## License

GNU General Public License v3.0 only (GPL-3.0-only) — see [LICENSE](LICENSE).
