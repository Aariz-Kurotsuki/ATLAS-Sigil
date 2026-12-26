# ATLAS-Sigil

**ATLAS-Sigil** (`atlas-sigil`) is the ATLAS constellation's from-scratch
cryptography project. It exists to understand and build encryption, decryption
and authentication from first principles — every byte, round, padding rule,
nonce and failure path owned and proven by us, not wrapped around a borrowed
cipher.

> **Stage: foundation.** No cipher is implemented yet. This release contains
> the project build, CLI, ATLAS status contract and test harness. It must not
> be used to protect real secrets.

## Why

Cryptography is one of the highest-risk areas in software: a wrong bit can
silently destroy confidentiality. ATLAS-Sigil is deliberately small, readable
and test-first, and follows the ATLAS standard: fastest without lies, safest
without exceptions, lightest without bloat, unique in design and written from
scratch.

## Build, test, install

```sh
make                 # builds ./atlas-sigil (C99, libc + POSIX only)
make test            # runs tests/test_sigil.sh
make install         # ~/.local/bin/atlas-sigil (PREFIX overridable)
make clean
```

## Usage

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

- [docs/SPEC.md](docs/SPEC.md) — working specification: seed alphabet (84
  characters), byte representation and ciphertext pair format, open decisions.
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
