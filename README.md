# ATLAS-Sigil

**ATLAS-Sigil** is the ATLAS constellation's from-scratch cryptography
project. It exists to understand and build encryption, decryption and
authentication from first principles — every byte, round, padding rule,
nonce and failure path owned and proven by us, not wrapped around a borrowed
cipher.

It ships as two front ends over the same engine:

- **ATLAS-Sigil GUI** (`atlas-sigil-gui`) — a native GTK3 desktop app for
  everyday encryption and decryption without commands.
- **ATLAS-Sigil CLI** (`atlas-sigil`) — a small C99 command-line tool for
  scripts, pipes and files.

> **Stage: v0.1 prototype (unreviewed).** Encryption, decryption and
> authentication work end-to-end for experiments. New messages use the
> seed-driven v0.1 key recipe; legacy v0 ciphertext still decrypts. The cipher
> is custom, the KDF is fast rather than password-hardened, and shorter seeds
> are still accepted for compatibility. **Random generates a full 32-character
> seed.** **Do not use it to protect real secrets.**

## Why

Cryptography is one of the highest-risk areas in software: a wrong bit can
silently destroy confidentiality. ATLAS-Sigil is deliberately small, readable
and test-first, and follows the ATLAS standard: fastest without lies, safest
without exceptions, lightest without bloat, unique in design and written from
scratch. The engine and CLI need only C99, libc and POSIX; the optional desktop
front end uses the native GTK3 already present on the ATLAS desktop — no
Electron, WebEngine or bundled runtime.

## Build, test, install

```sh
make                 # builds ./atlas-sigil and, when GTK3 dev files exist, ./atlas-sigil-gui
make gui             # build only the GTK3 desktop app (clear error if GTK3 is missing)
make test            # core, codec, engine, message, CLI, status and GUI argument tests
make install         # ~/.local/bin + desktop entry + icon (PREFIX overridable)
make clean
```

If GTK3 development files are not installed, `make` still builds the CLI and
`make install` skips the GUI; `make gui` reports the missing dependency.

## Desktop app

```sh
./atlas-sigil-gui    # or launch "ATLAS-Sigil" from the menu after make install
```

- **Seed card:** type or paste 8–32 characters from the 84-character seed
  alphabet, or press **Random** for a fresh 32-character seed. The seed is
  hidden by default; **Show** reveals it and **Copy** copies it. The seed is
  kept in process memory and is never placed in argv, logs or status files.
- **Encrypt tab:** enter plaintext, press **Encrypt** (or `Ctrl+Enter`), then
  **Copy ciphertext** or **Send to Decrypt**. Every encryption uses a fresh
  random nonce, so encrypting the same message twice gives different text.
- **Decrypt tab:** paste ciphertext (line breaks and spaces are ignored), press
  **Decrypt** (or `Ctrl+Enter`). A wrong seed, changed character or truncated
  text fails closed with no plaintext shown.
- **Binary plaintext:** when decrypted bytes are not valid UTF-8 text, the GUI
  shows a hex view and the copy button becomes **Copy hex**. The CLI can
  encrypt arbitrary binary input; the GUI decrypts and displays it.
- **Prototype warning:** the GUI repeats that this is a custom v0.1 cipher with
  a fast KDF and unaudited design and must not be used for real secrets.

The GUI calls the project's in-memory message API directly; it does **not**
shell out to the CLI. GUI and CLI share the same wire format, so messages
encrypted in one can be decrypted by the other. `make install` writes the
launcher with the absolute installed binary path, so Rofi/other launchers still
find it when the compositor's `PATH` does not include `~/.local/bin`.

```sh
atlas-sigil-gui --version
atlas-sigil-gui --help
```

## CLI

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
16-byte nonce, the ciphertext and a 16-byte authentication tag. New messages
use envelope format `0x01` and the v0.1 seed-driven key recipe; decryption
also accepts legacy `0x00` v0 messages and picks the matching key derivation
from the header. Unknown versions fail closed. Decryption verifies the tag
before releasing plaintext; wrong seed, tampering, truncation or invalid pairs
fail closed. File outputs are written to a temporary file and renamed only on
success.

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

- [docs/SPEC.md](docs/SPEC.md) — v0.1 working specification: alphabet, pair
  mapping, Sigil Core v0, the v0.1 seed-driven key recipe, legacy v0 key
  derivation, keystream, tag, wire envelope, CLI and desktop GUI behaviour.
- [docs/DESIGN.md](docs/DESIGN.md) — charter, crypto rules, threat model and
  milestone roadmap.

## Integration (ATLAS constellation)

- **Publishes:** `<cache>/atlas-sigil/status.json` and `atlas-sigil --status
  [--json]`: `node`, `contract` (1), `version`, `present`,
  `updated`, `stage`, `cipher` (`sigil-core-v0.1`).
- **Consumes:** nothing yet; presence of neighbours is always optional.
- **Hook:** `atlas-sigil --status --json` or read
  `<cache>/atlas-sigil/status.json`; no daemon, socket or broker. Missing or
  corrupt file = treat as absent.

## License

GNU General Public License v3.0 only (GPL-3.0-only) — see [LICENSE](LICENSE).
