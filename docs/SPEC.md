# ATLAS-Sigil working specification

**Status:** design in progress. Alphabet and byte representation are decided;
no encryption engine exists yet.

## 1. Roles

| Role | Representation |
| --- | --- |
| Seed (secret) | String of 84 allowed characters |
| Plaintext message | Arbitrary bytes, `0x00`–`0xFF` |
| Ciphertext (transport) | Bytes written as **2 characters per byte** |

The seed is the secret. Plaintext is not restricted to any alphabet. Internally
the algorithm works on real 8-bit bytes; the 2-character form is only the
external clothing of ciphertext bytes.

## 2. Seed alphabet — 84 characters

Exact alphabet, in order:

```text
ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+[]{};:,.
```

| Class | Characters | Count |
| --- | --- | ---: |
| Capital letters | `A–Z` | 26 |
| Small letters | `a–z` | 26 |
| Numbers | `0–9` | 10 |
| Special symbols | `! @ # $ % ^ & * ( ) - _ = + [ ] { } ; : , .` | 22 |
| **Total** | | **84** |

Rules:

- The seed is case-sensitive and may use any mix of the four classes.
- **Prototype seed size (kept low for now):** generated seeds are **8
  characters** (~51 bits); accepted length is **8–32 characters**. This is a
  prototype setting, not a final security claim.
- A low seed is easy to brute-force. It is for learning and testing only and
  must never protect real secrets; a final version will need a longer seed.
- Random seed generation selects uniformly over all 84 characters (rejection
  sampling to avoid modulo bias).
- The seed is secret: never printed in errors, logs, argv or status files.

## 3. Byte and ciphertext representation

Message bytes are arbitrary 8-bit values:

```text
plaintext bytes:  0x00 .. 0xFF   (256 values)
```

Ciphertext bytes are displayed/transferred as **two characters per byte**,
using only three character types (the 62-character alphabet):

```text
ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789
```

| Property | Value |
| --- | --- |
| Byte alphabet | `A–Z`, `a–z`, `0–9` (62 characters) |
| Chars per byte | 2 |
| Possible pairs | 62 × 62 = 3,844 |
| Valid byte codes | 256 |
| Invalid pairs | Rejected fail-closed on decode |

Example shape: `a1 oE f6` (spaces only for readability).

The exact mapping of the 256 byte values onto 256 of the 3,844 pairs is **not
decided yet**.

## 4. Still to decide

- The byte-to-pair encode table and its inverse.
- Seed-to-key derivation (a low seed is stretched to a full internal working
  key, so the engine always works on a fixed-size key).
- Cipher structure, rounds and key schedule.
- Nonce/IV handling and authentication tag.
- File/header format and CLI commands.

## 5. Guardrails

- Implement both encryption and decryption; decryption is the inverse and is
  tested separately through round-trip tests.
- Wrong key, invalid pair, truncation or tampering must fail closed.
- No borrowed cipher library; no unexplained magic.
- At this stage the project is an experiment and must not protect real secrets.
