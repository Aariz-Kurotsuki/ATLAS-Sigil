#!/bin/sh
set -eu

BIN="${1:-./atlas-sigil}"
TMP="${TMPDIR:-/tmp}/atlas-sigil-cli.$$"
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

SEED="$TMP/seed"
printf 'Aa1_.xY9\n' > "$SEED"
BAD_SEED="$TMP/bad-seed"
printf 'short\n' > "$BAD_SEED"
BAD_CHAR_SEED="$TMP/bad-char-seed"
printf 'Aa1_.xY?\n' > "$BAD_CHAR_SEED"
LONG_SEED="$TMP/long-seed"
printf 'Aa1_.xY9Aa1_.xY9Aa1_.xY9Aa1_.xY9X\n' > "$LONG_SEED"

# Basic stdin/stdout round trip.
printf 'hello' > "$TMP/msg"
"$BIN" encrypt --seed-file "$SEED" --in "$TMP/msg" --out "$TMP/ct" ||
    fail "encrypt hello"
[ -s "$TMP/ct" ] || fail "ciphertext is empty"
"$BIN" decrypt --seed-file "$SEED" --in "$TMP/ct" --out "$TMP/out" ||
    fail "decrypt hello"
cmp -s "$TMP/msg" "$TMP/out" || fail "hello round trip mismatch"

# New ciphertext uses envelope format 0x01: pair AP is byte 1, after magic AS.
CT_HEAD="$(cut -c1-6 "$TMP/ct")"
[ "$CT_HEAD" = "PtUFAP" ] || fail "new ciphertext format header: $CT_HEAD"

# Legacy v0 ciphertext (seed Aa1_.xY9, nonce 00..0f, plaintext "hello").
LEGACY_CT='PtUFAAAAAPAeAtA8BNBcBrB6CLCaCpC4DJDYDntAElaXA8EWR4gpSJQrS2X7lug4Cp41S2X7KKZ3wYkh'
printf '%s\n' "$LEGACY_CT" > "$TMP/legacy.ct"
"$BIN" decrypt --seed-file "$SEED" --in "$TMP/legacy.ct" --out "$TMP/legacy.out" ||
    fail "decrypt legacy v0 ciphertext"
[ "$(cat "$TMP/legacy.out")" = "hello" ] || fail "legacy v0 plaintext mismatch"

# Unknown envelope versions fail before producing plaintext.
UNKNOWN_CT='PtUFAeAAAPAeAtA8BNBcBrB6CLCaCpC4DJDYDnORfNzDkSXOnbbVnMYMUy3oZoVSPA1dkwFUAAHQcxxH'
printf '%s\n' "$UNKNOWN_CT" > "$TMP/unknown.ct"
if "$BIN" decrypt --seed-file "$SEED" --in "$TMP/unknown.ct" \
        --out "$TMP/unknown.out" 2>"$TMP/unknown.err"; then
    fail "unknown envelope version accepted"
fi
grep -q "unsupported ciphertext format" "$TMP/unknown.err" ||
    fail "unknown envelope version error message"
[ ! -e "$TMP/unknown.out" ] || fail "unknown envelope version left output"

# Ciphertext is text made only of the 62-character alphabet plus whitespace.
if LC_ALL=C tr -d 'A-Za-z0-9 \n\r\t' < "$TMP/ct" | grep -q .; then
    fail "ciphertext contains characters outside the pair alphabet"
fi

# Stdin/stdout defaults and empty message.
: > "$TMP/empty"
"$BIN" encrypt --seed-file "$SEED" < "$TMP/empty" > "$TMP/empty.ct" ||
    fail "encrypt empty"
"$BIN" decrypt --seed-file "$SEED" < "$TMP/empty.ct" > "$TMP/empty.out" ||
    fail "decrypt empty"
[ ! -s "$TMP/empty.out" ] || fail "empty round trip produced output"

# Multi-block text (100 bytes > 3 blocks) through pipes.
HEAD="$(head -c 100 /dev/zero | tr '\0' 'A')"
printf '%s' "$HEAD" | "$BIN" encrypt --seed-file "$SEED" > "$TMP/big.ct" ||
    fail "encrypt 100 bytes"
"$BIN" decrypt --seed-file "$SEED" < "$TMP/big.ct" > "$TMP/big.out" ||
    fail "decrypt 100 bytes"
[ "$(wc -c < "$TMP/big.out" | tr -d ' ')" -eq 100 ] || fail "100-byte length"
[ "$(cat "$TMP/big.out")" = "$HEAD" ] || fail "100-byte round trip mismatch"

# Random nonce: encrypting the same message twice must differ.
printf 'same message' > "$TMP/same"
"$BIN" encrypt --seed-file "$SEED" --in "$TMP/same" --out "$TMP/same1" || fail "encrypt same 1"
"$BIN" encrypt --seed-file "$SEED" --in "$TMP/same" --out "$TMP/same2" || fail "encrypt same 2"
cmp -s "$TMP/same1" "$TMP/same2" && fail "nonce was reused (identical ciphertexts)"

# Wrong seed must fail and must not create output or modify existing output.
if "$BIN" decrypt --seed-file "$BAD_SEED" --in "$TMP/ct" --out "$TMP/wrong.out" 2>/dev/null; then
    fail "wrong seed accepted"
fi
[ ! -e "$TMP/wrong.out" ] || fail "wrong seed left an output file"

printf 'KEEP' > "$TMP/keep.out"
if "$BIN" decrypt --seed-file "$BAD_SEED" --in "$TMP/ct" --out "$TMP/keep.out" 2>/dev/null; then
    fail "wrong seed accepted (existing output)"
fi
[ "$(cat "$TMP/keep.out")" = "KEEP" ] || fail "failed decrypt overwrote existing output"

# Wrong seed to stdout must emit nothing.
if "$BIN" decrypt --seed-file "$BAD_SEED" --in "$TMP/ct" > "$TMP/wrong.stdout" 2>/dev/null; then
    fail "wrong seed accepted (stdout)"
fi
[ ! -s "$TMP/wrong.stdout" ] || fail "failed decrypt wrote plaintext to stdout"

# Tampered ciphertext: flip one valid character, keeping it in the alphabet.
CT="$(cat "$TMP/ct")"
FIRST="$(printf '%s' "$CT" | cut -c1)"
if [ "$FIRST" = "A" ]; then REPL="B"; else REPL="A"; fi
TAMPERED="${REPL}$(printf '%s' "$CT" | cut -c2-)"
printf '%s' "$TAMPERED" > "$TMP/tampered.ct"
if "$BIN" decrypt --seed-file "$SEED" --in "$TMP/tampered.ct" --out "$TMP/tampered.out" 2>/dev/null; then
    fail "tampered ciphertext accepted"
fi
[ ! -e "$TMP/tampered.out" ] || fail "tampered ciphertext left output"

# Truncated ciphertext must fail.
printf '%s' "$CT" | cut -c1-20 > "$TMP/trunc.ct" || true
if "$BIN" decrypt --seed-file "$SEED" --in "$TMP/trunc.ct" --out "$TMP/trunc.out" 2>/dev/null; then
    fail "truncated ciphertext accepted"
fi
[ ! -e "$TMP/trunc.out" ] || fail "truncated ciphertext left output"

# Invalid characters and invalid pairs must fail cleanly.
printf '!!!!' > "$TMP/badchar.ct"
if "$BIN" decrypt --seed-file "$SEED" --in "$TMP/badchar.ct" --out "$TMP/badchar.out" 2>/dev/null; then
    fail "invalid character accepted"
fi
printf 'ABABABABABABABABABABABABABABABABABABABAB' > "$TMP/badpair.ct"
if "$BIN" decrypt --seed-file "$SEED" --in "$TMP/badpair.ct" --out "$TMP/badpair.out" 2>/dev/null; then
    fail "invalid pair accepted"
fi

# Invalid seeds must fail.
for S in "$BAD_SEED" "$BAD_CHAR_SEED" "$LONG_SEED"; do
    if "$BIN" encrypt --seed-file "$S" --in "$TMP/msg" --out "$TMP/badseed.ct" 2>/dev/null; then
        fail "invalid seed accepted: $S"
    fi
done

# Seed must never be required in argv; unknown options fail.
if "$BIN" encrypt --seed "Aa1_.xY9" --in "$TMP/msg" --out "$TMP/x" 2>/dev/null; then
    fail "seed in argv accepted"
fi
if "$BIN" encrypt --seed-file "$SEED" --bogus --in "$TMP/msg" 2>/dev/null; then
    fail "unknown option accepted"
fi
if "$BIN" encrypt --in "$TMP/msg" --out "$TMP/x" 2>/dev/null; then
    fail "missing --seed-file accepted"
fi

# No temporary files left in the output directory.
if ls "$TMP" | grep -q '\.tmp\.'; then
    fail "temporary output file left behind"
fi

echo "atlas-sigil CLI tests: all passed"
