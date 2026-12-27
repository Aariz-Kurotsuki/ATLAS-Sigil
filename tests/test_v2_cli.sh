#!/bin/sh
set -eu
LC_ALL=C
export LC_ALL

BIN="${1:-./atlas-sigil}"
TMP="${TMPDIR:-/tmp}/atlas-sigil-v2-cli.$$"
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

PASS="$TMP/pass"
printf 'correct-horse-battery-staple-2026\n' > "$PASS"
WRONG="$TMP/wrong-pass"
printf 'incorrect-horse-battery-staple-2026\n' > "$WRONG"
SHORT="$TMP/short-pass"
printf 'too-short\n' > "$SHORT"

: > "$TMP/empty"
printf 'hello v2 constellation' > "$TMP/msg"
printf 'different message' > "$TMP/other"

# ---- header helpers ----
hdr6() { od -An -tx1 -N6 "$1" | tr -d ' \n'; }
hdr5() { od -An -tx1 -N5 "$1" | tr -d ' \n'; }
fsize() { wc -c < "$1" | tr -d ' '; }
flip_byte() {
    b="$(od -An -tu1 -j "$2" -N1 "$1" | tr -d ' ')"
    oct="$(printf '%03o' $((b ^ 1)))"
    printf "\\$oct" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}

# ---- keygen ----
"$BIN" keygen --out "$TMP/alice.key" --pub "$TMP/alice.pub" >/dev/null ||
    fail "keygen alice"
"$BIN" keygen --out "$TMP/bob.key" --pub "$TMP/bob.pub" >/dev/null ||
    fail "keygen bob"
"$BIN" keygen --out "$TMP/signer.key" --pub "$TMP/signer.pub" >/dev/null ||
    fail "keygen signer"
# keygen must refuse to overwrite existing key files unless --force is given.
cp "$TMP/alice.key" "$TMP/alice.key.before"
cp "$TMP/alice.pub" "$TMP/alice.pub.before"
if "$BIN" keygen --out "$TMP/alice.key" --pub "$TMP/alice.pub" >/dev/null 2>&1; then
    fail "keygen overwrote existing key files without --force"
fi
cmp -s "$TMP/alice.key" "$TMP/alice.key.before" || fail "refused keygen modified existing private key"
cmp -s "$TMP/alice.pub" "$TMP/alice.pub.before" || fail "refused keygen modified existing public key"
printf 'keep me' > "$TMP/existing.pub"
if "$BIN" keygen --out "$TMP/newpair.key" --pub "$TMP/existing.pub" >/dev/null 2>&1; then
    fail "keygen overwrote existing --pub without --force"
fi
[ "$(cat "$TMP/existing.pub")" = "keep me" ] || fail "refused keygen modified existing pub"
[ ! -e "$TMP/newpair.key" ] || fail "refused keygen left partial key file"
"$BIN" keygen --out "$TMP/force.key" --pub "$TMP/force.pub" >/dev/null ||
    fail "keygen force setup"
"$BIN" keygen --out "$TMP/force.key" --pub "$TMP/force.pub" --force >/dev/null ||
    fail "keygen --force refused to replace existing keys"
[ "$(hdr5 "$TMP/force.key")" = "41534b3202" ] || fail "keygen --force private key invalid"
[ "$(fsize "$TMP/alice.key")" = 2501 ] || fail "private key size"
[ "$(fsize "$TMP/alice.pub")" = 3205 ] || fail "public key size"
[ "$(hdr5 "$TMP/alice.key")" = "41534b3202" ] || fail "private key magic/version: $(hdr5 "$TMP/alice.key")"
[ "$(hdr5 "$TMP/alice.pub")" = "4153503202" ] || fail "public key magic/version: $(hdr5 "$TMP/alice.pub")"
[ "$(stat -c %a "$TMP/alice.key")" = 600 ] || fail "private key mode is not 0600"
[ ! -e "$TMP/same" ] || fail "unexpected file"
if "$BIN" keygen --out "$TMP/same" --pub "$TMP/same" >/dev/null 2>&1; then
    fail "keygen accepted identical --out/--pub"
fi
[ ! -e "$TMP/same" ] || fail "keygen left output after identical paths"
if "$BIN" keygen --out - --pub "$TMP/x.pub" >/dev/null 2>&1; then
    fail "keygen wrote private key to stdout"
fi
[ ! -e "$TMP/x.pub" ] || fail "keygen left public key after rejected stdout"
if "$BIN" keygen --out "$TMP/x.key" --pub "$TMP/x.pub" extra >/dev/null 2>&1; then
    fail "keygen accepted unknown option"
fi

# ---- encrypted private keys (ASKE) ----
KEYPASS="$TMP/keypass"
printf 'key-protection-passphrase-2026\n' > "$KEYPASS"
KEYWRONG="$TMP/keywrong"
printf 'wrong-key-protection-passphrase-2026\n' > "$KEYWRONG"
"$BIN" keygen --out "$TMP/enc.key" --pub "$TMP/enc.pub" \
    --passphrase-file "$KEYPASS" --argon2-mem 8192 --argon2-time 1 \
    --argon2-lanes 1 >/dev/null || fail "keygen encrypted key"
[ "$(fsize "$TMP/enc.key")" = 2574 ] || fail "encrypted key size: $(fsize "$TMP/enc.key")"
[ "$(hdr5 "$TMP/enc.key")" = "41534b4501" ] ||
    fail "encrypted key magic/version: $(hdr5 "$TMP/enc.key")"
[ "$(stat -c %a "$TMP/enc.key")" = 600 ] || fail "encrypted key mode is not 0600"
[ "$(fsize "$TMP/enc.pub")" = 3205 ] || fail "encrypted key public size"

# Argon2 tunings require --passphrase-file and are validated before writing.
if "$BIN" keygen --out "$TMP/na.key" --pub "$TMP/na.pub" --argon2-mem 8192 >/dev/null 2>&1; then
    fail "keygen accepted --argon2-* without --passphrase-file"
fi
[ ! -e "$TMP/na.key" ] && [ ! -e "$TMP/na.pub" ] || fail "keygen left files after rejected argon option"
if "$BIN" keygen --out "$TMP/nb.key" --pub "$TMP/nb.pub" --passphrase-file "$KEYPASS" \
        --argon2-mem 4096 >/dev/null 2>&1; then
    fail "keygen accepted out-of-range Argon2 memory"
fi
[ ! -e "$TMP/nb.key" ] && [ ! -e "$TMP/nb.pub" ] || fail "keygen left files after invalid argon params"

# Detached signing with an encrypted key.
"$BIN" sign --key "$TMP/enc.key" --key-passphrase-file "$KEYPASS" \
    --in "$TMP/msg" --out "$TMP/enc.sig" || fail "sign with encrypted key"
[ "$(fsize "$TMP/enc.sig")" = 5363 ] || fail "encrypted-key signature size"
out="$("$BIN" verify --pub "$TMP/enc.pub" --sig "$TMP/enc.sig" --in "$TMP/msg")" ||
    fail "verify signature from encrypted key"
[ "$out" = "signature valid" ] || fail "encrypted-key verify output: $out"

if "$BIN" sign --key "$TMP/enc.key" --in "$TMP/msg" --out "$TMP/enc-missing.sig" \
        2>"$TMP/enc-missing.err"; then
    fail "encrypted key used without passphrase"
fi
[ ! -e "$TMP/enc-missing.sig" ] || fail "missing key passphrase left output"
grep -q 'key-passphrase-file' "$TMP/enc-missing.err" ||
    fail "missing key passphrase error did not mention --key-passphrase-file"
if "$BIN" sign --key "$TMP/enc.key" --key-passphrase-file "$KEYWRONG" \
        --in "$TMP/msg" --out "$TMP/enc-wrong.sig" 2>/dev/null; then
    fail "encrypted key unlocked with wrong passphrase"
fi
[ ! -e "$TMP/enc-wrong.sig" ] || fail "wrong key passphrase left output"
if "$BIN" sign --key "$TMP/signer.key" --key-passphrase-file "$KEYPASS" \
        --in "$TMP/msg" --out "$TMP/plain-with-pass.sig" 2>/dev/null; then
    fail "plaintext key accepted --key-passphrase-file"
fi
[ ! -e "$TMP/plain-with-pass.sig" ] || fail "rejected plaintext key option left output"
cp "$TMP/enc.key" "$TMP/enc.tampered.key"
flip_byte "$TMP/enc.tampered.key" 80
if "$BIN" sign --key "$TMP/enc.tampered.key" --key-passphrase-file "$KEYPASS" \
        --in "$TMP/msg" --out "$TMP/enc-tampered.sig" 2>/dev/null; then
    fail "tampered encrypted key accepted"
fi
[ ! -e "$TMP/enc-tampered.sig" ] || fail "tampered encrypted key left output"

# Signed envelope with an encrypted signing key.
"$BIN" seal --pub "$TMP/alice.pub" --sign-key "$TMP/enc.key" \
    --key-passphrase-file "$KEYPASS" --in "$TMP/msg" --out "$TMP/encsigned.ct" ||
    fail "seal signed by encrypted key"
"$BIN" open --key "$TMP/alice.key" --pub "$TMP/enc.pub" \
    --in "$TMP/encsigned.ct" --out "$TMP/encsigned.pt" ||
    fail "open envelope signed by encrypted key"
cmp -s "$TMP/msg" "$TMP/encsigned.pt" || fail "encrypted signing key roundtrip"

# Recipient private key encrypted at rest.
"$BIN" keygen --out "$TMP/encalice.key" --pub "$TMP/encalice.pub" \
    --passphrase-file "$KEYPASS" --argon2-mem 8192 --argon2-time 1 >/dev/null ||
    fail "keygen encrypted recipient key"
[ "$(fsize "$TMP/encalice.key")" = 2574 ] || fail "encrypted recipient key size"
"$BIN" seal --pub "$TMP/encalice.pub" --in "$TMP/msg" --out "$TMP/encalice.ct" ||
    fail "seal to encrypted-key recipient"
"$BIN" open --key "$TMP/encalice.key" --key-passphrase-file "$KEYPASS" \
    --in "$TMP/encalice.ct" --out "$TMP/encalice.pt" ||
    fail "open with encrypted recipient key"
cmp -s "$TMP/msg" "$TMP/encalice.pt" || fail "encrypted recipient key roundtrip"
if "$BIN" open --key "$TMP/encalice.key" --in "$TMP/encalice.ct" \
        --out "$TMP/encalice-missing.pt" 2>/dev/null; then
    fail "encrypted recipient key opened without passphrase"
fi
[ ! -e "$TMP/encalice-missing.pt" ] || fail "missing recipient passphrase left output"
if "$BIN" open --key "$TMP/encalice.key" --key-passphrase-file "$KEYWRONG" \
        --in "$TMP/encalice.ct" --out "$TMP/encalice-wrong.pt" 2>/dev/null; then
    fail "encrypted recipient key opened with wrong passphrase"
fi
[ ! -e "$TMP/encalice-wrong.pt" ] || fail "wrong recipient passphrase left output"

# ---- keywrap: encrypt an existing v2 key / rekey an encrypted key ----
KEYPASS2="$TMP/keypass2"
printf 'new-key-protection-passphrase-2026\n' > "$KEYPASS2"
KEYPASS2_COPY="$TMP/keypass2.copy"
cp "$KEYPASS2" "$KEYPASS2_COPY"
KEYPASS_COPY="$TMP/keypass.copy"
cp "$KEYPASS" "$KEYPASS_COPY"

# Wrap a plaintext v2 private key.
"$BIN" keywrap --key "$TMP/signer.key" --passphrase-file "$KEYPASS2" \
    --out "$TMP/signer.wrapped.key" --argon2-mem 8192 --argon2-time 1 \
    --argon2-lanes 1 >/dev/null || fail "keywrap plaintext key"
[ "$(fsize "$TMP/signer.wrapped.key")" = 2574 ] || fail "wrapped key size"
[ "$(hdr5 "$TMP/signer.wrapped.key")" = "41534b4501" ] ||
    fail "wrapped key magic/version: $(hdr5 "$TMP/signer.wrapped.key")"
[ "$(stat -c %a "$TMP/signer.wrapped.key")" = 600 ] || fail "wrapped key mode is not 0600"
if dd if="$TMP/signer.wrapped.key" bs=1 skip=57 count=2501 2>/dev/null | cmp -s - "$TMP/signer.key"; then
    fail "wrapped key contains plaintext ASK2 bytes"
fi
"$BIN" sign --key "$TMP/signer.wrapped.key" --key-passphrase-file "$KEYPASS2" \
    --in "$TMP/msg" --out "$TMP/wrapped.sig" || fail "sign with wrapped key"
out="$("$BIN" verify --pub "$TMP/signer.pub" --sig "$TMP/wrapped.sig" --in "$TMP/msg")" ||
    fail "verify signature from wrapped key"
[ "$out" = "signature valid" ] || fail "wrapped-key verify output: $out"

# Encrypted input without its old passphrase is refused, leaving no output.
if "$BIN" keywrap --key "$TMP/signer.wrapped.key" --passphrase-file "$KEYPASS2" \
        --out "$TMP/rewrap-missing.key" 2>/dev/null; then
    fail "encrypted key wrapped without old passphrase"
fi
[ ! -e "$TMP/rewrap-missing.key" ] || fail "missing old passphrase left output"
if "$BIN" keywrap --key "$TMP/signer.wrapped.key" --key-passphrase-file "$KEYWRONG" \
        --passphrase-file "$KEYPASS2" --out "$TMP/rewrap-wrong.key" 2>/dev/null; then
    fail "encrypted key rekeyed with wrong old passphrase"
fi
[ ! -e "$TMP/rewrap-wrong.key" ] || fail "wrong old passphrase left output"

# Rekey an encrypted key to a new passphrase and fresh Argon2id parameters.
"$BIN" keywrap --key "$TMP/signer.wrapped.key" --key-passphrase-file "$KEYPASS2" \
    --passphrase-file "$KEYPASS" --out "$TMP/signer.rekeyed.key" \
    --argon2-mem 8192 --argon2-time 1 --argon2-lanes 1 >/dev/null ||
    fail "keywrap rekey"
[ "$(fsize "$TMP/signer.rekeyed.key")" = 2574 ] || fail "rekeyed key size"
[ "$(hdr5 "$TMP/signer.rekeyed.key")" = "41534b4501" ] || fail "rekeyed key magic/version"
if "$BIN" sign --key "$TMP/signer.rekeyed.key" --key-passphrase-file "$KEYPASS2" \
        --in "$TMP/msg" --out "$TMP/rekey-old.sig" 2>/dev/null; then
    fail "rekeyed key still opens with old passphrase"
fi
[ ! -e "$TMP/rekey-old.sig" ] || fail "old passphrase after rekey left output"
"$BIN" sign --key "$TMP/signer.rekeyed.key" --key-passphrase-file "$KEYPASS" \
    --in "$TMP/msg" --out "$TMP/rekey-new.sig" || fail "sign with rekeyed key"
"$BIN" verify --pub "$TMP/signer.pub" --sig "$TMP/rekey-new.sig" --in "$TMP/msg" >/dev/null ||
    fail "verify signature from rekeyed key"

# In-place rekey (--key and --out are the same path).
cp "$TMP/signer.rekeyed.key" "$TMP/inplace.key"
"$BIN" keywrap --key "$TMP/inplace.key" --out "$TMP/inplace.key" \
    --key-passphrase-file "$KEYPASS" --passphrase-file "$KEYPASS2" \
    --argon2-mem 8192 --argon2-time 1 --argon2-lanes 1 >/dev/null ||
    fail "in-place keywrap"
[ "$(fsize "$TMP/inplace.key")" = 2574 ] || fail "in-place key size"
[ "$(stat -c %a "$TMP/inplace.key")" = 600 ] || fail "in-place key mode is not 0600"
"$BIN" sign --key "$TMP/inplace.key" --key-passphrase-file "$KEYPASS2" \
    --in "$TMP/msg" --out "$TMP/inplace.sig" || fail "sign with in-place rekeyed key"
"$BIN" verify --pub "$TMP/signer.pub" --sig "$TMP/inplace.sig" --in "$TMP/msg" >/dev/null ||
    fail "verify signature from in-place rekeyed key"

# Legacy ASK1 keys cannot be wrapped and no output is created.
head -c 2469 "$TMP/signer.key" > "$TMP/kw-legacy.key"
printf '1\001' | dd of="$TMP/kw-legacy.key" bs=1 seek=3 conv=notrunc 2>/dev/null
[ "$(hdr5 "$TMP/kw-legacy.key")" = "41534b3101" ] || fail "legacy key for keywrap"
if "$BIN" keywrap --key "$TMP/kw-legacy.key" --passphrase-file "$KEYPASS" \
        --out "$TMP/kw-legacy.out" --argon2-mem 8192 --argon2-time 1 2>/dev/null; then
    fail "legacy ASK1 key wrapped"
fi
[ ! -e "$TMP/kw-legacy.out" ] || fail "legacy keywrap left output"

# Rejected invocations leave no output and do not touch passphrase files.
if "$BIN" keywrap --key "$TMP/signer.key" --passphrase-file "$KEYPASS" \
        --out - --argon2-mem 8192 --argon2-time 1 >/dev/null 2>&1; then
    fail "keywrap wrote to stdout"
fi
if "$BIN" keywrap --key "$TMP/signer.key" --passphrase-file "$KEYPASS" \
        --out "$KEYPASS" --argon2-mem 8192 --argon2-time 1 2>/dev/null; then
    fail "keywrap --out overwrote --passphrase-file"
fi
cmp -s "$KEYPASS" "$KEYPASS_COPY" || fail "keywrap modified --passphrase-file"
if "$BIN" keywrap --key "$TMP/signer.wrapped.key" --key-passphrase-file "$KEYPASS2" \
        --passphrase-file "$KEYPASS" --out "$KEYPASS2" \
        --argon2-mem 8192 --argon2-time 1 2>/dev/null; then
    fail "keywrap --out overwrote --key-passphrase-file"
fi
cmp -s "$KEYPASS2" "$KEYPASS2_COPY" || fail "keywrap modified a passphrase file"
if "$BIN" keywrap --key "$TMP/signer.key" --passphrase-file "$KEYPASS" \
        --out "$TMP/kw-bad-params.key" --argon2-mem 4096 2>/dev/null; then
    fail "keywrap accepted out-of-range Argon2 memory"
fi
[ ! -e "$TMP/kw-bad-params.key" ] || fail "keywrap left output after bad params"
if "$BIN" keywrap --key "$TMP/signer.key" --passphrase-file "$TMP/short-pass" \
        --out "$TMP/kw-short-pass.key" --argon2-mem 8192 --argon2-time 1 2>/dev/null; then
    fail "keywrap accepted short passphrase"
fi
[ ! -e "$TMP/kw-short-pass.key" ] || fail "keywrap left output after short passphrase"

# keygen must not overwrite a passphrase file with its outputs.
cp "$KEYPASS2" "$TMP/kg-pass"
if "$BIN" keygen --out "$TMP/kg-pass" --pub "$TMP/kg-pub" \
        --passphrase-file "$TMP/kg-pass" --argon2-mem 8192 --argon2-time 1 2>/dev/null; then
    fail "keygen --out overwrote its passphrase file"
fi
cmp -s "$TMP/kg-pass" "$KEYPASS2" || fail "keygen modified passphrase file via --out"
if "$BIN" keygen --out "$TMP/kg-key" --pub "$TMP/kg-pass" \
        --passphrase-file "$TMP/kg-pass" --argon2-mem 8192 --argon2-time 1 2>/dev/null; then
    fail "keygen --pub overwrote its passphrase file"
fi
cmp -s "$TMP/kg-pass" "$KEYPASS2" || fail "keygen modified passphrase file via --pub"
[ ! -e "$TMP/kg-key" ] || fail "keygen left private key after rejected overwrite"

# ---- multi-recipient envelopes (mode 3) ----
"$BIN" keygen --out "$TMP/carol.key" --pub "$TMP/carol.pub" >/dev/null ||
    fail "keygen carol"
MSGLEN="$(fsize "$TMP/msg")"
"$BIN" seal --pub "$TMP/alice.pub" --pub "$TMP/bob.pub" --in "$TMP/msg" \
    --out "$TMP/multi.ct" || fail "seal multi-recipient"
[ "$(hdr6 "$TMP/multi.ct")" = "415302010300" ] ||
    fail "multi header: $(hdr6 "$TMP/multi.ct")"
[ "$(od -An -tu1 -j14 -N1 "$TMP/multi.ct" | tr -d ' ')" = 2 ] ||
    fail "multi recipient count field"
[ "$(fsize "$TMP/multi.ct")" = "$((18 + 2 * 1168 + 4 + MSGLEN + 16))" ] ||
    fail "multi envelope size: $(fsize "$TMP/multi.ct")"
"$BIN" open --key "$TMP/alice.key" --in "$TMP/multi.ct" --out "$TMP/multi-alice.pt" ||
    fail "open multi as alice"
cmp -s "$TMP/msg" "$TMP/multi-alice.pt" || fail "multi alice roundtrip"
"$BIN" open --key "$TMP/bob.key" --in "$TMP/multi.ct" --out "$TMP/multi-bob.pt" ||
    fail "open multi as bob"
cmp -s "$TMP/msg" "$TMP/multi-bob.pt" || fail "multi bob roundtrip"
if "$BIN" open --key "$TMP/carol.key" --in "$TMP/multi.ct" \
        --out "$TMP/multi-carol.pt" 2>/dev/null; then
    fail "multi envelope opened by non-recipient"
fi
[ ! -e "$TMP/multi-carol.pt" ] || fail "non-recipient open left output"
if "$BIN" open --key "$TMP/alice.key" --pub "$TMP/signer.pub" --in "$TMP/multi.ct" \
        --out "$TMP/multi-expected.pt" 2>/dev/null; then
    fail "unsigned multi envelope accepted expected signer"
fi
[ ! -e "$TMP/multi-expected.pt" ] || fail "unsigned multi expected-signer left output"

# Three recipients, including an encrypted private key.
"$BIN" seal --pub "$TMP/alice.pub" --pub "$TMP/encalice.pub" --pub "$TMP/carol.pub" \
    --in "$TMP/msg" --out "$TMP/multi3.ct" || fail "seal 3-recipient"
[ "$(od -An -tu1 -j14 -N1 "$TMP/multi3.ct" | tr -d ' ')" = 3 ] ||
    fail "3-recipient count field"
"$BIN" open --key "$TMP/carol.key" --in "$TMP/multi3.ct" --out "$TMP/multi3-carol.pt" ||
    fail "open 3-recipient as carol"
cmp -s "$TMP/msg" "$TMP/multi3-carol.pt" || fail "multi3 carol roundtrip"
"$BIN" open --key "$TMP/encalice.key" --key-passphrase-file "$KEYPASS" \
    --in "$TMP/multi3.ct" --out "$TMP/multi3-enc.pt" ||
    fail "open 3-recipient with encrypted key"
cmp -s "$TMP/msg" "$TMP/multi3-enc.pt" || fail "multi3 encrypted-key roundtrip"

# Signed multi-recipient envelope with a hybrid signer.
"$BIN" seal --pub "$TMP/alice.pub" --pub "$TMP/bob.pub" \
    --sign-key "$TMP/signer.key" --in "$TMP/msg" --out "$TMP/multi-signed.ct" ||
    fail "seal signed multi-recipient"
[ "$(hdr6 "$TMP/multi-signed.ct")" = "415302010301" ] ||
    fail "signed multi header: $(hdr6 "$TMP/multi-signed.ct")"
[ "$(fsize "$TMP/multi-signed.ct")" = "$((18 + 2 * 1168 + 4 + MSGLEN + 16 + 5363))" ] ||
    fail "signed multi envelope size: $(fsize "$TMP/multi-signed.ct")"
"$BIN" open --key "$TMP/bob.key" --pub "$TMP/signer.pub" \
    --in "$TMP/multi-signed.ct" --out "$TMP/multi-signed.pt" ||
    fail "open signed multi as bob"
cmp -s "$TMP/msg" "$TMP/multi-signed.pt" || fail "signed multi roundtrip"
if "$BIN" open --key "$TMP/alice.key" --in "$TMP/multi-signed.ct" \
        --out "$TMP/multi-nosigcheck.pt" 2>/dev/null; then
    fail "signed multi opened without expected signer"
fi
[ ! -e "$TMP/multi-nosigcheck.pt" ] || fail "signed multi missing signer left output"
if "$BIN" open --key "$TMP/alice.key" --pub "$TMP/enc.pub" \
        --in "$TMP/multi-signed.ct" --out "$TMP/multi-wrongsigner.pt" 2>/dev/null; then
    fail "signed multi accepted wrong signer"
fi
[ ! -e "$TMP/multi-wrongsigner.pt" ] || fail "signed multi wrong signer left output"

# Encrypted signer and encrypted recipients together in a signed multi envelope.
"$BIN" seal --pub "$TMP/encalice.pub" --pub "$TMP/carol.pub" \
    --sign-key "$TMP/enc.key" --key-passphrase-file "$KEYPASS" \
    --in "$TMP/msg" --out "$TMP/multi-encsigned.ct" ||
    fail "seal signed multi with encrypted signer and recipient"
[ "$(hdr6 "$TMP/multi-encsigned.ct")" = "415302010301" ] ||
    fail "encrypted signed multi header"
MULTI_ENC_SIZE="$(fsize "$TMP/multi-encsigned.ct")"
[ "$MULTI_ENC_SIZE" = "$((18 + 2 * 1168 + 4 + MSGLEN + 16 + 5363))" ] ||
    fail "encrypted signed multi size: $MULTI_ENC_SIZE"
"$BIN" open --key "$TMP/encalice.key" --key-passphrase-file "$KEYPASS" \
    --pub "$TMP/enc.pub" --in "$TMP/multi-encsigned.ct" \
    --out "$TMP/multi-encsigned-alice.pt" ||
    fail "open encrypted signed multi as encrypted recipient"
cmp -s "$TMP/msg" "$TMP/multi-encsigned-alice.pt" ||
    fail "encrypted signed multi alice roundtrip"
"$BIN" open --key "$TMP/carol.key" --pub "$TMP/enc.pub" \
    --in "$TMP/multi-encsigned.ct" --out "$TMP/multi-encsigned-carol.pt" ||
    fail "open encrypted signed multi as plaintext recipient"
cmp -s "$TMP/msg" "$TMP/multi-encsigned-carol.pt" ||
    fail "encrypted signed multi carol roundtrip"
if "$BIN" open --key "$TMP/encalice.key" --key-passphrase-file "$KEYWRONG" \
        --pub "$TMP/enc.pub" --in "$TMP/multi-encsigned.ct" \
        --out "$TMP/multi-encsigned-wrong.pt" 2>/dev/null; then
    fail "signed multi opened with wrong recipient-key passphrase"
fi
[ ! -e "$TMP/multi-encsigned-wrong.pt" ] ||
    fail "wrong recipient-key passphrase left output"
if "$BIN" open --key "$TMP/encalice.key" --pub "$TMP/enc.pub" \
        --in "$TMP/multi-encsigned.ct" --out "$TMP/multi-encsigned-nopass.pt" 2>/dev/null; then
    fail "signed multi opened with encrypted key without passphrase"
fi
[ ! -e "$TMP/multi-encsigned-nopass.pt" ] ||
    fail "encrypted key without passphrase left output"
if "$BIN" open --key "$TMP/carol.key" --pub "$TMP/signer.pub" \
        --in "$TMP/multi-encsigned.ct" --out "$TMP/multi-encsigned-badsigner.pt" 2>/dev/null; then
    fail "encrypted signed multi accepted wrong signer identity"
fi
[ ! -e "$TMP/multi-encsigned-badsigner.pt" ] ||
    fail "encrypted signed multi wrong signer left output"

# A keywrap-derived key (converted from plaintext) as a multi-recipient slot.
"$BIN" keygen --out "$TMP/dave.key" --pub "$TMP/dave.pub" >/dev/null ||
    fail "keygen dave"
"$BIN" keywrap --key "$TMP/dave.key" --passphrase-file "$KEYPASS2" \
    --out "$TMP/dave.wrapped.key" --argon2-mem 8192 --argon2-time 1 \
    --argon2-lanes 1 || fail "keywrap dave key"
"$BIN" seal --pub "$TMP/dave.pub" --pub "$TMP/carol.pub" \
    --in "$TMP/msg" --out "$TMP/multi-kw.ct" ||
    fail "seal multi with keywrapped recipient"
"$BIN" open --key "$TMP/dave.wrapped.key" --key-passphrase-file "$KEYPASS2" \
    --in "$TMP/multi-kw.ct" --out "$TMP/multi-kw-dave.pt" ||
    fail "open multi with keywrapped recipient key"
cmp -s "$TMP/msg" "$TMP/multi-kw-dave.pt" ||
    fail "multi keywrapped recipient roundtrip"
if "$BIN" open --key "$TMP/dave.wrapped.key" \
        --in "$TMP/multi-kw.ct" --out "$TMP/multi-kw-nopass.pt" 2>/dev/null; then
    fail "keywrapped multi recipient opened without passphrase"
fi
[ ! -e "$TMP/multi-kw-nopass.pt" ] ||
    fail "keywrapped recipient without passphrase left output"
"$BIN" open --key "$TMP/carol.key" --in "$TMP/multi-kw.ct" \
    --out "$TMP/multi-kw-carol.pt" || fail "open multi keywrap envelope as carol"
cmp -s "$TMP/msg" "$TMP/multi-kw-carol.pt" ||
    fail "multi keywrap carol roundtrip"

# Recipient limit and malformed argument handling.
if "$BIN" seal --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" \
        --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" \
        --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" \
        --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" \
        --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" \
        --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" \
        --in "$TMP/msg" --out "$TMP/too-many.ct" >/dev/null 2>&1; then
    fail "seal accepted 17 recipients"
fi
[ ! -e "$TMP/too-many.ct" ] || fail "too many recipients left output"

# Maximum recipient count (16) is accepted and a late slot still opens.
"$BIN" seal --pub "$TMP/alice.pub" --pub "$TMP/bob.pub" \
    --pub "$TMP/carol.pub" --pub "$TMP/alice.pub" \
    --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" \
    --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" \
    --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" \
    --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" \
    --pub "$TMP/alice.pub" --pub "$TMP/alice.pub" \
    --pub "$TMP/alice.pub" --pub "$TMP/bob.pub" \
    --in "$TMP/msg" --out "$TMP/multi16.ct" || fail "seal 16 recipients"
[ "$(od -An -tu1 -j14 -N1 "$TMP/multi16.ct" | tr -d ' ')" = 16 ] ||
    fail "16-recipient count field"
[ "$(fsize "$TMP/multi16.ct")" = "$((18 + 16 * 1168 + 4 + MSGLEN + 16))" ] ||
    fail "16-recipient envelope size: $(fsize "$TMP/multi16.ct")"
"$BIN" open --key "$TMP/bob.key" --in "$TMP/multi16.ct" --out "$TMP/multi16.pt" ||
    fail "open 16-recipient as bob"
cmp -s "$TMP/msg" "$TMP/multi16.pt" || fail "16-recipient roundtrip"
if "$BIN" open --key "$TMP/signer.key" --in "$TMP/multi16.ct" \
        --out "$TMP/multi16-non.pt" 2>/dev/null; then
    fail "16-recipient envelope opened by non-recipient"
fi
[ ! -e "$TMP/multi16-non.pt" ] || fail "16-recipient non-recipient left output"

# Truncated multi headers and tampered recipient counts fail closed.
head -c 100 "$TMP/multi.ct" > "$TMP/multi-short.ct"
if "$BIN" open --key "$TMP/alice.key" --in "$TMP/multi-short.ct" \
        --out "$TMP/multi-short.pt" 2>/dev/null; then
    fail "truncated multi header accepted"
fi
[ ! -e "$TMP/multi-short.pt" ] || fail "truncated multi header left output"
for badcount in 0 3 17; do
    cp "$TMP/multi.ct" "$TMP/multi-badcount.ct"
    printf "\\$(printf '%03o' "$badcount")\000\000\000" | \
        dd of="$TMP/multi-badcount.ct" bs=1 seek=14 conv=notrunc 2>/dev/null
    if "$BIN" open --key "$TMP/alice.key" --in "$TMP/multi-badcount.ct" \
            --out "$TMP/multi-badcount.pt" 2>/dev/null; then
        fail "multi header with count $badcount accepted"
    fi
    [ ! -e "$TMP/multi-badcount.pt" ] ||
        fail "multi header with count $badcount left output"
done

# ---- seed mode: empty, small, exact chunk, multi-chunk ----
for f in empty msg; do
    "$BIN" seal --seed-file "$PASS" --argon2-mem 8192 --argon2-time 1 \
        --in "$TMP/$f" --out "$TMP/$f.seed.ct" || fail "seed seal $f"
    [ "$(hdr6 "$TMP/$f.seed.ct")" = "415302010100" ] ||
        fail "seed header $f: $(hdr6 "$TMP/$f.seed.ct")"
    "$BIN" open --seed-file "$PASS" --in "$TMP/$f.seed.ct" --out "$TMP/$f.seed.pt" ||
        fail "seed open $f"
    cmp -s "$TMP/$f" "$TMP/$f.seed.pt" || fail "seed roundtrip $f"
done
# Framing: 46-byte header + one empty final record = 46 + 4 + 16.
[ "$(fsize "$TMP/empty.seed.ct")" = 66 ] || fail "empty seed envelope size"
# Exact 1 MiB plaintext gets an extra empty final record:
# 46 + (4 + 1048576 + 16) + (4 + 0 + 16) = 1048662.
dd if=/dev/zero of="$TMP/one" bs=1024 count=1024 2>/dev/null
"$BIN" seal --seed-file "$PASS" --argon2-mem 8192 --argon2-time 1 \
    --in "$TMP/one" --out "$TMP/one.seed.ct" || fail "seed seal 1MiB"
[ "$(fsize "$TMP/one.seed.ct")" = 1048662 ] || fail "exact 1MiB envelope size: $(fsize "$TMP/one.seed.ct")"
"$BIN" open --seed-file "$PASS" --in "$TMP/one.seed.ct" --out "$TMP/one.seed.pt" ||
    fail "seed open 1MiB"
cmp -s "$TMP/one" "$TMP/one.seed.pt" || fail "seed roundtrip 1MiB"

# 2 MiB + marker = three records.
dd if=/dev/zero of="$TMP/big" bs=1048576 count=2 2>/dev/null
printf 'tail-marker' >> "$TMP/big"
"$BIN" seal --seed-file "$PASS" --argon2-mem 8192 --argon2-time 1 \
    --in "$TMP/big" --out "$TMP/big.seed.ct" || fail "seed seal big"
[ "$(fsize "$TMP/big.seed.ct")" = 2097269 ] ||
    fail "2MiB+11 envelope size: $(fsize "$TMP/big.seed.ct")"
"$BIN" open --seed-file "$PASS" --in "$TMP/big.seed.ct" --out "$TMP/big.seed.pt" ||
    fail "seed open big"
cmp -s "$TMP/big" "$TMP/big.seed.pt" || fail "seed roundtrip big"

# stdin -> stdout seed roundtrip.
"$BIN" open --seed-file "$PASS" < "$TMP/msg.seed.ct" > "$TMP/msg.stdio.pt" ||
    fail "seed open stdin/stdout"
cmp -s "$TMP/msg" "$TMP/msg.stdio.pt" || fail "stdin/stdout seed roundtrip"

# Signed multi-recipient envelope through stdin/stdout; failed open to stdout
# must release no plaintext.
"$BIN" seal --pub "$TMP/alice.pub" --pub "$TMP/encalice.pub" \
    --sign-key "$TMP/signer.key" --in - --out - < "$TMP/msg" \
    > "$TMP/multi.stdio.ct" || fail "signed multi seal stdin/stdout"
[ "$(hdr6 "$TMP/multi.stdio.ct")" = "415302010301" ] ||
    fail "stdin/stdout signed multi header: $(hdr6 "$TMP/multi.stdio.ct")"
[ "$(fsize "$TMP/multi.stdio.ct")" = "$((18 + 2 * 1168 + 4 + MSGLEN + 16 + 5363))" ] ||
    fail "stdin/stdout signed multi size: $(fsize "$TMP/multi.stdio.ct")"
"$BIN" open --key "$TMP/alice.key" --pub "$TMP/signer.pub" \
    < "$TMP/multi.stdio.ct" > "$TMP/multi.stdio.pt" ||
    fail "signed multi open stdin/stdout"
cmp -s "$TMP/msg" "$TMP/multi.stdio.pt" ||
    fail "stdin/stdout signed multi roundtrip"
if "$BIN" open --key "$TMP/alice.key" --pub "$TMP/enc.pub" \
        < "$TMP/multi.stdio.ct" > "$TMP/multi.stdio.fail" 2>/dev/null; then
    fail "signed multi stdin/stdout accepted wrong signer"
fi
[ ! -s "$TMP/multi.stdio.fail" ] ||
    fail "failed signed multi open wrote plaintext to stdout"

# ---- seed mode failures ----
if "$BIN" open --seed-file "$WRONG" --in "$TMP/msg.seed.ct" --out "$TMP/wrong.pt" 2>/dev/null; then
    fail "wrong passphrase accepted"
fi
[ ! -e "$TMP/wrong.pt" ] || fail "wrong passphrase left output file"

printf 'keep-existing' > "$TMP/keep"
if "$BIN" open --seed-file "$WRONG" --in "$TMP/msg.seed.ct" --out "$TMP/keep" 2>/dev/null; then
    fail "wrong passphrase accepted over existing output"
fi
[ "$(cat "$TMP/keep")" = "keep-existing" ] || fail "existing output was not preserved"

if "$BIN" open --seed-file "$WRONG" --in "$TMP/msg.seed.ct" --out - >"$TMP/fail.stdout" 2>/dev/null; then
    fail "wrong passphrase accepted on stdout"
fi
[ ! -s "$TMP/fail.stdout" ] || fail "failed open wrote plaintext to stdout"

if "$BIN" seal --seed-file "$SHORT" --argon2-mem 8192 --argon2-time 1 \
        --in "$TMP/msg" --out "$TMP/short.ct" 2>/dev/null; then
    fail "short passphrase accepted"
fi
[ ! -e "$TMP/short.ct" ] || fail "short passphrase left output"

if "$BIN" seal --seed-file "$PASS" --sign-key "$TMP/alice.key" \
        --argon2-mem 8192 --argon2-time 1 --in "$TMP/msg" --out "$TMP/x.ct" 2>/dev/null; then
    fail "seed mode accepted --sign-key"
fi
if "$BIN" seal --seed-file "$PASS" --argon2-mem 512 --argon2-time 1 \
        --in "$TMP/msg" --out "$TMP/x.ct" 2>/dev/null; then
    fail "out-of-range Argon2 memory accepted"
fi
[ ! -e "$TMP/x.ct" ] || fail "rejected seal left output"

cp "$TMP/msg.seed.ct" "$TMP/tamper.ct"
n="$(fsize "$TMP/tamper.ct")"
flip_byte "$TMP/tamper.ct" $((n - 1))
if "$BIN" open --seed-file "$PASS" --in "$TMP/tamper.ct" --out "$TMP/tamper.pt" 2>/dev/null; then
    fail "tampered tag accepted"
fi
[ ! -e "$TMP/tamper.pt" ] || fail "tampered tag left output"

head -c $((n - 1)) "$TMP/msg.seed.ct" > "$TMP/trunc.ct"
if "$BIN" open --seed-file "$PASS" --in "$TMP/trunc.ct" --out "$TMP/trunc.pt" 2>/dev/null; then
    fail "truncated envelope accepted"
fi
[ ! -e "$TMP/trunc.pt" ] || fail "truncated envelope left output"

# ---- recipient mode, unsigned ----
"$BIN" seal --pub "$TMP/alice.pub" --in "$TMP/msg" --out "$TMP/msg.rec.ct" ||
    fail "recipient seal"
[ "$(hdr6 "$TMP/msg.rec.ct")" = "415302010200" ] ||
    fail "recipient header: $(hdr6 "$TMP/msg.rec.ct")"
[ "$(fsize "$TMP/msg.rec.ct")" = 1176 ] ||
    fail "unsigned recipient envelope size: $(fsize "$TMP/msg.rec.ct")"
"$BIN" open --key "$TMP/alice.key" --in "$TMP/msg.rec.ct" --out "$TMP/msg.rec.pt" ||
    fail "recipient open"
cmp -s "$TMP/msg" "$TMP/msg.rec.pt" || fail "recipient roundtrip"

if "$BIN" open --key "$TMP/bob.key" --in "$TMP/msg.rec.ct" --out "$TMP/bob.pt" 2>/dev/null; then
    fail "wrong recipient key accepted"
fi
[ ! -e "$TMP/bob.pt" ] || fail "wrong recipient key left output"
if "$BIN" open --key "$TMP/alice.key" --pub "$TMP/signer.pub" \
        --in "$TMP/msg.rec.ct" --out "$TMP/need.pt" 2>/dev/null; then
    fail "unsigned envelope accepted with --pub"
fi
[ ! -e "$TMP/need.pt" ] || fail "unsigned envelope with --pub left output"
if "$BIN" open --seed-file "$PASS" --in "$TMP/msg.rec.ct" --out "$TMP/mix.pt" 2>/dev/null; then
    fail "recipient envelope opened in seed mode"
fi
if "$BIN" open --key "$TMP/alice.key" --in "$TMP/msg.seed.ct" --out "$TMP/mix.pt" 2>/dev/null; then
    fail "seed envelope opened with recipient key"
fi
if "$BIN" seal --pub "$TMP/alice.pub" --argon2-mem 8192 \
        --in "$TMP/msg" --out "$TMP/argon.ct" 2>/dev/null; then
    fail "recipient mode accepted --argon2-* options"
fi
[ ! -e "$TMP/argon.ct" ] || fail "recipient mode with argon options left output"

# Recipient large multi-chunk roundtrip.
"$BIN" seal --pub "$TMP/alice.pub" --in "$TMP/big" --out "$TMP/big.rec.ct" ||
    fail "recipient seal big"
[ "$(fsize "$TMP/big.rec.ct")" = 2098357 ] ||
    fail "recipient big envelope size: $(fsize "$TMP/big.rec.ct")"
"$BIN" open --key "$TMP/alice.key" --in "$TMP/big.rec.ct" --out "$TMP/big.rec.pt" ||
    fail "recipient open big"
cmp -s "$TMP/big" "$TMP/big.rec.pt" || fail "recipient roundtrip big"

# ---- recipient mode, signed ----
"$BIN" seal --pub "$TMP/alice.pub" --sign-key "$TMP/signer.key" \
    --in "$TMP/msg" --out "$TMP/msg.signed.ct" || fail "signed seal"
[ "$(hdr6 "$TMP/msg.signed.ct")" = "415302010201" ] ||
    fail "signed header: $(hdr6 "$TMP/msg.signed.ct")"
[ "$(fsize "$TMP/msg.signed.ct")" = 6539 ] ||
    fail "signed envelope size: $(fsize "$TMP/msg.signed.ct")"
[ "$(od -An -tx1 -j 1176 -N6 "$TMP/msg.signed.ct" | tr -d ' \n')" = "415347320202" ] ||
    fail "hybrid trailer magic/version/alg"
"$BIN" open --key "$TMP/alice.key" --pub "$TMP/signer.pub" \
    --in "$TMP/msg.signed.ct" --out "$TMP/msg.signed.pt" || fail "signed open"
cmp -s "$TMP/msg" "$TMP/msg.signed.pt" || fail "signed roundtrip"

if "$BIN" open --key "$TMP/alice.key" --pub "$TMP/bob.pub" \
        --in "$TMP/msg.signed.ct" --out "$TMP/wrongsigner.pt" 2>/dev/null; then
    fail "wrong expected signer accepted"
fi
[ ! -e "$TMP/wrongsigner.pt" ] || fail "wrong expected signer left output"
if "$BIN" open --key "$TMP/alice.key" --in "$TMP/msg.signed.ct" --out "$TMP/nosigcheck.pt" 2>/dev/null; then
    fail "signed envelope accepted without --pub"
fi
[ ! -e "$TMP/nosigcheck.pt" ] || fail "signed envelope without --pub left output"

# Tamper with header bytes and every region of the hybrid signature trailer
# (5363 bytes: magic 4, version 1, alg 1, Ed25519 pub 32, ML-DSA-65 pub 1952,
#  Ed25519 sig 64, ML-DSA-65 sig 3309).
sz="$(fsize "$TMP/msg.signed.ct")"
tbase=$((sz - 5363))
for off in 2 4 6 10 14 20 "$((tbase + 0))" "$((tbase + 1))" "$((tbase + 2))" \
           "$((tbase + 3))" "$((tbase + 4))" "$((tbase + 5))" "$((tbase + 6))" \
           "$((tbase + 37))" "$((tbase + 38))" "$((tbase + 39))" "$((tbase + 1989))" \
           "$((tbase + 1990))" "$((tbase + 1994))" "$((tbase + 2053))" \
           "$((tbase + 2054))" "$((tbase + 2055))" "$((sz - 1))"; do
    cp "$TMP/msg.signed.ct" "$TMP/sigtamper.ct"
    flip_byte "$TMP/sigtamper.ct" "$off"
    if "$BIN" open --key "$TMP/alice.key" --pub "$TMP/signer.pub" \
            --in "$TMP/sigtamper.ct" --out "$TMP/sigtamper.pt" 2>/dev/null; then
        fail "signed envelope byte $off tamper accepted"
    fi
    [ ! -e "$TMP/sigtamper.pt" ] || fail "signature tamper left output"
done
head -c $((sz - 1)) "$TMP/msg.signed.ct" > "$TMP/sigtrunc.ct"
if "$BIN" open --key "$TMP/alice.key" --pub "$TMP/signer.pub" \
        --in "$TMP/sigtrunc.ct" --out "$TMP/sigtrunc.pt" 2>/dev/null; then
    fail "truncated signature accepted"
fi
[ ! -e "$TMP/sigtrunc.pt" ] || fail "truncated signature left output"

# Recipient seal must reject malformed public key files.
printf 'not a public key' > "$TMP/garbage.pub"
if "$BIN" seal --pub "$TMP/garbage.pub" --in "$TMP/msg" --out "$TMP/g.ct" 2>/dev/null; then
    fail "garbage recipient public key accepted"
fi
[ ! -e "$TMP/g.ct" ] || fail "garbage public key left output"

# ---- detached signatures ----
"$BIN" sign --key "$TMP/signer.key" --in "$TMP/msg" --out "$TMP/msg.sig" ||
    fail "detached sign"
[ "$(fsize "$TMP/msg.sig")" = 5363 ] || fail "detached signature size"
[ "$(hdr6 "$TMP/msg.sig")" = "415353310202" ] ||
    fail "detached signature magic/version/alg"
out="$("$BIN" verify --pub "$TMP/signer.pub" --sig "$TMP/msg.sig" --in "$TMP/msg")" ||
    fail "detached verify"
[ "$out" = "signature valid" ] || fail "detached verify output: $out"
if "$BIN" verify --pub "$TMP/alice.pub" --sig "$TMP/msg.sig" --in "$TMP/msg" >/dev/null 2>&1; then
    fail "detached verify accepted wrong public key"
fi
if "$BIN" verify --pub "$TMP/signer.pub" --sig "$TMP/msg.sig" --in "$TMP/other" >/dev/null 2>&1; then
    fail "detached verify accepted wrong message"
fi
for off in 0 3 4 5 6 37 38 1989 1990 2053 2054 2100 5362; do
    cp "$TMP/msg.sig" "$TMP/msg.sig.bad"
    flip_byte "$TMP/msg.sig.bad" "$off"
    if "$BIN" verify --pub "$TMP/signer.pub" --sig "$TMP/msg.sig.bad" --in "$TMP/msg" >/dev/null 2>&1; then
        fail "detached verify accepted tampered signature at $off"
    fi
done
head -c 5362 "$TMP/msg.sig" > "$TMP/msg.sig.short"
if "$BIN" verify --pub "$TMP/signer.pub" --sig "$TMP/msg.sig.short" --in "$TMP/msg" >/dev/null 2>&1; then
    fail "detached verify accepted short signature file"
fi
head -c 102 "$TMP/msg.sig" > "$TMP/msg.sig.v1trunc"
if "$BIN" verify --pub "$TMP/signer.pub" --sig "$TMP/msg.sig.v1trunc" --in "$TMP/msg" >/dev/null 2>&1; then
    fail "detached verify accepted v2 header at v1 length"
fi
# Verify from stdin.
out="$("$BIN" verify --pub "$TMP/signer.pub" --sig "$TMP/msg.sig" < "$TMP/msg")" ||
    fail "detached verify stdin"
[ "$out" = "signature valid" ] || fail "detached verify stdin output"

# CLI hybrid signing is hedged with OS randomness: two signatures over the same
# message differ in the ML-DSA-65 signature bytes, while the Ed25519 signature
# and embedded keys are unchanged, and both verify.
"$BIN" sign --key "$TMP/signer.key" --in "$TMP/msg" --out "$TMP/msg2.sig" ||
    fail "detached sign second"
[ "$(fsize "$TMP/msg2.sig")" = 5363 ] || fail "second detached signature size"
if cmp -s "$TMP/msg.sig" "$TMP/msg2.sig"; then
    fail "hedged detached signatures are identical"
fi
head -c 2054 "$TMP/msg.sig" > "$TMP/sig.prefix1"
head -c 2054 "$TMP/msg2.sig" > "$TMP/sig.prefix2"
cmp -s "$TMP/sig.prefix1" "$TMP/sig.prefix2" ||
    fail "hedged signatures differ outside ML-DSA-65 signature"
out="$("$BIN" verify --pub "$TMP/signer.pub" --sig "$TMP/msg2.sig" --in "$TMP/msg")" ||
    fail "second hedged detached verify"
[ "$out" = "signature valid" ] || fail "second hedged verify output: $out"

# ---- cross-context Ed25519 domain separation (red-team F2) ----
# Alice signs envelope bytes as a detached file; the Ed25519 half must not be
# reusable as a legacy v1 envelope trailer over the same bytes, even with
# --allow-legacy-signature.  Conversely, a hybrid envelope signature must not
# be reusable as a detached v1 signature over the envelope body.
"$BIN" seal --pub "$TMP/alice.pub" --in "$TMP/msg" --out "$TMP/ctx-env.ct" >/dev/null ||
    fail "ctx envelope seal"
"$BIN" sign --key "$TMP/signer.key" --in "$TMP/ctx-env.ct" --out "$TMP/ctx-det.sig" ||
    fail "ctx detached sign"
{
    printf 'ASG2\001\001'
    dd if="$TMP/ctx-det.sig" bs=1 skip=6 count=32 2>/dev/null
    dd if="$TMP/ctx-det.sig" bs=1 skip=1990 count=64 2>/dev/null
} > "$TMP/ctx-trailer.bin"
[ "$(fsize "$TMP/ctx-trailer.bin")" = 102 ] || fail "ctx forged trailer size"
cat "$TMP/ctx-env.ct" "$TMP/ctx-trailer.bin" > "$TMP/ctx-forged.ct"
if "$BIN" open --key "$TMP/alice.key" --pub "$TMP/signer.pub" --allow-legacy-signature \
        --in "$TMP/ctx-forged.ct" --out "$TMP/ctx-forged.pt" 2>/dev/null; then
    fail "detached Ed25519 signature replayed as legacy envelope trailer"
fi
[ ! -e "$TMP/ctx-forged.pt" ] || fail "forged context envelope left output"
"$BIN" seal --pub "$TMP/alice.pub" --sign-key "$TMP/signer.key" --in "$TMP/msg" \
    --out "$TMP/ctx-signed.ct" >/dev/null || fail "ctx signed seal"
ctx_esize="$(fsize "$TMP/ctx-signed.ct")"
ctx_body=$((ctx_esize - 5363))
head -c "$ctx_body" "$TMP/ctx-signed.ct" > "$TMP/ctx-body.bin"
{
    printf 'ASS1\001\001'
    dd if="$TMP/ctx-signed.ct" bs=1 skip=$((ctx_body + 6)) count=32 2>/dev/null
    dd if="$TMP/ctx-signed.ct" bs=1 skip=$((ctx_body + 1990)) count=64 2>/dev/null
} > "$TMP/ctx-replay.sig"
[ "$(fsize "$TMP/ctx-replay.sig")" = 102 ] || fail "ctx replay signature size"
if "$BIN" verify --pub "$TMP/signer.pub" --sig "$TMP/ctx-replay.sig" --in "$TMP/ctx-body.bin" \
        --allow-legacy-signature >/dev/null 2>&1; then
    fail "envelope Ed25519 signature replayed as detached signature"
fi

# ---- legacy v1 identity compatibility ----
# A v1 bundle is the v2 prefix (same key material) with ASK1/ASP1 magic and
# version byte 1.  The new binary must read v1 keys and legacy Ed25519-only
# signatures/trailers while still verifying them with v2 public identities.
head -c 2469 "$TMP/signer.key" > "$TMP/legacy-signer.key"
printf '1\001' | dd of="$TMP/legacy-signer.key" bs=1 seek=3 conv=notrunc 2>/dev/null
head -c 1253 "$TMP/signer.pub" > "$TMP/legacy-signer.pub"
printf '1\001' | dd of="$TMP/legacy-signer.pub" bs=1 seek=3 conv=notrunc 2>/dev/null
[ "$(fsize "$TMP/legacy-signer.key")" = 2469 ] || fail "legacy private key size"
[ "$(fsize "$TMP/legacy-signer.pub")" = 1253 ] || fail "legacy public key size"
[ "$(hdr5 "$TMP/legacy-signer.key")" = "41534b3101" ] || fail "legacy secret magic"
[ "$(hdr5 "$TMP/legacy-signer.pub")" = "4153503101" ] || fail "legacy public magic"

"$BIN" sign --key "$TMP/legacy-signer.key" --in "$TMP/msg" --out "$TMP/msg.legacy.sig" \
    2>"$TMP/legacy-sign.err" || fail "legacy detached sign"
[ "$(fsize "$TMP/msg.legacy.sig")" = 102 ] || fail "legacy detached signature size"
[ "$(hdr6 "$TMP/msg.legacy.sig")" = "415353310101" ] ||
    fail "legacy detached signature header: $(hdr6 "$TMP/msg.legacy.sig")"
grep -q 'Ed25519-only' "$TMP/legacy-sign.err" ||
    fail "legacy signing key note missing on stderr"
out="$("$BIN" verify --pub "$TMP/legacy-signer.pub" --sig "$TMP/msg.legacy.sig" --in "$TMP/msg")" ||
    fail "legacy detached verify with legacy pub"
[ "$out" = "signature valid" ] || fail "legacy detached verify output: $out"
if "$BIN" verify --pub "$TMP/signer.pub" --sig "$TMP/msg.legacy.sig" --in "$TMP/msg" >/dev/null 2>&1; then
    fail "legacy detached signature accepted for v2 public identity without opt-in"
fi
out="$("$BIN" verify --pub "$TMP/signer.pub" --sig "$TMP/msg.legacy.sig" --in "$TMP/msg" \
        --allow-legacy-signature 2>"$TMP/legacy-v2.err")" ||
    fail "legacy detached verify with v2 pub + opt-in"
[ "$out" = "signature valid" ] || fail "legacy v2-pub verify output: $out"
grep -q 'warning' "$TMP/legacy-v2.err" || fail "legacy v2-pub verify warning missing"
if "$BIN" verify --pub "$TMP/alice.pub" --sig "$TMP/msg.legacy.sig" --in "$TMP/msg" >/dev/null 2>&1; then
    fail "legacy detached verify accepted wrong key"
fi

"$BIN" seal --pub "$TMP/alice.pub" --sign-key "$TMP/legacy-signer.key" \
    --in "$TMP/msg" --out "$TMP/msg.legacy.ct" 2>/dev/null || fail "legacy signed seal"
[ "$(fsize "$TMP/msg.legacy.ct")" = 1278 ] ||
    fail "legacy signed envelope size: $(fsize "$TMP/msg.legacy.ct")"
[ "$(od -An -tx1 -j 1176 -N6 "$TMP/msg.legacy.ct" | tr -d ' \n')" = "415347320101" ] ||
    fail "legacy trailer magic/version/alg"
"$BIN" open --key "$TMP/alice.key" --pub "$TMP/legacy-signer.pub" \
    --in "$TMP/msg.legacy.ct" --out "$TMP/msg.legacy.pt" || fail "legacy trailer open (legacy pub)"
cmp -s "$TMP/msg" "$TMP/msg.legacy.pt" || fail "legacy trailer roundtrip"
if "$BIN" open --key "$TMP/alice.key" --pub "$TMP/signer.pub" \
        --in "$TMP/msg.legacy.ct" --out "$TMP/msg.legacy2.pt" 2>/dev/null; then
    fail "legacy trailer accepted for v2 public identity without opt-in (downgrade)"
fi
[ ! -e "$TMP/msg.legacy2.pt" ] || fail "rejected legacy trailer with v2 pub left output"
"$BIN" open --key "$TMP/alice.key" --pub "$TMP/signer.pub" --allow-legacy-signature \
    --in "$TMP/msg.legacy.ct" --out "$TMP/msg.legacy2.pt" 2>/dev/null ||
    fail "legacy trailer open (v2 pub + opt-in)"
cmp -s "$TMP/msg" "$TMP/msg.legacy2.pt" || fail "legacy trailer v2-pub roundtrip"
if "$BIN" open --key "$TMP/alice.key" --pub "$TMP/bob.pub" \
        --in "$TMP/msg.legacy.ct" --out "$TMP/legacybad.pt" 2>/dev/null; then
    fail "legacy trailer accepted wrong signer"
fi
[ ! -e "$TMP/legacybad.pt" ] || fail "legacy wrong signer left output"
if "$BIN" open --key "$TMP/alice.key" --pub "$TMP/legacy-signer.pub" \
        --in "$TMP/msg.signed.ct" --out "$TMP/legacyhyb.pt" 2>/dev/null; then
    fail "hybrid trailer accepted legacy v1 public identity"
fi
[ ! -e "$TMP/legacyhyb.pt" ] || fail "hybrid trailer with legacy pub left output"

# --allow-legacy-signature must accept legacy trailers AND still verify hybrid
# envelopes for a v2 public identity (it widens acceptance, never narrows it).
"$BIN" seal --pub "$TMP/alice.pub" --sign-key "$TMP/signer.key" \
    --in "$TMP/msg" --out "$TMP/msg.hybrid2.ct" 2>/dev/null ||
    fail "hybrid seal for allow-legacy regression"
"$BIN" open --key "$TMP/alice.key" --pub "$TMP/signer.pub" --allow-legacy-signature \
    --in "$TMP/msg.hybrid2.ct" --out "$TMP/msg.hybrid2.pt" 2>"$TMP/hybrid2.err" ||
    fail "hybrid trailer rejected when --allow-legacy-signature is passed"
cmp -s "$TMP/msg" "$TMP/msg.hybrid2.pt" || fail "hybrid allow-legacy roundtrip"
grep -q 'warning' "$TMP/hybrid2.err" ||
    fail "hybrid allow-legacy opt-in warning missing"

# ---- hash ----
check_hash() {
    awk -v l="$1" -v h="$2" '$1 == l && $2 == h { found = 1 } END { exit !found }' "$TMP/hash"
}
"$BIN" hash < "$TMP/empty" > "$TMP/hash" || fail "hash empty"
check_hash "sha256:" "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ||
    fail "empty SHA-256"
check_hash "sha3-256:" "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a" ||
    fail "empty SHA3-256"
check_hash "sha512:" "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e" ||
    fail "empty SHA-512"
check_hash "blake2b-512:" "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce" ||
    fail "empty BLAKE2b-512"
printf 'abc' > "$TMP/abc"
"$BIN" hash --in "$TMP/abc" > "$TMP/hash"
check_hash "sha256:" "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" ||
    fail "abc SHA-256"

# ---- output-overwrite guards ----
# No command may write its output over the key, seed or passphrase file it reads,
# including through an equivalent path alias such as "$TMP/./file".
cp "$TMP/alice.key" "$TMP/guard.key"
cp "$TMP/alice.key" "$TMP/guard-alias.key"
if "$BIN" open --key "$TMP/guard.key" --pub "$TMP/enc.pub" \
        --in "$TMP/encsigned.ct" --out "$TMP/guard.key" 2>/dev/null; then
    fail "open --out overwrote --key"
fi
cmp -s "$TMP/guard.key" "$TMP/alice.key" || fail "open modified --key"
if "$BIN" open --key "$TMP/guard-alias.key" --pub "$TMP/enc.pub" \
        --in "$TMP/encsigned.ct" --out "$TMP/./guard-alias.key" 2>/dev/null; then
    fail "open --out alias overwrote --key"
fi
cmp -s "$TMP/guard-alias.key" "$TMP/alice.key" || fail "open modified --key via alias"
cp "$KEYPASS" "$TMP/guard-kp"
if "$BIN" open --key "$TMP/encalice.key" --key-passphrase-file "$TMP/guard-kp" \
        --in "$TMP/encalice.ct" --out "$TMP/guard-kp" 2>/dev/null; then
    fail "open --out overwrote --key-passphrase-file"
fi
cmp -s "$TMP/guard-kp" "$KEYPASS" || fail "open modified --key-passphrase-file"
cp "$TMP/enc.pub" "$TMP/guard-signpub"
if "$BIN" open --key "$TMP/alice.key" --pub "$TMP/guard-signpub" \
        --in "$TMP/encsigned.ct" --out "$TMP/guard-signpub" 2>/dev/null; then
    fail "open --out overwrote --pub"
fi
cmp -s "$TMP/guard-signpub" "$TMP/enc.pub" || fail "open modified --pub"
cp "$PASS" "$TMP/guard-openseed"
if "$BIN" open --seed-file "$TMP/guard-openseed" --in "$TMP/msg.seed.ct" \
        --out "$TMP/guard-openseed" 2>/dev/null; then
    fail "open --out overwrote --seed-file"
fi
cmp -s "$TMP/guard-openseed" "$PASS" || fail "open modified --seed-file"

cp "$TMP/alice.pub" "$TMP/guard-recip"
if "$BIN" seal --pub "$TMP/guard-recip" --in "$TMP/msg" \
        --out "$TMP/guard-recip" 2>/dev/null; then
    fail "seal --out overwrote --pub"
fi
cmp -s "$TMP/guard-recip" "$TMP/alice.pub" || fail "seal modified --pub"
cp "$TMP/signer.key" "$TMP/guard-signkey"
if "$BIN" seal --pub "$TMP/alice.pub" --sign-key "$TMP/guard-signkey" \
        --in "$TMP/msg" --out "$TMP/guard-signkey" 2>/dev/null; then
    fail "seal --out overwrote --sign-key"
fi
cmp -s "$TMP/guard-signkey" "$TMP/signer.key" || fail "seal modified --sign-key"
cp "$KEYPASS" "$TMP/guard-signkp"
if "$BIN" seal --pub "$TMP/alice.pub" --sign-key "$TMP/enc.key" \
        --key-passphrase-file "$TMP/guard-signkp" --in "$TMP/msg" \
        --out "$TMP/guard-signkp" 2>/dev/null; then
    fail "seal --out overwrote --key-passphrase-file"
fi
cmp -s "$TMP/guard-signkp" "$KEYPASS" || fail "seal modified --key-passphrase-file"
cp "$PASS" "$TMP/guard-sealseed"
if "$BIN" seal --seed-file "$TMP/guard-sealseed" --in "$TMP/msg" \
        --out "$TMP/guard-sealseed" 2>/dev/null; then
    fail "seal --out overwrote --seed-file"
fi
cmp -s "$TMP/guard-sealseed" "$PASS" || fail "seal modified --seed-file"

cp "$TMP/signer.key" "$TMP/guard-sigkey"
if "$BIN" sign --key "$TMP/guard-sigkey" --in "$TMP/msg" \
        --out "$TMP/guard-sigkey" 2>/dev/null; then
    fail "sign --out overwrote --key"
fi
cmp -s "$TMP/guard-sigkey" "$TMP/signer.key" || fail "sign modified --key"
cp "$TMP/msg" "$TMP/guard-sigmsg"
if "$BIN" sign --key "$TMP/signer.key" --in "$TMP/guard-sigmsg" \
        --out "$TMP/guard-sigmsg" 2>/dev/null; then
    fail "sign --out overwrote --in"
fi
cmp -s "$TMP/guard-sigmsg" "$TMP/msg" || fail "sign modified --in"
cp "$KEYPASS" "$TMP/guard-sigkp"
if "$BIN" sign --key "$TMP/enc.key" --key-passphrase-file "$TMP/guard-sigkp" \
        --in "$TMP/msg" --out "$TMP/guard-sigkp" 2>/dev/null; then
    fail "sign --out overwrote --key-passphrase-file"
fi
cmp -s "$TMP/guard-sigkp" "$KEYPASS" || fail "sign modified --key-passphrase-file"

# keygen/keywrap also catch path aliases for their passphrase-file guard.
cp "$KEYPASS" "$TMP/guard-kgpass"
if "$BIN" keygen --out "$TMP/./guard-kgpass" --pub "$TMP/guard-kg.pub" \
        --passphrase-file "$TMP/guard-kgpass" --argon2-mem 8192 --argon2-time 1 \
        2>/dev/null; then
    fail "keygen --out alias overwrote passphrase file"
fi
cmp -s "$TMP/guard-kgpass" "$KEYPASS" || fail "keygen modified passphrase via alias"
[ ! -e "$TMP/guard-kg.pub" ] || fail "keygen left public key after alias guard"
# Two outputs that do not exist yet must still be rejected when they name the
# same file through a lexical or symlinked-parent alias.
rm -f "$TMP/kg-alias.key" "$TMP/kg-aliasedir"
mkdir -p "$TMP/kg-alias-real"
ln -s "$TMP/kg-alias-real" "$TMP/kg-aliasedir"
if "$BIN" keygen --out "$TMP/kg-alias.key" --pub "$TMP/./kg-alias.key" 2>/dev/null; then
    fail "keygen accepted the same new output path twice (lexical alias)"
fi
[ ! -e "$TMP/kg-alias.key" ] || fail "keygen left output after lexical alias guard"
if "$BIN" keygen --out "$TMP/kg-alias-real/n.key" --pub "$TMP/kg-aliasedir/n.key" 2>/dev/null; then
    fail "keygen accepted the same new output path twice (symlinked parent)"
fi
[ ! -e "$TMP/kg-alias-real/n.key" ] || fail "keygen left output after symlink parent guard"
cp "$KEYPASS" "$TMP/guard-kwpass"
if "$BIN" keywrap --key "$TMP/signer.key" --passphrase-file "$TMP/guard-kwpass" \
        --out "$TMP/./guard-kwpass" --argon2-mem 8192 --argon2-time 1 \
        2>/dev/null; then
    fail "keywrap --out alias overwrote passphrase file"
fi
cmp -s "$TMP/guard-kwpass" "$KEYPASS" || fail "keywrap modified passphrase via alias"

# In-place seal/open over --in is still allowed (atomic staging), and failures
# preserve the original input.
cp "$TMP/msg" "$TMP/inplace-open.msg"
"$BIN" seal --seed-file "$PASS" --in "$TMP/inplace-open.msg" \
    --out "$TMP/inplace-open.msg" || fail "seal in place over --in"
[ "$(hdr6 "$TMP/inplace-open.msg")" = "415302010100" ] ||
    fail "in-place seal did not replace input with envelope"
"$BIN" open --seed-file "$PASS" --in "$TMP/inplace-open.msg" \
    --out "$TMP/inplace-open.msg" || fail "open in place over --in"
cmp -s "$TMP/msg" "$TMP/inplace-open.msg" || fail "in-place open roundtrip"

# ---- more option and file error paths ----
if "$BIN" seal --pub "$TMP/alice.pub" --pub "$TMP/no-such-recipient.pub" \
        --in "$TMP/msg" --out "$TMP/badrecip.ct" 2>/dev/null; then
    fail "seal accepted a missing recipient public key"
fi
[ ! -e "$TMP/badrecip.ct" ] || fail "missing recipient public key left output"
cp "$TMP/alice.pub" "$TMP/keep-recip.ct"
if "$BIN" seal --pub "$TMP/alice.pub" --pub "$TMP/no-such-recipient.pub" \
        --in "$TMP/msg" --out "$TMP/keep-recip.ct" 2>/dev/null; then
    fail "seal accepted a missing recipient public key (existing output)"
fi
cmp -s "$TMP/keep-recip.ct" "$TMP/alice.pub" || fail "failed seal modified existing output"
if "$BIN" seal --pub "$TMP/alice.pub" --pub "$TMP/signer.key" \
        --in "$TMP/msg" --out "$TMP/privrecip.ct" 2>/dev/null; then
    fail "seal accepted a private key as recipient public key"
fi
[ ! -e "$TMP/privrecip.ct" ] || fail "private recipient key left output"
if "$BIN" seal --pub "$TMP/alice.pub" --sign-key "$TMP/signer.key" \
        --key-passphrase-file "$KEYPASS" --in "$TMP/msg" \
        --out "$TMP/plain-signer-pass.ct" 2>/dev/null; then
    fail "seal accepted --key-passphrase-file for a plaintext signing key"
fi
[ ! -e "$TMP/plain-signer-pass.ct" ] || fail "plaintext signing key with passphrase left output"
if "$BIN" keywrap --key "$TMP/no-such-key" --passphrase-file "$KEYPASS" \
        --out "$TMP/kw-missing.key" --argon2-mem 8192 --argon2-time 1 2>/dev/null; then
    fail "keywrap accepted a missing key file"
fi
[ ! -e "$TMP/kw-missing.key" ] || fail "keywrap missing key left output"
if "$BIN" keywrap --key "$TMP/signer.key" --passphrase-file "$KEYPASS" \
        --out "$TMP/kw-missing-value.key" --argon2-mem 2>/dev/null; then
    fail "keywrap accepted --argon2-mem without a value"
fi
[ ! -e "$TMP/kw-missing-value.key" ] || fail "keywrap missing option value left output"
if "$BIN" keywrap --key "$TMP/signer.key" --passphrase-file "$KEYPASS" \
        --out "$TMP/kw-zero-time.key" --argon2-mem 8192 --argon2-time 0 \
        2>/dev/null; then
    fail "keywrap accepted --argon2-time 0"
fi
[ ! -e "$TMP/kw-zero-time.key" ] || fail "keywrap t=0 left output"

# ---- inspect (v2 header metadata only) ----
out="$("$BIN" inspect --in "$TMP/msg.seed.ct")" || fail "inspect seed envelope"
expected="envelope: v2
mode: seed
signed: no
header-bytes: 46"
[ "$out" = "$expected" ] || fail "inspect seed output: $out"
out="$("$BIN" inspect --in "$TMP/msg.rec.ct")" || fail "inspect recipient envelope"
expected="envelope: v2
mode: recipient
signed: no
recipients: 1
header-bytes: 1134"
[ "$out" = "$expected" ] || fail "inspect recipient output: $out"
out="$("$BIN" inspect --in "$TMP/msg.signed.ct")" || fail "inspect signed envelope"
expected="envelope: v2
mode: recipient
signed: yes
recipients: 1
header-bytes: 1134"
[ "$out" = "$expected" ] || fail "inspect signed output: $out"
out="$("$BIN" inspect --in "$TMP/multi-signed.ct")" || fail "inspect signed multi envelope"
expected="envelope: v2
mode: multi
signed: yes
recipients: 2
header-bytes: 2354"
[ "$out" = "$expected" ] || fail "inspect signed multi output: $out"
out="$("$BIN" inspect < "$TMP/multi3.ct")" || fail "inspect multi from stdin"
expected="envelope: v2
mode: multi
signed: no
recipients: 3
header-bytes: 3522"
[ "$out" = "$expected" ] || fail "inspect stdin multi output: $out"

# Inspect reports header metadata only: it does not authenticate the payload.
cp "$TMP/msg.seed.ct" "$TMP/insp-tamper.ct"
flip_byte "$TMP/insp-tamper.ct" $(( $(fsize "$TMP/insp-tamper.ct") - 1 ))
out="$("$BIN" inspect --in "$TMP/insp-tamper.ct")" ||
    fail "inspect refused header of tampered payload"
[ "$out" = "$(printf 'envelope: v2\nmode: seed\nsigned: no\nheader-bytes: 46')" ] ||
    fail "inspect tampered payload metadata: $out"

expect_inspect_fail() {
    msg="$1"
    shift
    if "$BIN" inspect "$@" >"$TMP/insp.out" 2>"$TMP/insp.err"; then
        fail "inspect accepted malformed input: $msg"
    fi
    [ ! -s "$TMP/insp.out" ] || fail "failed inspect wrote to stdout: $msg"
    grep -q "$msg" "$TMP/insp.err" || fail "inspect error for $msg: $(cat "$TMP/insp.err")"
}
expect_inspect_fail "truncated v2 header" --in "$TMP/empty"
head -c 10 "$TMP/msg.seed.ct" > "$TMP/insp-short.ct"
expect_inspect_fail "truncated v2 header" --in "$TMP/insp-short.ct"
head -c 20 "$TMP/msg.seed.ct" > "$TMP/insp-short.ct"
expect_inspect_fail "truncated v2 header" --in "$TMP/insp-short.ct"
head -c 1000 "$TMP/msg.rec.ct" > "$TMP/insp-short.ct"
expect_inspect_fail "truncated v2 header" --in "$TMP/insp-short.ct"
expect_inspect_fail "truncated v2 header" --in "$TMP/multi-short.ct"
expect_inspect_fail "not a v2 envelope" --in "$TMP/msg"
for spec in "0:not a v2 envelope" "2:unsupported envelope version" \
            "3:unsupported v2 suite" "4:unsupported v2 mode" \
            "6:invalid v2 header (chunk size/reserved)" \
            "10:invalid v2 header (chunk size/reserved)"; do
    off="${spec%%:*}"
    want="${spec#*:}"
    cp "$TMP/msg.seed.ct" "$TMP/insp-bad.ct"
    flip_byte "$TMP/insp-bad.ct" "$off"
    expect_inspect_fail "$want" --in "$TMP/insp-bad.ct"
done
cp "$TMP/msg.seed.ct" "$TMP/insp-bad.ct"
printf '\002' | dd of="$TMP/insp-bad.ct" bs=1 seek=5 conv=notrunc 2>/dev/null
expect_inspect_fail "unsupported v2 flags" --in "$TMP/insp-bad.ct"
cp "$TMP/msg.seed.ct" "$TMP/insp-bad.ct"
printf '\001' | dd of="$TMP/insp-bad.ct" bs=1 seek=5 conv=notrunc 2>/dev/null
expect_inspect_fail "signed flag invalid in seed mode" --in "$TMP/insp-bad.ct"
cp "$TMP/multi.ct" "$TMP/insp-count.ct"
printf '\000\000\000\000' | dd of="$TMP/insp-count.ct" bs=1 seek=14 conv=notrunc 2>/dev/null
expect_inspect_fail "invalid multi-recipient count in header" --in "$TMP/insp-count.ct"
cp "$TMP/multi.ct" "$TMP/insp-count.ct"
printf '\021\000\000\000' | dd of="$TMP/insp-count.ct" bs=1 seek=14 conv=notrunc 2>/dev/null
expect_inspect_fail "invalid multi-recipient count in header" --in "$TMP/insp-count.ct"
expect_inspect_fail "unknown inspect option" --in "$TMP/msg.rec.ct" --bogus

# ---- argument errors ----
expect_usage() {
    if "$BIN" "$@" >/dev/null 2>&1; then
        fail "unexpected success: $*"
    fi
}
expect_usage seal
expect_usage open
expect_usage keywrap
expect_usage keywrap --key "$TMP/signer.key" --passphrase-file "$KEYPASS"
expect_usage keywrap --key "$TMP/signer.key" --out "$TMP/u.key"
expect_usage keywrap --key "$TMP/signer.key" --passphrase-file "$KEYPASS" --out "$TMP/u.key" --bogus 1
expect_usage seal --pub "$TMP/alice.pub" --pub
expect_usage seal --pub "$TMP/alice.pub" --pub "$TMP/bob.pub" --in "$TMP/msg" --out "$TMP/u.ct" --bogus 1
expect_usage sign
expect_usage verify
expect_usage seal --seed-file "$PASS" --pub "$TMP/alice.pub" --in "$TMP/msg" --out "$TMP/u.ct"
expect_usage seal --pub "$TMP/alice.pub" --key-passphrase-file "$KEYPASS" --in "$TMP/msg" --out "$TMP/u.ct"
expect_usage open --seed-file "$PASS" --key-passphrase-file "$KEYPASS" --in "$TMP/msg.seed.ct" --out "$TMP/u.pt"
expect_usage seal --pub "$TMP/alice.pub" --in "$TMP/msg" --out "$TMP/u.ct" --bogus 1
expect_usage open --seed-file "$PASS" --pub "$TMP/signer.pub" --in "$TMP/msg.rec.ct" --out "$TMP/u.pt"
expect_usage open --seed-file "$PASS" --key "$TMP/alice.key" --in "$TMP/msg.seed.ct" --out "$TMP/u.pt"
expect_usage seal --seed-file "$PASS" --sign-key "$TMP/signer.key" --in "$TMP/msg" --out "$TMP/u.ct"
expect_usage seal --seed-file "$PASS" --key-passphrase-file "$KEYPASS" --in "$TMP/msg" --out "$TMP/u.ct"
expect_usage hash --bogus
expect_usage inspect --bogus
expect_usage inspect --in
expect_usage bench extra

# ---- interrupted open must not leave plaintext temp files (red-team F7) ----
FIFO="$TMP/hold.fifo"
mkfifo "$FIFO"
"$BIN" open --key "$TMP/alice.key" --in "$FIFO" --out "$TMP/interrupted.pt" \
    >/dev/null 2>&1 &
opid=$!
exec 3>"$FIFO"
i=0
while [ "$i" -lt 200 ]; do
    if ls "$TMP"/interrupted.pt.tmp.* >/dev/null 2>&1; then break; fi
    sleep 0.05 2>/dev/null || sleep 1
    i=$((i + 1))
done
if ! ls "$TMP"/interrupted.pt.tmp.* >/dev/null 2>&1; then
    kill -TERM "$opid" 2>/dev/null || true
    exec 3>&-
    fail "interrupted-open test: output temp did not appear"
fi
kill -TERM "$opid" 2>/dev/null || true
wait "$opid" 2>/dev/null || true
exec 3>&-
if ls "$TMP"/interrupted.pt.tmp.* >/dev/null 2>&1; then
    fail "SIGTERM during open left a temporary plaintext file"
fi
[ ! -e "$TMP/interrupted.pt" ] || fail "interrupted open published output"

# ---- legacy CLI still works ----
LEGACY_SEED="$TMP/legacy.seed"
printf 'Aa1_.xY9\n' > "$LEGACY_SEED"
"$BIN" encrypt --seed-file "$LEGACY_SEED" --in "$TMP/msg" --out "$TMP/legacy.ct" ||
    fail "legacy encrypt"
[ "$(cut -c1-6 "$TMP/legacy.ct")" = "PtUFAP" ] || fail "legacy header changed"
if "$BIN" inspect --in "$TMP/legacy.ct" >"$TMP/insp.out" 2>"$TMP/insp.err"; then
    fail "inspect accepted a legacy ciphertext"
fi
[ ! -s "$TMP/insp.out" ] || fail "inspect legacy wrote to stdout"
grep -q 'not a v2 envelope' "$TMP/insp.err" || fail "inspect legacy error"
"$BIN" decrypt --seed-file "$LEGACY_SEED" --in "$TMP/legacy.ct" --out "$TMP/legacy.pt" ||
    fail "legacy decrypt"
cmp -s "$TMP/msg" "$TMP/legacy.pt" || fail "legacy roundtrip"
cp "$LEGACY_SEED" "$TMP/legacy-guard.seed"
if "$BIN" encrypt --seed-file "$TMP/legacy-guard.seed" --in "$TMP/msg" \
        --out "$TMP/legacy-guard.seed" 2>/dev/null; then
    fail "legacy encrypt --out overwrote seed file"
fi
cmp -s "$TMP/legacy-guard.seed" "$LEGACY_SEED" || fail "legacy encrypt modified seed file"
if "$BIN" decrypt --seed-file "$TMP/legacy-guard.seed" --in "$TMP/legacy.ct" \
        --out "$TMP/legacy-guard.seed" 2>/dev/null; then
    fail "legacy decrypt --out overwrote seed file"
fi
cmp -s "$TMP/legacy-guard.seed" "$LEGACY_SEED" || fail "legacy decrypt modified seed file"
if "$BIN" encrypt --seed-file "$LEGACY_SEED" --in "$TMP/msg" \
        --out "$TMP/./legacy.seed" 2>/dev/null; then
    fail "legacy encrypt --out alias overwrote seed file"
fi
cmp -s "$TMP/legacy.seed" "$TMP/legacy-guard.seed" || fail "legacy reject modified seed file"

echo "v2 CLI tests: all passed"
