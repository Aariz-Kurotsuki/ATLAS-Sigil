#!/bin/sh
set -eu

BIN="${1:-./atlas-sigil}"
TMP="${TMPDIR:-/tmp}/atlas-sigil-test.$$"
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

out=$("$BIN" --version)
[ "$out" = "atlas-sigil 0.7.0" ] || fail "--version output: $out"

"$BIN" --help | grep -q "ATLAS-Sigil" || fail "--help missing title"

xj=$(XDG_CACHE_HOME="$TMP/cache" "$BIN" --status --json)
printf '%s\n' "$xj" | grep -q '"node":"atlas-sigil"' || fail "status node"
printf '%s\n' "$xj" | grep -q '"contract":1' || fail "status contract"
printf '%s\n' "$xj" | grep -q '"present":true' || fail "status present"
printf '%s\n' "$xj" | grep -q '"stage":"prototype"' || fail "status stage"
printf '%s\n' "$xj" | grep -q '"cipher":"sigil-core-v0.1"' || fail "status cipher"

STATUS_FILE="$TMP/cache/atlas-sigil/status.json"
[ -f "$STATUS_FILE" ] || fail "status.json not written"
grep -q '"node":"atlas-sigil"' "$STATUS_FILE" || fail "status.json content"

[ "$(ls "$TMP/cache/atlas-sigil" | grep -c 'status.json.tmp' || true)" -eq 0 ] ||
    fail "temporary status file left behind"

ATLAS_CACHE_DIR="$TMP/atlas-cache" XDG_CACHE_HOME="$TMP/ignored" \
    "$BIN" --status >/dev/null
[ -f "$TMP/atlas-cache/atlas-sigil/status.json" ] ||
    fail "ATLAS_CACHE_DIR precedence"
[ ! -e "$TMP/ignored/atlas-sigil/status.json" ] ||
    fail "XDG_CACHE_HOME used despite ATLAS_CACHE_DIR"

(XDG_CACHE_HOME="$TMP/home-cache" HOME="$TMP/nohome" "$BIN" --status >/dev/null)
[ -f "$TMP/home-cache/atlas-sigil/status.json" ] || fail "XDG_CACHE_HOME"

if "$BIN" --bogus >/dev/null 2>&1; then
    fail "unknown option should fail"
fi
if "$BIN" --json >/dev/null 2>&1; then
    fail "--json without --status should fail"
fi

mkdir -p "$TMP/ro"
chmod 500 "$TMP/ro"
if [ "$(id -u)" -ne 0 ]; then
    XDG_CACHE_HOME="$TMP/ro" "$BIN" --status >/dev/null ||
        fail "unwritable cache should not make --status fail"
fi
chmod 700 "$TMP/ro"

echo "atlas-sigil tests: all passed"
