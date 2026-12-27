#!/bin/sh
set -eu

BIN="${1:-./atlas-sigil-gui}"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

out="$("$BIN" --version)"
[ "$out" = "atlas-sigil-gui 0.5.0" ] || fail "--version output: $out"

"$BIN" --help | grep -q "Usage: atlas-sigil-gui" || fail "--help missing usage"

echo "atlas-sigil GUI argument tests: all passed"
