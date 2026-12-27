#!/bin/sh
# run_fuzz.sh - build and run the libFuzzer target (test-only, optional).
# Usage: tests/run_fuzz.sh [seconds] [extra libFuzzer args...]
# Requires clang with libFuzzer; skips with exit 0 if unavailable.
set -eu
cd "$(dirname "$0")/.."

SECS=${1:-60}
[ $# -gt 0 ] && shift || true

CC=${FUZZ_CC:-clang}
if ! command -v "$CC" >/dev/null 2>&1; then
    echo "fuzz: skipped ($CC not found; libFuzzer is optional)" >&2
    exit 0
fi
FUZZ_LIB=$("$CC" -print-file-name=libclang_rt.fuzzer-x86_64.a 2>/dev/null || true)
if [ ! -f "$FUZZ_LIB" ] && ! ls "$("$CC" -print-resource-dir 2>/dev/null)/lib/linux"/libclang_rt.fuzzer* >/dev/null 2>&1; then
    echo "fuzz: skipped (clang libFuzzer runtime not found; optional)" >&2
    exit 0
fi

SRC="src/sigil2.c src/sha2.c src/keccak.c src/chacha.c src/blake2b.c src/argon2.c src/curve25519.c src/mlkem.c src/mldsa.c"
FLAGS="-std=c99 -D_POSIX_C_SOURCE=200809L -D_FILE_OFFSET_BITS=64 -O1 -g -fno-omit-frame-pointer"
SAN="-fsanitize=fuzzer,address,undefined"

echo "fuzz: building target..."
"$CC" $FLAGS $SAN -I src -o tests/fuzz_sigil2 tests/fuzz_sigil2.c $SRC
"$CC" $FLAGS -I src -o tests/fuzz_seed_gen tests/fuzz_seed_gen.c $SRC

CORPUS=${SIGIL_FUZZ_CORPUS:-tests/fuzz_corpus}
mkdir -p "$CORPUS"
./tests/fuzz_seed_gen "$CORPUS" >/dev/null

echo "fuzz: running for ${SECS}s (corpus $CORPUS, extra args: $*)"
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
./tests/fuzz_sigil2 -max_total_time="$SECS" -max_len=65536 -rss_limit_mb=1024 \
    "$@" "$CORPUS"
