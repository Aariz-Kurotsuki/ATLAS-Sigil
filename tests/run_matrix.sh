#!/bin/bash
# run_matrix.sh - compiler/flag matrix for ATLAS-Sigil (test-only evidence harness).
# Runs the full test suite under gcc/clang x -O0/-O2/-O3/-Os, plus -m32 when
# the toolchain supports 32-bit builds.  Restores the normal release binaries.
# Exit 0 only if every attempted combination builds without warnings and passes.
set -u
cd "$(dirname "$0")/.."
ROOT=$(pwd)
LOG_DIR=${SIGIL_MATRIX_LOG:-/tmp/opencode/sigil-matrix}
mkdir -p "$LOG_DIR"
SUMMARY="$LOG_DIR/summary.txt"
: > "$SUMMARY"

pass=0; fail=0; skip=0
record() { printf '%s\n' "$*" | tee -a "$SUMMARY"; }

probe() {
    local cc=$1 flags=$2 tmp
    tmp=$(mktemp /tmp/sigil-probe.XXXXXX)
    if printf 'int main(void){return 0;}\n' | "$cc" $flags -x c -o "$tmp" - >/dev/null 2>&1; then
        rm -f "$tmp"; return 0
    fi
    rm -f "$tmp"; return 1
}

run_combo() {
    local cc=$1 flags=$2 tag log warn
    tag="$cc ${flags:-<default>}"
    log="$LOG_DIR/${cc//\//_}_${flags// /_}.log"
    log=$(printf '%s' "$log" | tr '= ' '__')
    if ! command -v "$cc" >/dev/null 2>&1; then
        record "SKIP  $tag (compiler not found)"; skip=$((skip+1)); return
    fi
    if ! probe "$cc" "$flags"; then
        record "SKIP  $tag (compiler cannot link this target)"; skip=$((skip+1)); return
    fi
    if ! make clean >/dev/null 2>&1; then
        record "FAIL  $tag (make clean failed)"; fail=$((fail+1)); return
    fi
    if make test CC="$cc" CFLAGS="$flags" >"$log" 2>&1; then
        warn=$(grep -c 'warning:' "$log" || true)
        if [ "$warn" -eq 0 ]; then
            record "PASS  $tag (0 warnings)"
            pass=$((pass+1))
        else
            record "WARN  $tag ($warn warnings; tests passed)"
            fail=$((fail+1))
        fi
    else
        record "FAIL  $tag (build/tests failed; see $log)"
        fail=$((fail+1))
    fi
}

for cc in gcc clang; do
    for flags in -O0 -O2 -O3 -Os; do
        run_combo "$cc" "$flags"
    done
done
# 32-bit path when the toolchain can actually link 32-bit binaries.
for cc in gcc clang; do
    if probe "$cc" "-m32 -O2"; then
        run_combo "$cc" "-m32 -O2"
    else
        record "SKIP  $cc -m32 -O2 (32-bit libc/compiler support unavailable)"
        skip=$((skip+1))
    fi
done

# Restore normal release binaries (warning-free required).
record ""
record "restoring normal release build..."
make clean >/dev/null 2>&1
RESTORE_LOG="$LOG_DIR/restore.log"
if pkg-config --exists gtk+-3.0 2>/dev/null; then
    make atlas-sigil atlas-sigil-gui >"$RESTORE_LOG" 2>&1
else
    make atlas-sigil >"$RESTORE_LOG" 2>&1
fi
rc=$?
rwarn=$(grep -c 'warning:' "$RESTORE_LOG" || true)
record "restore rc=$rc warnings=$rwarn"
[ -x ./atlas-sigil ] && ./atlas-sigil --version | tee -a "$SUMMARY"
[ -x ./atlas-sigil-gui ] && ./atlas-sigil-gui --version | tee -a "$SUMMARY"

record ""
record "matrix: $pass passed, $fail failed, $skip skipped; logs in $LOG_DIR"
[ "$fail" -eq 0 ] && [ "$rc" -eq 0 ] && [ "$rwarn" -eq 0 ]
