#!/usr/bin/env bash
# Check that the capture binary holds no boot self-test code.
#
# Usage: scripts/check_capture_build.sh ARCH   (ARCH = x86 or arm)
# Env:   CAPTURE_BIN, TEST_BIN override the default binary paths.
# Exit:  0 = all checks pass, 1 = a check failed, 2 = unsupported ARCH.
#
# This script does not call make. The CI test job has no cross toolchain,
# so it checks the bytes of the ELF files with grep, not with nm. The
# symbol name lives in .strtab and the log string lives in .rodata.
# The test binary is the positive control: it must show both strings.

set -u

ARCH="${1:-}"
case "$ARCH" in
    x86|arm) ;;
    *) echo "unsupported ARCH '$ARCH' (use x86 or arm)" >&2; exit 2 ;;
esac

CAPTURE_BIN="${CAPTURE_BIN:-build/$ARCH/lughos-capture.bin}"
TEST_BIN="${TEST_BIN:-build/$ARCH/lughos.bin}"
SYMBOL="test_fault_telemetry"
LOG_TEXT="Testing auditor_fault() emit path"
# A string from a different self-test, so one removed test cannot hide the rest.
WF_TEXT="Workflow tests: %d/6 passed"

fail=0

for bin in "$TEST_BIN" "$CAPTURE_BIN"; do
    if [ ! -f "$bin" ]; then
        echo "FAIL: missing binary $bin" >&2
        fail=1
    fi
done
[ "$fail" -eq 0 ] || exit 1

for needle in "$SYMBOL" "$LOG_TEXT" "$WF_TEXT"; do
    if ! grep -aqF -- "$needle" "$TEST_BIN"; then
        echo "FAIL: instrument cannot see self-test code: '$needle' not in $TEST_BIN" >&2
        fail=1
    fi
done
[ "$fail" -eq 0 ] || exit 1

for needle in "$SYMBOL" "$LOG_TEXT" "$WF_TEXT"; do
    if grep -aqF -- "$needle" "$CAPTURE_BIN"; then
        echo "FAIL: self-test code '$needle' found in $CAPTURE_BIN" >&2
        fail=1
    fi
done
[ "$fail" -eq 0 ] || exit 1

echo "OK: $CAPTURE_BIN holds no self-test code ($ARCH)"
