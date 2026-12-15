#!/usr/bin/env bash
# Check that the capture build holds no boot self-test code and emits a clean stream.
#
# Usage: scripts/check_capture_build.sh ARCH   (ARCH = x86 or arm)
# Env:   CAPTURE_BIN, TEST_BIN override the default binary paths.
#        LUGHOS_TEST_TIMEOUT sets the per-boot limit (default 40s).
#        SKIP_BINARY_CHECK=1 skips the binary check. Only the negative proof
#        of the boot check uses it (see check_boot). Never set it in CI.
# Exit:  0 = all checks pass, 1 = a check failed, 2 = unsupported ARCH.
#
# This script does not call make. The CI test job has no cross toolchain,
# so it checks the bytes of the ELF files with grep, not with nm. The
# symbol name lives in .strtab and the log string lives in .rodata.
# The test binary is the positive control: it must show all the strings.
#
# The boot check runs both binaries under QEMU. The console is the first
# -serial and the auditor stream is the second. QEMU's exit status is
# ignored and the logs decide, as in run_unit_tests.sh. The ARM kernel idles
# until timeout kills it. The x86 kernel does not: QEMU stops at once with
# "qemu: fatal: invalid tss type" (SIGABRT, exit 134) at the first switch to
# user mode. That is a kernel defect outside this check; every record before
# the switch is already in the capture.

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

TIMEOUT="${LUGHOS_TEST_TIMEOUT:-40}"
INITRD="build/$ARCH/user_hello"
LOGDIR="test-logs"
FORBID_PATTERN="EXCEPTION [0-9]+|PANIC|DABORT:|PABORT:"
SELFTEST_MARK="PASS|FAIL"

fail=0

# A negative check passes only when grep exits 1 (no match). Exit 0 is a hit.
# Exit 2 is a read error: the file is missing or unreadable, and that must not
# count as "no match". Usage: absent PATTERN_KIND PATTERN FILE; PATTERN_KIND is
# -F or -E. Return 0 = absent, 1 = present, 2 = grep error (message printed).
absent() {
    local kind="$1" pattern="$2" file="$3" rc
    grep -a -q "$kind" -- "$pattern" "$file"
    rc=$?
    case "$rc" in
        1) return 0 ;;
        0) return 1 ;;
        *) echo "FAIL: grep could not read $file (exit $rc)" >&2; return 2 ;;
    esac
}

check_binaries() {
    local bin needle
    for bin in "$TEST_BIN" "$CAPTURE_BIN"; do
        if [ ! -f "$bin" ]; then
            echo "FAIL: missing binary $bin" >&2
            fail=1
        fi
    done
    [ "$fail" -eq 0 ] || return 1

    for needle in "$SYMBOL" "$LOG_TEXT" "$WF_TEXT"; do
        if ! grep -aqF -- "$needle" "$TEST_BIN"; then
            echo "FAIL: instrument cannot see self-test code: '$needle' not in $TEST_BIN" >&2
            fail=1
        fi
    done
    [ "$fail" -eq 0 ] || return 1

    for needle in "$SYMBOL" "$LOG_TEXT" "$WF_TEXT"; do
        absent -F "$needle" "$CAPTURE_BIN"
        case $? in
            0) ;;
            1) echo "FAIL: self-test code '$needle' found in $CAPTURE_BIN" >&2; fail=1 ;;
            *) fail=1 ;;
        esac
    done
    [ "$fail" -eq 0 ] || return 1

    echo "OK: $CAPTURE_BIN holds no self-test code ($ARCH)"
}

# boot KERNEL LOG TEL ERR: run one kernel, console to LOG, auditor stream to
# TEL, QEMU stderr to ERR.
boot() {
    local kernel="$1" log="$2" tel="$3" err="$4"
    # The brace group hides bash's "Aborted" job message from the x86 QEMU
    # abort described at the top. QEMU's own message stays in $err.
    : > "$log"
    : > "$tel"
    case "$ARCH" in
        x86)
            { timeout "$TIMEOUT" qemu-system-i386 \
                -kernel "$kernel" -initrd "$INITRD" \
                -display none -monitor none -no-reboot \
                -serial "file:$log" -serial "file:$tel" \
                > /dev/null 2> "$err" < /dev/null; } 2> /dev/null
            ;;
        arm)
            timeout "$TIMEOUT" qemu-system-arm \
                -M versatilepb \
                -kernel "$kernel" -initrd "$INITRD" \
                -nographic \
                -serial "file:$log" -serial "file:$tel" \
                > /dev/null 2> "$err" < /dev/null
            ;;
    esac
}

check_boot() {
    local cap_log="$LOGDIR/capture_${ARCH}_capture.log"
    local cap_tel="$LOGDIR/capture_${ARCH}_capture.bin"
    local tst_log="$LOGDIR/capture_${ARCH}_test.log"
    local tst_tel="$LOGDIR/capture_${ARCH}_test.bin"
    local needle

    mkdir -p "$LOGDIR"
    local cap_err="$LOGDIR/capture_${ARCH}_capture.qemu.err"
    local tst_err="$LOGDIR/capture_${ARCH}_test.qemu.err"
    boot "$CAPTURE_BIN" "$cap_log" "$cap_tel" "$cap_err"
    boot "$TEST_BIN" "$tst_log" "$tst_tel" "$tst_err"

    for needle in "boot self-tests: disabled (capture build)" "user_init_task ready"; do
        if ! grep -aqF -- "$needle" "$cap_log"; then
            echo "FAIL: '$needle' not in $cap_log" >&2
            fail=1
        fi
    done
    absent -E "$FORBID_PATTERN" "$cap_log"
    case $? in
        0) ;;
        1) echo "FAIL: $cap_log matches $(grep -aoE "$FORBID_PATTERN" "$cap_log" | head -1)" >&2; fail=1 ;;
        *) fail=1 ;;
    esac

    # This check catches a future self-test that the three string needles and
    # the three stream fingerprints do not know. Every current self-test prints
    # PASS or FAIL, so the capture console must hold neither.
    absent -E "$SELFTEST_MARK" "$cap_log"
    case $? in
        0) ;;
        1) echo "FAIL: $cap_log matches the self-test marker '$SELFTEST_MARK': $(grep -aoE "$SELFTEST_MARK" "$cap_log" | head -1)" >&2; fail=1 ;;
        *) fail=1 ;;
    esac
    # Positive control for the marker: the test console must match it.
    if ! grep -aqE -- "$SELFTEST_MARK" "$tst_log"; then
        echo "FAIL: instrument cannot see the self-test marker '$SELFTEST_MARK' in $tst_log" >&2
        fail=1
    fi

    # Positive control for the log path: the test boot must show its self-test.
    if ! grep -aqF -- "Fault telemetry test: 2 records emitted" "$tst_log"; then
        echo "FAIL: instrument cannot see self-test output: marker not in $tst_log" >&2
        fail=1
    fi

    if ! python3 scripts/check_capture_stream.py "$cap_tel" --expect clean; then
        echo "FAIL: $cap_tel is not a clean stream" >&2
        fail=1
    fi
    if ! python3 scripts/check_capture_stream.py "$tst_tel" --expect staged; then
        echo "FAIL: $tst_tel is not a staged stream (positive control)" >&2
        fail=1
    fi
    if [ "$fail" -ne 0 ]; then
        # A QEMU start-up error explains an empty log, so show it.
        local err
        for err in "$cap_err" "$tst_err"; do
            if [ -s "$err" ]; then
                echo "--- QEMU stderr: $err" >&2
                cat "$err" >&2
            fi
        done
        return 1
    fi

    echo "OK: $ARCH capture boot is clean and the test boot is staged"
}

# The binary check fails first when CAPTURE_BIN is a test binary, so it
# hides the boot check from the negative proof. SKIP_BINARY_CHECK=1 lets the
# proof reach the boot check. It is for that proof only.
if [ "${SKIP_BINARY_CHECK:-0}" = "1" ]; then
    echo "WARNING: SKIP_BINARY_CHECK=1, the binary check is OFF. Use this only to prove the boot check can fail." >&2
else
    check_binaries || exit 1
fi
check_boot || exit 1
