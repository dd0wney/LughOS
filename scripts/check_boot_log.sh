#!/bin/bash
# Decide from its boot log whether a kernel passed its self-tests.
#
# Usage: check_boot_log.sh BOOT_LOG KERNEL_IMAGE [riscv]
# Exit 0 = passed. Exit 1 = failed or cannot tell; stdout gives each reason.
#
# The boot log is the only evidence, because QEMU's exit status says nothing
# about the tests: a healthy kernel runs until the timeout kills it.

set -u

LOG="${1:-}"
KERNEL="${2:-}"
ARCH="${3:-}"

# Groups that print no "N/M passed" tally. Several return early on an error
# without printing FAIL, so the absence of the success line is the failure.
REQUIRED_LINES=(
    "Raw NNG test message sent successfully"
    "Converted LughOS->NNG message sent successfully"
    "Grid alert sent successfully"
    "Auditor test: record emitted"
    "Task lifecycle test PASS"
    "Fault telemetry test: 2 records emitted"
    "NNG pattern tests: PASS"
    "Update test PASS"
    # The user program after the tests. It prints, may not send a privileged
    # message, and exits. Then the kernel must get the CPU back.
    "Hello from LughOS user mode!"
    "User IPC: op=0x00000200 denied"
    "SYS_EXIT: task="
    "ended, the kernel continues"
)

# RISC-V has no task switch and no MMU support, so it runs no user program, and the
# tests that need them print "skipped". All others must pass there too.
if [ "${ARCH}" = "riscv" ]; then
    REQUIRED_LINES=(
        "[RISCV] Entering kernel main function"
        "Raw NNG test message sent successfully"
        "Converted LughOS->NNG message sent successfully"
        "Grid alert sent successfully"
        "Auditor test: record emitted"
        "Fault telemetry test: 2 records emitted"
        "NNG pattern tests: PASS"
        "Update test PASS"
        "User program 0: skipped (no MMU support)"
        "Entering kernel main loop"
    )
fi

# x86 isr.c, ARM abort_diag.c, ARM exceptions.S (EXC:<code>) and assert.c, and
# QEMU itself when the guest leaves the CPU in a state that it cannot continue.
ABORT_PATTERN='(EXCEPTION [0-9]+|PANIC|DABORT|PABORT|EXC:|ASSERTION FAILED|qemu: fatal)'

for file in "${LOG}" "${KERNEL}"; do
    if [ ! -r "${file}" ]; then
        echo "cannot read '${file}' (usage: $0 BOOT_LOG KERNEL_IMAGE)"
        exit 1
    fi
done

failed=0
fail() {
    echo "$1"
    failed=1
}

abort=$(grep -aoE -m1 "${ABORT_PATTERN}.*" "${LOG}")
if [ -n "${abort}" ]; then
    fail "kernel aborted: ${abort}"
fi

# A failure could be in the part that is not there. Look for each end of the
# report, because the timer interrupt of x86 can write its line into the middle.
while IFS= read -r line; do
    fail "gap in the log: ${line}"
done < <(grep -aE '\[log port|bytes lost\]' "${LOG}")

# The security module refused a memcpy or a similar call of the kernel itself. The
# caller continues with wrong data, also in a test that then passes.
while IFS= read -r line; do
    fail "the kernel refused its own access: ${line}"
done < <(grep -a 'Security violation in ' "${LOG}")

# The kernel has no signatures, so no line can say anything true about one.
# The first real signature must change this rule.
while IFS= read -r line; do
    fail "false claim: ${line}"
done < <(grep -ai 'signature' "${LOG}")

for line in "${REQUIRED_LINES[@]}"; do
    if ! grep -aqF -- "${line}" "${LOG}"; then
        fail "missing line: ${line}"
    fi
done

while IFS= read -r line; do
    fail "failed test: ${line}"
done < <(grep -aE 'FAIL:' "${LOG}")

# "N/M passed" with N != M.
while IFS= read -r line; do
    fail "partial group: ${line}"
done < <(grep -aE 'tests: [0-9]+/[0-9]+ passed' "${LOG}" \
    | grep -avE 'tests: ([0-9]+)/\1 passed')

# A group that never ran prints nothing at all. The kernel image holds one
# format string for each group, so it says how many tallies to expect, and a
# new group needs no change here.
expected=$(grep -aoE 'tests: %d/[0-9]+ passed' "${KERNEL}" | wc -l)
reported=$(grep -acE 'tests: [0-9]+/[0-9]+ passed' "${LOG}")
if [ "${expected}" -eq 0 ]; then
    fail "the kernel image contains no test groups"
elif [ "${reported}" -ne "${expected}" ]; then
    fail "${reported} of ${expected} test groups reported a result"
fi

exit "${failed}"
