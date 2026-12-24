#!/bin/bash
# Decide from its boot log whether a kernel passed its self-tests.
#
# Usage: check_boot_log.sh BOOT_LOG KERNEL_IMAGE
# Exit 0 = passed. Exit 1 = failed or cannot tell; stdout gives each reason.
#
# The boot log is the only evidence, because QEMU's exit status says nothing
# about the tests. ARM idles until the timeout kills it. x86 stops with
# "qemu: fatal: invalid tss type" at the first system call from user mode,
# after the tests; that is a known kernel defect which this does not report.

set -u

LOG="${1:-}"
KERNEL="${2:-}"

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
)

# x86 isr.c, ARM abort_diag.c, ARM exceptions.S (EXC:<code>) and assert.c.
ABORT_PATTERN='(EXCEPTION [0-9]+|PANIC|DABORT|PABORT|EXC:|ASSERTION FAILED)'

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
