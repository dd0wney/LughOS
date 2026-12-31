#!/usr/bin/env python3
"""Tests for scripts/check_boot_log.sh: which boot logs pass and which fail.

Run from the repo root:
    python3 scripts/test_check_boot_log.py
Exit 0 = all checks passed.
"""
import os
import subprocess
import sys
import tempfile

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "check_boot_log.sh")

# Stands in for the kernel image: the tally format strings of its test groups.
KERNEL = (b"\x7fELF\x00\x01"
          b"Frame allocator tests: %d/3 passed\n\x00"
          b"Ten step tests: %d/10 passed\n\x00\xff")

GOOD = """\
[00000000] Raw NNG test message sent successfully!
[00000000] Converted LughOS->NNG message sent successfully!
[00000000] Grid alert sent successfully
[00000001] Auditor test: record emitted (check /tmp/lugh_ipc.bin)
[00000002] Task lifecycle test PASS: A=3 B=3 (3 iterations each)
[00000002] Frame test 1 PASS: 3 sequential frames
[00000002] Frame allocator tests: 3/3 passed
[00000002] MMU protection tests: skipped (non-ARM build)
[00000002] Fault telemetry test: 2 records emitted (pabort + dabort_write)
[00000003] Workflow test 2 PASS: step 2 failed, step 1 undone
[00000003] Workflow test 4 PASS: failed undo -> WF_STATUS_FAILED
[00000003] Ten step tests: 10/10 passed
[00000004] NNG pattern tests: PASS (28/28)
[00000004] Update test PASS: all 5 workflow steps committed
Hello from LughOS user mode!
[00000005] User IPC: op=0x00000200 denied/failed (rv=-7)
[00000005] SYS_EXIT: task=6 exit_code=0
[00000005] User task 6 ended, the kernel continues
"""


def without(text):
    lines = GOOD.splitlines(keepends=True)
    kept = [line for line in lines if text not in line]
    assert len(kept) == len(lines) - 1, f"{text!r} must match one line of GOOD"
    return "".join(kept)


def changed(old, new):
    assert GOOD.count(old) == 1, f"{old!r} must occur once in GOOD"
    return GOOD.replace(old, new)


# name, log text, kernel bytes, expected exit status, text the report must hold
GAP = "[log port not ready: 9 bytes lost]\n"

CASES = [
    ("good log", GOOD, KERNEL, 0, ""),
    ("good log with CRLF", GOOD.replace("\n", "\r\n"), KERNEL, 0, ""),
    ("partial group", changed("3/3 passed", "2/3 passed"), KERNEL, 1,
     "Frame allocator tests: 2/3"),
    ("group with no pass", changed("3/3 passed", "0/3 passed"), KERNEL, 1, "0/3"),
    ("1 of 10 is not 10 of 10", changed("10/10", "1/10"), KERNEL, 1, "1/10"),
    ("FAIL line although the tally is full",
     changed("Frame test 1 PASS:", "Frame test 1 FAIL:"), KERNEL, 1,
     "Frame test 1 FAIL:"),
    ("group that never reported", without("Frame allocator tests"), KERNEL, 1,
     "1 of 2 test groups"),
    ("NNG patterns failed",
     changed("PASS (28/28)", "3 FAILED (25/28 passed)"), KERNEL, 1,
     "NNG pattern tests: PASS"),
    ("x86 exception", GOOD + "EXCEPTION 14 (page fault) err=0x0\n", KERNEL, 1,
     "EXCEPTION 14"),
    ("ARM data abort", GOOD + "DABORT: pc=0x0\n", KERNEL, 1, "DABORT:"),
    ("ARM prefetch abort", GOOD + "PABORT: pc=0x0\n", KERNEL, 1, "PABORT:"),
    ("refused copy", GOOD + "[00000004] Security violation in memcpy\n", KERNEL, 1,
     "refused its own access"),
    ("refusal in a test of the check",
     GOOD + "[00000004] Security violation: write attempt to User space at 0x00400000\n",
     KERNEL, 0, ""),
    ("ARM exception with no C handler", GOOD + "EXC:U\n", KERNEL, 1, "EXC:U"),
    ("failed assertion", GOOD + "[00000005] ASSERTION FAILED: ptr at a.c:1\n",
     KERNEL, 1, "ASSERTION FAILED: ptr"),
    ("panic", GOOD + "KERNEL PANIC\n", KERNEL, 1, "PANIC"),
    ("QEMU stopped", GOOD + "qemu: fatal: invalid tss type\n", KERNEL, 1,
     "qemu: fatal"),
    ("claim of a signature", GOOD + "[00000000] Grid alert signature verified\n",
     KERNEL, 1, "false claim"),
    ("claim in other words", GOOD + "Verified the Signature of a grid alert\n",
     KERNEL, 1, "false claim"),
    ("log with a gap", GOOD + GAP, KERNEL, 1,
     "gap in the log"),
    ("boot stopped early", without("Update test PASS"), KERNEL, 1,
     "Update test PASS"),
    ("empty log", "", KERNEL, 1, "Update test PASS"),
    ("kernel with no test groups", GOOD, b"\x7fELF no strings", 1,
     "no test groups"),
] + [
    # The timer interrupt of x86 can write its line into the report of the gap.
    (f"gap, report split at {at}",
     GOOD + GAP[:at] + "[00000064] [PIT] tick 100\n" + GAP[at:], KERNEL, 1,
     "gap in the log") for at in range(1, len(GAP))
] + [
    # Groups that print no tally, so only their success line shows that they ran.
    (f"no result: {line}", without(line), KERNEL, 1, line) for line in (
        "Raw NNG test message sent successfully",
        "Converted LughOS->NNG message sent successfully",
        "Grid alert sent successfully",
        "Auditor test: record emitted",
        "Task lifecycle test PASS",
        "Fault telemetry test: 2 records emitted",
        "Hello from LughOS user mode!",
        "User IPC: op=0x00000200 denied",
        "SYS_EXIT: task=",
        "ended, the kernel continues",
    )
]

# RISC-V runs no user program and skips some groups, but the others must pass.
RISCV_GOOD = """\
[RISCV] Entering kernel main function
[00000000] Raw NNG test message sent successfully!
[00000000] Converted LughOS->NNG message sent successfully!
[00000000] Grid alert sent successfully
[00000000] Auditor test: record emitted (check /tmp/lugh_ipc.bin)
[00000000] IPC enforcement tests: 7/7 passed
[00000000] Task run tests: skipped (no context switch)
[00000000] Message queue tests: 4/4 passed
[00000000] User memory tests: skipped (no MMU support)
[00000000] Fault telemetry test: 2 records emitted (synthetic)
[00000000] NNG pattern tests: PASS (28/28)
[00000000] Update test PASS
[00000000] User program 0: skipped (no MMU support)
[00000000] Entering kernel main loop
"""

def riscv_without(text):
    lines = RISCV_GOOD.splitlines(keepends=True)
    kept = [line for line in lines if text not in line]
    assert len(kept) == len(lines) - 1, f"{text!r} must match one line of RISCV_GOOD"
    return "".join(kept)


RISCV_CASES = [
    ("riscv: good log", RISCV_GOOD, 0, ""),
    ("riscv: empty log", "", 1, "Entering kernel main function"),
    ("riscv: _start did not run", "OpenSBI v1.7\n", 1, "Entering kernel main function"),
    ("riscv: one queue test failed",
     RISCV_GOOD.replace("queue tests: 4/4", "queue tests: 3/4"), 1, "3/4"),
    ("riscv: a group did not run", riscv_without("queue tests: 4/4"), 1,
     "1 of 2 test groups"),
    ("riscv: claim of a signature", RISCV_GOOD + "Update Signature Verified\n", 1,
     "false claim"),
    ("riscv: FAIL line", RISCV_GOOD + "User pointer test 1 FAIL: case 2\n", 1,
     "User pointer test 1 FAIL:"),
] + [
    (f"riscv: no result: {line}", riscv_without(line), 1, line) for line in (
        "Raw NNG test message sent successfully",
        "Converted LughOS->NNG message sent successfully",
        "Grid alert sent successfully",
        "Auditor test: record emitted",
        "Fault telemetry test: 2 records emitted",
        "NNG pattern tests: PASS",
        "Update test PASS",
        "User program 0: skipped (no MMU support)",
        "Entering kernel main loop",
    )
]


def run(*args):
    return subprocess.run([SCRIPT, *args], capture_output=True, text=True,
                          errors="replace", check=False)


def main():
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        log = os.path.join(tmp, "boot.log")
        kernel = os.path.join(tmp, "lughos.bin")
        for name, text, image, status, report in CASES:
            with open(log, "w", encoding="utf-8", newline="") as f:
                f.write(text)
            with open(kernel, "wb") as f:
                f.write(image)
            got = run(log, kernel)
            if got.returncode != status or report not in got.stdout:
                failures.append(f"{name}: exit {got.returncode} (expected {status}), "
                                f"output {got.stdout!r}")
        with open(kernel, "wb") as f:
            f.write(KERNEL)
        for name, text, status, report in RISCV_CASES:
            with open(log, "w", encoding="utf-8") as f:
                f.write(text)
            got = run(log, kernel, "riscv")
            if got.returncode != status or report not in got.stdout:
                failures.append(f"{name}: exit {got.returncode} (expected {status}), "
                                f"output {got.stdout!r}")
            # The short list is for RISC-V only.
            if run(log, kernel).returncode != 1:
                failures.append(f"{name}: passed as another architecture")
        for name, args in (("missing log", (os.path.join(tmp, "none"), kernel)),
                           ("missing kernel", (log, os.path.join(tmp, "none"))),
                           ("no arguments", ())):
            got = run(*args)
            if got.returncode != 1:
                failures.append(f"{name}: exit {got.returncode} (expected 1)")

    if failures:
        print("FAIL:")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"PASS: all {len(CASES) + len(RISCV_CASES) + 3} boot-log checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
