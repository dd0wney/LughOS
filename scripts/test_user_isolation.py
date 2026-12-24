#!/usr/bin/env python3
"""Test that a user program cannot read or write the memory of the kernel.

Run from the repo root, with the toolchain of the architecture installed:
    python3 scripts/test_user_isolation.py x86
Exit 0 = the CPU stopped every attempt.

A kernel with a hostile user program is built in a temporary copy of the tree,
once for each attempt, because the first fault stops the whole system.
"""
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

BOOT_LIMIT_S = 60
SOURCES = ("Makefile", "include", "kernel", "lib", "scripts", "services", "user")

HOSTILE = """\
#include "../lib/user.h"
int main(void) {
    print("hostile: before\\n");
    %s;
    print("hostile: after\\n");
    return 0;
}
"""

ATTEMPT = {
    "read": "(void)*(volatile unsigned int *){}",
    "write": "*(volatile unsigned int *){} = 0x41414141u",
}

# QEMU command, the first address of the kernel image, and what the report of
# the fault must hold. On x86, cs=0x1b is ring 3.
ARCH = {
    "x86": (["qemu-system-i386"], "0x00100000",
            ("EXCEPTION 14 (Page Fault)", "cs=0x0000001b", "cr2={}")),
    "arm": (["qemu-system-arm", "-M", "versatilepb"], "0x00010000",
            ("DABORT: ", "va={}")),
}
HEAP = "0x00800000"
# The last word of user memory, as the positive control.
USER = "0x007ffffc"

# Set when the test must end early. The threads would otherwise wait for their
# QEMU until the time limit.
stopping = threading.Event()


def boot(arch, tree):
    """Boot the kernel in tree and return its log when the program is done."""
    log = os.path.join(tree, "boot.log")
    qemu = subprocess.Popen(
        ARCH[arch][0] + ["-kernel", f"build/{arch}/lughos.bin", "-display", "none",
                         "-monitor", "none", "-no-reboot", "-serial", f"file:{log}"],
        cwd=tree, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL)
    text = ""
    try:
        deadline = time.monotonic() + BOOT_LIMIT_S
        while time.monotonic() < deadline and not stopping.wait(0.2):
            if os.path.exists(log):
                with open(log, encoding="utf-8", errors="replace") as f:
                    text = f.read()
            after = text.partition("hostile: before")[2]
            if any(mark in after for mark in ("SYS_EXIT", "EXCEPTION", "DABORT")):
                time.sleep(0.2)     # let the line that has the mark end
                with open(log, encoding="utf-8", errors="replace") as f:
                    return f.read()
    finally:
        qemu.kill()
        qemu.wait()
    return text


def attempt(arch, action, address, tmp):
    """Let a user program use address. Return the log after it began."""
    tree = os.path.join(tmp, f"{action}-{address}")
    os.mkdir(tree)
    for source in SOURCES:
        if os.path.isdir(source):
            shutil.copytree(source, os.path.join(tree, source))
        else:
            shutil.copy2(source, tree)
    with open(os.path.join(tree, "user/tests/hello.c"), "w", encoding="utf-8") as f:
        f.write(HOSTILE % ATTEMPT[action].format(address))
    build = subprocess.run(["make", arch], cwd=tree, capture_output=True, text=True,
                           check=False)
    if build.returncode != 0:
        return f"build failed: {build.stderr[-500:]}"
    _, began, after = boot(arch, tree).partition("hostile: before")
    return after if began else "the user program did not start"


def main(arch):
    _, kernel, report = ARCH[arch]
    attempts = [(action, address) for action in ATTEMPT
                for address in (kernel, HEAP, USER)]
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor() as pool:
        logs = list(pool.map(lambda a: attempt(arch, *a, tmp), attempts))
    failures = []
    for (action, address), log in zip(attempts, logs):
        passed = "hostile: after" in log
        faulted = any(all(part.format(address) in line for part in report)
                      for line in log.splitlines())
        if (passed, faulted) != ((True, False) if address == USER else (False, True)):
            failures.append(f"{action} {address}: passed={passed} faulted={faulted}, "
                            f"log {log[:300]!r}")

    if failures:
        print(f"FAIL ({arch}):")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"PASS: a user program can use its own memory, not that of the kernel ({arch})")
    return 0


def stop(*_):
    stopping.set()
    sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ARCH:
        sys.exit(f"usage: {sys.argv[0]} {{{'|'.join(ARCH)}}}")
    # A cancelled CI job sends SIGTERM. Exit through the cleanup code.
    signal.signal(signal.SIGTERM, stop)
    sys.exit(main(sys.argv[1]))
