#!/usr/bin/env python3
"""Test that a serial port that is never ready does not stop the kernel.

Run from the repo root after `make ARCH`, with the toolchain installed for arm:
    python3 scripts/test_stuck_port.py x86
Exit 0 = the kernel ran its tests and its main loop, and counted what it lost.
The limit for one boot is LUGHOS_TEST_TIMEOUT seconds (default 60).

x86: the port ends in a pipe that is full, so the serial chip of QEMU is never
ready. Later the test empties the pipe, and the port must work again.
arm: the serial chip of QEMU does not do this. It stops the whole machine until
the pipe has room. So the test builds a kernel in which the chip never looks
ready. tests/host/test_serial.c tests what occurs when a port works again.
"""
import fcntl
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPTS)
from read_telemetry import MAGIC, RECORD_SIZE, parse_record  # noqa: E402
from test_user_isolation import (  # noqa: E402
    BOOT_LIMIT_S, QEMU, REC_HEARTBEAT, REC_TASK_CREATE, SOURCES, build, read)

REC_OVERFLOW, LOST_AT_PORT = 1, 1
F_SETPIPE_SZ = 1031     # fcntl.F_SETPIPE_SZ needs Python 3.10
LAST_LINE = "ended, the kernel continues"
READY = "return (*(volatile uint32_t *)(port_base[port] + 0x18u)"


def full_pipe(path):
    """Make the pipe for a QEMU chardev and fill it. Return it, and its size."""
    os.mkfifo(path + ".in")
    os.mkfifo(path + ".out")
    pipe = os.open(path + ".out", os.O_RDWR | os.O_NONBLOCK)
    fcntl.fcntl(pipe, F_SETPIPE_SZ, 4096)
    size = 0
    for block in (b"#" * 4096, b"#"):
        try:
            while True:
                size += os.write(pipe, block)
        except BlockingIOError:
            pass
    return pipe, size


def drain(pipe, enough):
    """Read the pipe until enough(data) is true, or until the time limit."""
    data = b""
    deadline = time.monotonic() + BOOT_LIMIT_S
    while time.monotonic() < deadline and not enough(data):
        try:
            data += os.read(pipe, 65536)
        except BlockingIOError:
            time.sleep(0.05)
    return data


def parse(stream):
    return [parse_record(stream[at:at + RECORD_SIZE])
            for at in range(0, len(stream) - RECORD_SIZE + 1, RECORD_SIZE)]


def heartbeats(records):
    return sum(r["type"] == REC_HEARTBEAT for r in records)


def check_log(arch, kernel, path):
    """Return what is wrong in the log of a boot with a stuck audit port."""
    result = subprocess.run([os.path.join(SCRIPTS, "check_boot_log.sh"), path, kernel, arch],
                            capture_output=True, text=True, check=False)
    return [f"boot log: {line}" for line in result.stdout.splitlines()] \
        if result.returncode else []


def check_audit_after(records):
    """Return what is wrong in the records of an audit port that works again."""
    if any(r["magic"] != MAGIC for r in records):
        return ["the audit stream holds a cut record"]
    kinds = [r["type"] for r in records[:2]]
    if kinds != [REC_TASK_CREATE, REC_OVERFLOW] or records[0]["operation"] != 1:
        return [f"the stream starts with types {kinds}, not with task 1 and an OVERFLOW"]
    if records[1]["protocol"] != LOST_AT_PORT or records[1]["operation"] < 100:
        return [f"{records[1]['operation']} records lost, source {records[1]['protocol']}"]
    if any(r["type"] == REC_OVERFLOW and r["protocol"] == LOST_AT_PORT for r in records[2:]):
        return ["the port lost records after it worked again"]
    return [] if heartbeats(records) >= 2 else ["no heartbeats after the port worked again"]


def check_log_after(text):
    """Return what is wrong in the log of a log port that works again."""
    report = re.search(r"\n\[log port not ready: (\d+) bytes lost\]\n\[[0-9a-f]{8}\] ", text)
    if not report:
        return [f"the log does not count its lost bytes: {text[:200]!r}"]
    return [] if int(report.group(1)) > 1000 else [f"only {report.group(1)} bytes lost"]


def never_ready(arch, tmp, stuck):
    """Build a kernel in which one port never looks ready. Return its tree."""
    tree = os.path.join(tmp, "tree")
    os.mkdir(tree)
    for source in SOURCES:
        copy = shutil.copytree if os.path.isdir(source) else shutil.copy2
        copy(source, os.path.join(tree, source))
    path = os.path.join(tree, "kernel/drivers/serial.c")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if text.count(READY) != 1:
        raise RuntimeError(f"cannot edit {path}")
    port = {"log": "SERIAL_LOG", "audit": "SERIAL_AUDIT"}[stuck]
    with open(path, "w", encoding="utf-8") as f:
        f.write(text.replace(READY, READY.replace("return", f"return port != {port} &&")))
    build(arch, tree)
    return tree


def attempt(arch, stuck):
    """Boot with one stuck port. Return the reasons why the result is wrong."""
    with tempfile.TemporaryDirectory() as tmp:
        tree = "." if arch == "x86" else never_ready(arch, tmp, stuck)
        kernel = os.path.join(tree, f"build/{arch}/lughos.bin")
        pipe, junk = full_pipe(f"{tmp}/pipe")
        other = f"{tmp}/other"
        bad = "chardev:stuck" if arch == "x86" else "null"
        ports = [bad, f"file:{other}"] if stuck == "log" else [f"file:{other}", bad]
        qemu = subprocess.Popen(
            QEMU[arch] + ["-kernel", kernel, "-initrd", f"{tree}/build/{arch}/user_hello",
                          "-display", "none", "-monitor", "none", "-no-reboot",
                          "-chardev", f"pipe,id=stuck,path={tmp}/pipe",
                          "-serial", ports[0], "-serial", ports[1]],
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            # The port that works shows how far the kernel came.
            done = (lambda: heartbeats(parse(read(other))) >= 2) if stuck == "log" \
                else (lambda: LAST_LINE.encode() in read(other))
            deadline = time.monotonic() + BOOT_LIMIT_S
            while not done():
                if time.monotonic() > deadline or qemu.poll() is not None:
                    return [f"the kernel stopped; the other port has "
                            f"{len(read(other))} bytes: {read(other)[-100:]!r}"]
                time.sleep(0.1)

            wrong = []
            if stuck == "audit":
                wrong += check_log(arch, kernel, other)
            elif any(r["magic"] != MAGIC for r in parse(read(other))):
                wrong.append("the audit stream is damaged")
            if arch == "x86" and stuck == "audit":
                stream = drain(pipe, lambda d: heartbeats(parse(d[junk:])) >= 2)
                wrong += check_audit_after(parse(stream[junk:]))
            elif arch == "x86":
                stream = drain(pipe, lambda d: re.search(rb"lost\]\n\[\w{8}\] ", d))
                wrong += check_log_after(stream[junk:].decode(errors="replace"))
            return wrong
        finally:
            qemu.kill()
            qemu.wait()
            os.close(pipe)


def main(arch):
    ports = ("log", "audit")
    with ThreadPoolExecutor() as pool:
        results = pool.map(lambda stuck: attempt(arch, stuck), ports)
        failures = [f"{stuck} port: {reason}" for stuck, reasons in zip(ports, results)
                    for reason in reasons]
    if failures:
        print(f"FAIL ({arch}):")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"PASS: a stuck port does not stop the kernel ({arch})")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in QEMU:
        sys.exit(f"usage: {sys.argv[0]} {{{'|'.join(QEMU)}}}")
    sys.exit(main(sys.argv[1]))
