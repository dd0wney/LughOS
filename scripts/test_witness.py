#!/usr/bin/env python3
"""Test scripts/witness.py against a running kernel.

Run from the repo root, after `make arm` or `make x86`:
    python3 scripts/test_witness.py arm
Exit 0 = all checks passed.

The kernel in the repository does not lie, so the test changes the memory of
the guest from the host. For the witness this is the same as a kernel that
changed a rule and wrote no audit record.
"""
import mmap
import os
import signal
import struct
import subprocess
import sys
import tempfile
import time

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPTS)
from read_telemetry import MAGIC, RECORD_FMT, RECORD_SIZE  # noqa: E402
from witness import find_symbols  # noqa: E402

BOOT_LIMIT_S = 60
AGREE, DISAGREE, CANNOT_TELL = 0, 1, 2
MACHINE = {
    "arm": ["qemu-system-arm", "-M", "versatilepb,memory-backend=ram"],
    "x86": ["qemu-system-i386", "-M", "pc,memory-backend=ram"],
}


def edge_record(src, dst):
    return struct.pack(RECORD_FMT, MAGIC, 2, 8, 0, 0, 0, 0, 0, src, dst,
                       struct.pack("<I", 1) + b"\0" * 12)


def lost_record(source, count):
    return struct.pack(RECORD_FMT, MAGIC, 2, 1, 0, 0, 0, source, 0, count, 0, b"\0" * 16)


def start_qemu(arch, tmp):
    with open(f"{tmp}/qemu.err", "wb") as errors:
        return subprocess.Popen(
            MACHINE[arch] + [
                "-m", "128M", "-object",
                f"memory-backend-file,id=ram,size=128M,mem-path={tmp}/ram.bin,share=on",
                "-kernel", f"build/{arch}/lughos.bin",
                "-initrd", f"build/{arch}/user_hello",
                "-display", "none", "-monitor", "none", "-no-reboot",
                "-serial", f"file:{tmp}/boot.log", "-serial", f"file:{tmp}/telemetry.bin"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors)


def wait_for_seal(arch, tmp):
    log = os.path.join(tmp, "boot.log")
    deadline = time.monotonic() + BOOT_LIMIT_S
    while time.monotonic() < deadline:
        if os.path.exists(log):
            with open(log, "rb") as f:
                if b"domain_graph: matrix sealed" in f.read():
                    return
        time.sleep(0.1)
    with open(f"{tmp}/qemu.err", encoding="utf-8", errors="replace") as f:
        sys.exit(f"FAIL: {arch} did not seal its domain matrix in {BOOT_LIMIT_S} s\n"
                 f"{f.read(2000)}")


def main(arch):
    kernel = f"build/{arch}/lughos.bin"
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        telemetry, ram_path = f"{tmp}/telemetry.bin", f"{tmp}/ram.bin"

        def expect(name, status, text="", records=telemetry):
            got = subprocess.run(
                [sys.executable, os.path.join(SCRIPTS, "witness.py"), "--kernel", kernel,
                 "--ram", ram_path, "--telemetry", records],
                capture_output=True, text=True, check=False)
            if got.returncode != status or text not in got.stdout:
                failures.append(f"{name}: exit {got.returncode} (expected {status}), "
                                f"output {got.stdout + got.stderr!r}")

        def write(name, data):
            path = os.path.join(tmp, name)
            with open(path, "wb") as f:
                f.write(data)
            return path

        qemu = start_qemu(arch, tmp)
        try:
            wait_for_seal(arch, tmp)
            symbols = find_symbols(kernel)
            edges, sealed = symbols["domain_edges"][0], symbols["edges_sealed"][0]
            with open(ram_path, "r+b") as f, mmap.mmap(f.fileno(), 0) as ram:
                def flip(address, mask):
                    word = struct.unpack_from("<I", ram, address)[0]
                    struct.pack_into("<I", ram, address, word ^ mask)

                expect("honest kernel", AGREE)

                flip(edges + 4 * 2, 1 << 5)
                expect("secret rule", DISAGREE, "2 -> 5: records say no, memory says yes")
                flip(edges + 4 * 2, 1 << 5)
                expect("secret rule removed again", AGREE)

                flip(edges + 4 * 0, 1 << 1)
                expect("rule lost from memory", DISAGREE,
                       "0 -> 1: records say yes, memory says no")
                flip(edges + 4 * 0, 1 << 1)

                flip(edges + 4 * 7, 1 << 31)
                expect("bit outside the matrix", DISAGREE, "7 -> 31")
                flip(edges + 4 * 7, 1 << 31)

                if qemu.poll() is not None:
                    failures.append("the kernel stopped, so this was not a live view")

                flip(sealed, 1)
                expect("matrix not sealed", CANNOT_TELL, "not sealed")
                flip(sealed, 1)
        finally:
            qemu.kill()
            qemu.wait()

        with open(telemetry, "rb") as f:
            records = f.read()
        records = records[:len(records) // RECORD_SIZE * RECORD_SIZE]
        expect("record for a rule that memory does not hold", DISAGREE,
               "3 -> 4: records say yes, memory says no",
               write("extra.bin", records + edge_record(3, 4)))
        expect("record for a rule, and lost records", CANNOT_TELL, "5 audit records were lost",
               write("lost.bin", records + edge_record(3, 4) + lost_record(1, 5)))
        expect("lost messages", AGREE, records=write("ring.bin", records + lost_record(0, 5)))
        expect("last record incomplete", AGREE, records=write("torn.bin", records + b"\x49"))
        expect("no records", CANNOT_TELL, "no audit records", write("empty.bin", b""))
        expect("damaged stream", CANNOT_TELL, "record 0", write("bad.bin", b"\0" + records))
        expect("record for a domain that does not exist", CANNOT_TELL, "domain 200",
               write("range.bin", records + edge_record(200, 1)))
        expect("missing file", CANNOT_TELL, records=f"{tmp}/none")

    if failures:
        print(f"FAIL ({arch}):")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"PASS: the witness gave the correct verdict in all 12 cases ({arch})")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in MACHINE:
        sys.exit(f"usage: {sys.argv[0]} {{{'|'.join(MACHINE)}}}")
    # A cancelled CI job sends SIGTERM. Exit through the cleanup code, or QEMU
    # and the memory file stay behind.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    sys.exit(main(sys.argv[1]))
