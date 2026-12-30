#!/usr/bin/env python3
"""The witness: does the memory of the kernel agree with its own audit records?

The audit records are what the kernel says about itself, so a compromised
kernel can leave something out. This script reads the memory of the guest from
the host, where the kernel has no control, and compares the two.

It checks the domain matrix, which decides which domain may reach which. It
rebuilds the matrix from the DOMAIN_EDGE records and compares every bit with
the matrix in memory.

A mismatch shows that the records are not the truth. A match is evidence, not
proof: the script looks at one structure, at one moment. It also trusts you to
give it the kernel, the memory and the records of the same boot.

Start QEMU with the memory of the guest in a file that the host can read:
    -M versatilepb,memory-backend=ram -m 128M
    -object memory-backend-file,id=ram,size=128M,mem-path=ram.bin,share=on
    -serial file:boot.log -serial file:telemetry.bin
then, while the kernel runs:
    python3 scripts/witness.py --kernel build/arm/lughos.bin \\
        --ram ram.bin --telemetry telemetry.bin

Exit 0 = they agree. Exit 1 = they do not. Exit 2 = cannot tell.
"""
import argparse
import mmap
import struct
import subprocess
import sys

from read_telemetry import MAGIC, RECORD_SIZE, parse_record, records_lost

REC_DOMAIN_EDGE = 8
WORD = struct.Struct("<I")


class CannotTell(Exception):
    """The evidence is missing or damaged, so there is no verdict."""


def find_symbols(kernel):
    """Return {name: (address, size)} for the data objects of an ELF kernel."""
    # readelf, because unlike nm it reads the ELF files of every architecture.
    result = subprocess.run(["readelf", "-sW", kernel],
                            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise CannotTell(f"readelf: {result.stderr.strip()}")
    symbols = {}
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) == 8 and fields[3] == "OBJECT":
            symbols[fields[7]] = (int(fields[1], 16), int(fields[2], 0))
    return symbols


def matrix_from_records(stream, domains):
    """Rebuild the matrix from what the kernel reported."""
    rows = [1 << domain for domain in range(domains)]   # each reaches itself
    count = len(stream) // RECORD_SIZE     # a live stream can end mid-record
    if count == 0:
        raise CannotTell("no audit records")
    for i in range(count):
        record = parse_record(stream[i * RECORD_SIZE:(i + 1) * RECORD_SIZE])
        if record["magic"] != MAGIC:
            raise CannotTell(f"audit record {i} is damaged")
        if records_lost(record):
            raise CannotTell(f"{records_lost(record)} audit records were lost")
        if record["type"] != REC_DOMAIN_EDGE:
            continue
        src, dst = record["operation"], record["checksum"]
        if src >= domains or dst >= domains:
            raise CannotTell(f"audit record {i} names domain {max(src, dst)}")
        added = WORD.unpack_from(bytes.fromhex(record["payload_hash"]))[0]
        if added:
            rows[src] |= 1 << dst
        else:
            rows[src] &= ~(1 << dst)
    return rows


def matrix_from_memory(ram_path, symbols):
    """Read the matrix that the kernel really uses.

    The kernel maps its own data one to one, so a symbol address is also the
    physical address, and that is the offset in the file.
    """
    for name in ("domain_edges", "edges_sealed"):
        if name not in symbols:
            raise CannotTell(f"the kernel has no symbol '{name}'")
    address, size = symbols["domain_edges"]
    with open(ram_path, "rb") as f, \
            mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as ram:
        # Until the seal, a rule can be in memory just before its record is out.
        if WORD.unpack_from(ram, symbols["edges_sealed"][0])[0] == 0:
            raise CannotTell("the domain matrix is not sealed yet")
        return list(struct.unpack_from(f"<{size // WORD.size}I", ram, address))


def compare(kernel, ram_path, telemetry_path):
    """Return one line for each rule on which records and memory disagree."""
    in_memory = matrix_from_memory(ram_path, find_symbols(kernel))
    with open(telemetry_path, "rb") as f:
        in_records = matrix_from_records(f.read(), len(in_memory))
    answer = ("no", "yes")
    return [f"rule {src} -> {dst}: records say {answer[told >> dst & 1]}, "
            f"memory says {answer[seen >> dst & 1]}"
            for src, (told, seen) in enumerate(zip(in_records, in_memory))
            for dst in range(32) if (told ^ seen) >> dst & 1]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--kernel", required=True, help="the ELF image that runs")
    ap.add_argument("--ram", required=True, help="the memory of the guest")
    ap.add_argument("--telemetry", required=True, help="the audit records")
    args = ap.parse_args()
    try:
        mismatches = compare(args.kernel, args.ram, args.telemetry)
    except (CannotTell, OSError, ValueError, struct.error) as error:
        print(f"CANNOT TELL: {error}")
        return 2
    for mismatch in mismatches:
        print(f"MISMATCH: {mismatch}")
    if mismatches:
        print("The audit records are not the truth.")
        return 1
    print("The audit records and the memory agree.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
