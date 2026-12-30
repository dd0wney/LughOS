#!/usr/bin/env python3
"""Classify a LughOS telemetry capture as clean or staged.

A clean capture has the kernel_task backfill record and no staged record.
The backfill is the TASK_CREATE that task_emit_kernel_create_event() emits
first on each boot. Its presence shows the auditor path worked for this boot.
It also has no record that the serial port lost, because a gap is no real traffic.
A staged capture has a FAULT 0xDEAD0000, a FAULT 0xCAFE0000, a DOMAIN_EDGE and
a RING_DAMAGED. These come from the self-tests, not from real traffic.

Usage:
    python3 scripts/check_capture_stream.py FILE --expect {clean,staged}

Exit 0 = expectation met. Exit 1 = not met, or FILE unreadable.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from read_telemetry import (  # noqa: E402
    MAGIC, RECORD_SIZE, TASK_PARENT_NONE, _unpack_le32, parse_record, records_lost)

REC_TASK_CREATE = 4
REC_DOMAIN_EDGE = 8
REC_FAULT = 9
REC_RING_DAMAGED = 11
RING_CAPACITY = 256     # IPC_RING_CAPACITY in include/ring_buffer.h

DEAD_OP = 0xDEAD0000
CAFE_OP = 0xCAFE0000


def load_records(path):
    """Return (records, trailing_bytes). Raise ValueError on bad magic."""
    with open(path, "rb") as f:
        data = f.read()

    count = len(data) // RECORD_SIZE
    trailing = len(data) % RECORD_SIZE

    records = []
    for index in range(count):
        raw = data[index * RECORD_SIZE:(index + 1) * RECORD_SIZE]
        record = parse_record(raw)
        if record["magic"] != MAGIC:
            raise ValueError(
                f"record {index} has magic 0x{record['magic']:08X}, "
                f"expected 0x{MAGIC:08X}")
        records.append(record)
    return records, trailing


# Every fingerprint the boot self-tests leave in the stream. A capture of the
# test build must show all of them (the positive control); a capture of the
# capture build must show none.
STAGED_FINGERPRINTS = frozenset(
    {"dead_fault", "cafe_fault", "domain_edge", "ring_damaged"})


def fingerprint(record):
    """Name the staged fingerprint this record matches, or return None.

    The single definition of "staged": staged_records and the --expect
    staged rule both derive from it, so they cannot disagree.

    Any DOMAIN_EDGE counts, not only the self-test's 0->1 edge: no real
    policy-load step exists yet, so an edge in a capture is either test
    pollution or a new policy source. Both must fail the clean check loudly
    rather than pass as an edge that happens to look real.

    Any RING_DAMAGED counts too. Messages are missing from a stream with a real
    one, so it is no training data. The self-test must show the damaged index:
    without it the kernel reset the ring before it wrote the record.
    """
    if record["type"] == REC_RING_DAMAGED:
        tail = _unpack_le32(bytes.fromhex(record["payload_hash"]), 0)
        if max(record["checksum"], tail) >= RING_CAPACITY:
            return "ring_damaged"
        return "ring_damaged_without_index"
    if record["type"] == REC_DOMAIN_EDGE:
        return "domain_edge"
    if record["type"] != REC_FAULT:
        return None
    if record["operation"] == DEAD_OP:
        return "dead_fault"
    if record["operation"] == CAFE_OP:
        return "cafe_fault"
    return None


def is_kernel_backfill(record):
    """True for TASK_CREATE of task 1 with no parent (operation = task_id,
    checksum = parent)."""
    return (record["type"] == REC_TASK_CREATE
            and record["operation"] == 1
            and record["checksum"] == TASK_PARENT_NONE)


def staged_records(records):
    """Return the records that match a staged fingerprint."""
    return [r for r in records if fingerprint(r) is not None]


def main():
    ap = argparse.ArgumentParser(description="Classify a telemetry capture.")
    ap.add_argument("file", help="binary telemetry capture")
    ap.add_argument("--expect", required=True, choices=["clean", "staged"])
    args = ap.parse_args()

    try:
        records, trailing = load_records(args.file)
    except (OSError, ValueError) as e:
        print(f"ERROR {args.file}: {e}")
        sys.exit(1)

    if not records:
        print(f"FAIL {args.file}: no records")
        sys.exit(1)

    staged = staged_records(records)

    lost = sum(records_lost(r) for r in records)
    has_backfill = any(is_kernel_backfill(r) for r in records)

    if args.expect == "clean":
        met = not staged and has_backfill and lost == 0
    else:
        missing = STAGED_FINGERPRINTS - {fingerprint(r) for r in staged}
        met = not missing

    verdict = "PASS" if met else "FAIL"
    detail = ""
    if args.expect == "clean" and not has_backfill:
        detail = ", no kernel_task backfill"
    if args.expect == "clean" and lost:
        detail += f", {lost} records lost at the serial port"
    if args.expect == "staged" and not met:
        # Name the absent fingerprint: it points at the self-test or the
        # serial path that failed to reach the capture.
        detail = ", missing " + ", ".join(sorted(missing))
    print(f"{verdict} {args.file}: {len(records)} records, "
          f"{len(staged)} staged, {trailing} trailing bytes ignored, "
          f"expect {args.expect}{detail}")
    sys.exit(0 if met else 1)


if __name__ == "__main__":
    main()
