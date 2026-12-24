#!/usr/bin/env python3
"""Tests for scripts/check_capture_stream.py: clean and staged verdicts.

Run from the repo root:
    python3 scripts/test_check_capture_stream.py
Exit 0 = all checks passed.
"""
import os
import struct
import subprocess
import sys
import tempfile

RECORD_FMT = "<IHHQBBBBII16s"
MAGIC = 0x4C474849
VERSION = 2

REC_TASK_CREATE = 4
REC_DOMAIN_EDGE = 8
REC_FAULT = 9

DEAD_OP = 0xDEAD0000
CAFE_OP = 0xCAFE0000
REAL_OP = 0x00010234


TASK_PARENT_NONE = 0xFFFFFFFF


def make_record(rec_type, operation=0, magic=MAGIC, checksum=0):
    return struct.pack(RECORD_FMT,
        magic, VERSION, rec_type, 1000,
        0, 0, 0, 0,
        operation, checksum, b"\x00" * 16)


def dead_fault():
    return make_record(REC_FAULT, operation=DEAD_OP)


def cafe_fault():
    return make_record(REC_FAULT, operation=CAFE_OP)


def domain_edge():
    return make_record(REC_DOMAIN_EDGE)


def task_create(task_id=1, parent=TASK_PARENT_NONE):
    """TASK_CREATE as the kernel emits it: operation = task_id, checksum = parent."""
    return make_record(REC_TASK_CREATE, operation=task_id, checksum=parent)


def run_check(stream, expect):
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
        f.write(stream)
        path = f.name
    try:
        result = subprocess.run(
            [sys.executable, "scripts/check_capture_stream.py", path,
             "--expect", expect],
            capture_output=True, text=True,
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        )
    finally:
        os.unlink(path)
    return result.returncode, result.stdout + result.stderr


def expect_rc(stream, expect, want_rc):
    rc, out = run_check(stream, expect)
    assert rc == want_rc, f"--expect {expect}: exit {rc}, want {want_rc}:\n{out}"
    return out


def test_clean_stream_passes():
    expect_rc(task_create(), "clean", 0)


def test_dead_fault_fails_clean():
    expect_rc(task_create() + dead_fault(), "clean", 1)


def test_cafe_fault_fails_clean():
    expect_rc(task_create() + cafe_fault(), "clean", 1)


def test_domain_edge_fails_clean():
    expect_rc(task_create() + domain_edge(), "clean", 1)


def test_real_fault_is_clean():
    expect_rc(task_create() + make_record(REC_FAULT, operation=REAL_OP), "clean", 0)


def test_no_backfill_fails_clean():
    # Records exist but not the kernel_task backfill: the auditor path
    # cannot be shown to work for this boot.
    out = expect_rc(task_create(task_id=2), "clean", 1)
    assert "no kernel_task backfill" in out, out


def test_empty_file_fails_clean():
    out = expect_rc(b"", "clean", 1)
    assert "no records" in out, out


def test_trailing_partial_record_ignored():
    out = expect_rc(task_create() + b"\x00" * 20, "clean", 0)
    assert "20 trailing bytes" in out, out


def test_bad_magic_fails():
    bad = make_record(REC_TASK_CREATE, operation=1,
                      checksum=TASK_PARENT_NONE, magic=0)
    for expect in ("clean", "staged"):
        out = expect_rc(bad, expect, 1)
        assert "magic" in out, out


def test_staged_requires_all_three():
    expect_rc(dead_fault() + cafe_fault() + domain_edge(), "staged", 0)
    out = expect_rc(cafe_fault() + domain_edge(), "staged", 1)
    assert "missing dead_fault" in out, out
    expect_rc(dead_fault() + domain_edge(), "staged", 1)
    expect_rc(dead_fault() + cafe_fault(), "staged", 1)


TESTS = [
    test_clean_stream_passes,
    test_dead_fault_fails_clean,
    test_cafe_fault_fails_clean,
    test_domain_edge_fails_clean,
    test_real_fault_is_clean,
    test_no_backfill_fails_clean,
    test_empty_file_fails_clean,
    test_trailing_partial_record_ignored,
    test_bad_magic_fails,
    test_staged_requires_all_three,
]


def main():
    failures = []
    for test in TESTS:
        try:
            test()
        except AssertionError as e:
            failures.append(test.__name__)
            print(f"FAIL {test.__name__}: {e}")
        else:
            print(f"PASS {test.__name__}")

    if failures:
        print(f"{len(failures)} of {len(TESTS)} checks failed")
        sys.exit(1)

    print(f"PASS: all {len(TESTS)} capture-stream checks passed")
    sys.exit(0)


if __name__ == "__main__":
    main()
