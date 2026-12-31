#!/usr/bin/env python3
"""Test that two user programs share no memory and no channel.

Run from the repo root, with the toolchain of the architecture installed:
    python3 scripts/test_address_spaces.py x86
Exit 0 = each program kept its own values at the same addresses, and its messages
had its own domain and rights. The limit for one boot is LUGHOS_TEST_TIMEOUT
seconds (default 60).

The programs report what they see. The script also reads the memory of the guest
from the host, follows the page tables as the CPU does, and compares them with
the list of the frames in use.
"""
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_user_isolation import (  # noqa: E402
    BOOT_LIMIT_S, REC_TASK_CREATE, SOURCES, build, read, read_log, records,
    second_program, stop, stopping)
from test_witness import MACHINE  # noqa: E402
from witness import find_symbols  # noqa: E402

REC_MSG, REC_DENY = 0, 3

# The memory map in include/memory.h.
PAGE = 4096
POOL = range(0x200000, 0x400000, PAGE)
USER, USER_PAGES = 0x400000, 1024
STACK = range((0x6FC000 - USER) // PAGE, (0x700000 - USER) // PAGE)
SLOTS = 8                                   # MAX_RUNNABLE in include/lugh.h

# Both programs come from this text, so their variables have the same addresses.
# Each one writes a new value in each round, and then lets the other one run.
PROGRAM = """\
#include "../lib/user.h"
static volatile unsigned in_data = %(value)s, in_bss;
int main(void) {
    volatile unsigned on_stack = %(value)s;
    unsigned wrong = in_bss;
    in_bss = %(value)s;
    for (unsigned round = 0; round < 3000; round++) {
        syscall(5 /* SYS_YIELD */, 0, 0, 0);
        wrong |= (in_data ^ (%(value)s + round)) | (in_bss ^ (%(value)s + round)) |
                 (on_stack ^ (%(value)s + round));
        in_data++; in_bss++; on_stack++;
        if (round %% 1000 == 0) send_ipc(%(operation)s, "message");
    }
    /* The timer switches here. */
    for (volatile unsigned i = 0; i < 100000000; i++) wrong |= in_bss ^ (%(value)s + 3000);
    in_data = in_bss = on_stack = %(value)s;
    print(wrong ? "program %(name)s: damaged\\n" : "program %(name)s: kept\\n");
    %(end)s
}
"""
# No word of a kernel or a program has one of these values by chance.
VALUES = {"hello": 0xA1C3E5A7, "second": 0xB2D4F6B8}
OPERATIONS = {"hello": 0x100, "second": 0x101}     # each needs only CAP_IPC_SEND
MESSAGES = 3        # from each program

FOREVER, RETURN = "for (;;) { }", "return 0;"


def boot(arch, base, name, end, edits, ready):
    """Build and boot a kernel with both programs until the log is ready. Return
    the log, the audit records, the memory of the guest and the symbols."""
    tree = os.path.join(os.path.dirname(base), name)
    shutil.copytree(base, tree)
    for program, value in VALUES.items():
        with open(os.path.join(tree, f"user/tests/{program}.c"), "w", encoding="utf-8") as f:
            f.write(PROGRAM % {"value": f"0x{value:x}u", "name": program, "end": end,
                               "operation": f"0x{OPERATIONS[program]:x}"})
    for path, old, new in edits:
        with open(os.path.join(tree, path), "r+", encoding="utf-8") as f:
            text = f.read()
            if text.count(old) != 1:
                raise RuntimeError(f"cannot edit {path}")
            f.seek(0)
            f.write(text.replace(old, new))
            f.truncate()
    build(arch, tree)
    log, telemetry, ram = (os.path.join(tree, file) for file in
                           ("boot.log", "telemetry.bin", "ram.bin"))
    with subprocess.Popen(
            MACHINE[arch] + [
                "-m", "128M", "-object",
                f"memory-backend-file,id=ram,size=128M,mem-path={ram},share=on",
                "-kernel", f"build/{arch}/lughos.bin", "-display", "none", "-no-reboot",
                "-serial", f"file:{log}", "-serial", f"file:{telemetry}"],
            cwd=tree, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL) as qemu:
        try:
            deadline = time.monotonic() + BOOT_LIMIT_S
            while time.monotonic() < deadline and not stopping.wait(0.2):
                text = read_log(log)
                if "PANIC" in text or len(re.findall(ready, text)) >= len(VALUES):
                    break
        finally:
            qemu.kill()     # the file keeps the memory of this moment
    return (read_log(log), records(telemetry), read(ram),
            find_symbols(os.path.join(tree, f"build/{arch}/lughos.bin")))


# ── What the CPU sees ────────────────────────────────────────────────

def words(ram, address, count):
    return struct.unpack_from(f"<{count}I", ram, address)


def program_map(arch, ram, table):
    """Return {page: (frame, writable)} for the table of a program."""
    found = {}
    for page, entry in enumerate(words(ram, table, USER_PAGES)):
        if entry == 0:
            continue
        if arch == "x86":       # present, and open to user code
            valid, writable = entry & 0x5 == 0x5, bool(entry & 0x2)
        else:                   # a small page: 4 times the same access rights
            valid, writable = entry & 0xFFF in (0xAA2, 0xFF2), entry & 0xFFF == 0xFF2
        if not valid:
            raise ValueError(f"page {page} has the entry 0x{entry:08x}")
        found[page] = (entry & ~0xFFF, writable)
    return found


def shared_table_errors(arch, ram, symbols, tables):
    """Return what is wrong in the one top table. User code may only get into the
    table of a program there."""
    if arch == "x86":
        top = words(ram, symbols["page_directory"][0], 1024)
        mine, others = top[1:2], top[:1] + top[2:]
        open_to_user = [entry for entry in others if entry & 0x5 == 0x5]
        targets = {entry & ~0xFFF for entry in mine if entry}
        complete = True
    else:
        top = words(ram, symbols["l1_page_table"][0], 4096)
        mine, others = top[4:8], top[:4] + top[8:]
        open_to_user = [entry for entry in others if entry and entry & 0xC03 != 0x402]
        first = mine[0] & ~0x3FF
        targets = {first} if any(mine) else set()
        complete = not any(mine) or list(mine) == [(first + i * 0x400) | 0x11 for i in range(4)]
    wrong = []
    if open_to_user:
        wrong.append(f"kernel memory is open to user code: {open_to_user[:3]}")
    if not complete or not targets <= tables:
        wrong.append(f"the user part names {[hex(entry) for entry in mine]}")
    return wrong


def memory_errors(arch, ram, symbols, programs):
    """Return what is wrong in the memory of so many programs."""
    address, size = symbols["programs"]
    if size != SLOTS * 8:
        return [f"'programs' has {size} bytes, so this script does not know it"]
    tables = [table for table in words(ram, address, SLOTS * 2)[::2] if table]
    if len(tables) != programs:
        return [f"{len(tables)} tables, not {programs}"]
    wrong = shared_table_errors(arch, ram, symbols, set(tables))
    maps = [program_map(arch, ram, table) for table in tables]

    owned = tables + [frame for pages in maps for frame, _ in pages.values()]
    if len(set(owned)) != len(owned):
        wrong.append("a frame has two owners")
    if not set(owned) <= set(POOL):
        wrong.append("a program has memory that is not from the pool")
    pool = words(ram, symbols["frame_pool"][0], len(POOL) // 32)
    in_use = {frame for i, frame in enumerate(POOL) if pool[i // 32] >> i % 32 & 1}
    if in_use != set(owned):
        wrong.append(f"{len(in_use)} frames are in use, but the programs have {len(set(owned))}")

    places = []
    for pages, value in zip(maps, VALUES.values()):
        content = {page: words(ram, frame, PAGE // 4) for page, (frame, _) in pages.items()}
        found = {mark: [(page, i) for page, text in content.items() if pages[page][1]
                        for i, word in enumerate(text) if word == mark]
                 for mark in VALUES.values()}
        places.append(found.pop(value))
        if any(found.values()):
            wrong.append("a program has a value of the other one")
        code = min(pages, default=None)
        if code != 0 or pages[0][1]:
            wrong.append("the code is not read-only")
        if not all(pages.get(page, (0, False))[1] for page in STACK):
            wrong.append("the stack is not complete")
        if [page for page in pages if page > STACK[-1] or STACK[0] - 16 <= page < STACK[0]]:
            wrong.append("there is memory beside the stack")
    # In .data, in .bss and on the stack. Else the test proves nothing.
    if programs and (places[0] != places[1] or len(places[0]) < 3):
        wrong.append(f"the values are not at the same addresses: {places}")
    return wrong


# ── Tests ────────────────────────────────────────────────────────────

def log_errors(log):
    wrong = [f"program {name} did not keep its values" for name in VALUES
             if f"program {name}: kept" not in log]
    if re.search(r"PANIC|FAIL: |EXCEPTION|ABORT", log):
        wrong.append("the kernel reports a problem")
    return [f"{reason}; log: {log[-300:]!r}" for reason in wrong]


def sent_by(audit, record, program):
    """Return (domain, channel) of each record of a type with the operation of
    this program. The self-tests of the kernel use the same ones, but they end
    before the kernel creates the last task."""
    last = max(i for i, r in enumerate(audit) if r["type"] == REC_TASK_CREATE)
    return [(r["src_domain"], r["channel_id"]) for r in audit[last:]
            if r["type"] == record and r["operation"] == OPERATIONS[program]]


def test_running(arch, base):
    """Both programs run, in domain 0 and in domain 3."""
    log, audit, ram, symbols = boot(arch, base, "running", FOREVER, second_program(3),
                                    r"program (?:hello|second): ")
    wrong = log_errors(log) + memory_errors(arch, ram, symbols, len(VALUES))
    sent = {program: sent_by(audit, REC_MSG, program) for program in VALUES}
    for program, domain in (("hello", 0), ("second", 3)):
        if [source for source, _ in sent[program]] != [domain] * MESSAGES:
            wrong.append(f"messages of program {program} from domain {domain}: {sent[program]}")
    if len({channel for found in sent.values() for _, channel in found}) != len(VALUES):
        wrong.append(f"not one channel for each program: {sent}")
    return wrong


def test_ended(arch, base):
    """Both programs end. The second one has no right to send messages."""
    log, audit, ram, symbols = boot(arch, base, "ended", RETURN, second_program(0, "0u"),
                                    r"ended, the kernel continues")
    wrong = log_errors(log) + memory_errors(arch, ram, symbols, 0)
    counts = [len(sent_by(audit, record, program)) for program in VALUES
              for record in (REC_MSG, REC_DENY)]
    if counts != [MESSAGES, 0, 0, MESSAGES]:
        wrong.append(f"messages sent and denied, for each program: {counts}")
    return wrong


def main(arch):
    tests = (test_running, test_ended)
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor() as pool:
        base = os.path.join(tmp, "base")
        os.mkdir(base)
        for source in SOURCES:
            if os.path.isdir(source):
                shutil.copytree(source, os.path.join(base, source))
            else:
                shutil.copy2(source, base)
        build(arch, base)
        results = pool.map(lambda test: test(arch, base), tests)
        failures = [f"{test.__name__}: {reason}" for test, wrong in zip(tests, results)
                    for reason in wrong]
    if failures:
        print(f"FAIL ({arch}):")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"PASS: two user programs shared no memory and no channel ({arch})")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in MACHINE:
        sys.exit(f"usage: {sys.argv[0]} {{{'|'.join(MACHINE)}}}")
    # A cancelled CI job sends SIGTERM. Exit through the cleanup code.
    signal.signal(signal.SIGTERM, stop)
    sys.exit(main(sys.argv[1]))
