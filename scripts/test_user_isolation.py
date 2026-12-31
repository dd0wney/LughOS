#!/usr/bin/env python3
"""Test that a hostile user program can harm only itself.

This covers the kernel. For the memory of other programs, see
scripts/test_address_spaces.py.

Run from the repo root, with the toolchain of the architecture installed:
    python3 scripts/test_user_isolation.py x86
Exit 0 = the CPU stopped every attempt, and the kernel ended the program and
continued. It also continued beside each program that never ends. The limit for one boot is LUGHOS_TEST_TIMEOUT seconds (default 60).

A kernel with a hostile user program is built in a temporary copy of the tree,
once for each program, because a kernel starts only one.
"""
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import NamedTuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from read_telemetry import MAGIC, RECORD_SIZE, parse_record  # noqa: E402

BOOT_LIMIT_S = int(os.environ.get("LUGHOS_TEST_TIMEOUT", "60"))
SOURCES = ("Makefile", "include", "kernel", "lib", "scripts", "services", "user")

QEMU = {
    "x86": ["qemu-system-i386"],
    "arm": ["qemu-system-arm", "-M", "versatilepb"],
}
# The first address of the kernel image.
KERNEL = {"x86": "0x00100000", "arm": "0x00010000"}
# How QEMU shows that the CPU runs in the normal mode of the kernel. On ARM, the
# kernel must not continue in the mode of the fault, which has its own stack.
KERNEL_MODE = {"x86": "CPL=0", "arm": " svc32"}
# One look can come during a timer interrupt, which has its own mode on ARM. A
# kernel that continued in the mode of a fault never shows the normal mode.
SAMPLES = 5
HEAP = "0x00800000"
# The memory of a program: its code, and its stack. Its data follows the code.
# No program here has a page at NO_PAGE.
CODE, NO_PAGE = "0x00400010", "0x00500000"
STACK_BOTTOM, BELOW_STACK, STACK_TOP = "0x006fc000", "0x006fbffc", "0x00700000"

REC_HEARTBEAT, REC_TASK_CREATE, REC_TASK_EXIT, REC_FAULT = 2, 4, 7, 9
EXIT_FAULT = 0xFFFFFFFF     # TASK_EXIT_FAULT in include/lugh.h
# The kernel sends one heartbeat for each 100 ticks of its 100 Hz clock.
HEARTBEAT_TICKS = 100

# How the kernel refuses an address in a system call.
REFUSED = "not memory of the program"

PROGRAM = """\
#include "../lib/user.h"
#define SYS_CREATE_TASK 4
#define SYS_YIELD 5
%s
int main(void) {
    print("hostile: before\\n");
    %s
    print("hostile: after\\n");
    return 0;
}
"""

# Let a system call fault in the kernel. The program that made the call must
# not take the blame, because the state of the kernel is then unknown.
KERNEL_FAULT = ("kernel/syscall/syscall.c", "        case SYS_YIELD:\n",
                "        case SYS_YIELD:\n"
                "            *(volatile uint32_t *)0xFFFFFFF0u = 0u;\n")


# The program starts here and not in crt0: the kernel enters it at the first byte
# of .text.start, and the link puts this code before crt0. It keeps the OR of all
# registers and flags in found. That is not 0 before, so the test fails if this
# code does not run.
START = {
    "x86": """
    pushfl
    orl %ebx, %eax
    orl %ecx, %eax
    orl %edx, %eax
    orl %esi, %eax
    orl %edi, %eax
    orl %ebp, %eax
    popl %ebx
    andl $~0x202, %ebx      # interrupts are on, and one bit is always 1
    orl %ebx, %eax
    movl %eax, found
    jmp _start
""",
    "arm": "\n".join(f"    orr r0, r0, {register}" for register in
                     [f"r{i}" for i in range(1, 13)] + ["lr"]) + """
    mrs r1, cpsr
    bic r1, r1, #0x10       @ user mode
    orr r0, r0, r1
    ldr r1, =found
    str r0, [r1]
    b _start
    .ltorg
""",
}


# Many registers are zero by chance when the program starts. Fill them, so that
# the test sees each one that the kernel does not clear.
FILL = {
    "x86": ("kernel/arch/x86/enter_user_mode.S",
            "    /* The registers still hold values of the kernel",
            "".join(f"    movl $0x5A5A5A5A, %{register}\n" for register in
                    ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"))),
    "arm": ("kernel/arch/arm/enter_user_mode.S",
            "    @ These registers still hold values of the kernel",
            "".join(f"    mov r{i}, #0x5A\n" for i in range(13))),
}


def at_start(arch):
    lines = "\n".join(f'"{line}\\n"' for line in START[arch].splitlines())
    return ('unsigned found = 0xFFFFFFFFu;\n'
            f'__asm__(".section .text.start, \\"ax\\"\\n"\n{lines}\n".previous\\n");')


def second_program(domain=0, rights="CAP_IPC_SEND"):
    """Return kernel edits: the kernel also starts user/tests/second.c."""
    entry = "    { IMAGE(hello), 0u, CAP_IPC_SEND },\n"
    symbols = "_binary_user_hello_bin_start[], _binary_user_hello_bin_end[]"
    return (
        ("Makefile", "USER_PROGRAMS = hello\n", "USER_PROGRAMS = hello second\n"),
        ("kernel/main.c", symbols, f"{symbols}, {symbols.replace('hello', 'second')}"),
        ("kernel/main.c", entry, f"{entry}    {{ IMAGE(second), {domain}u, {rights} }},\n"))


def insert(path, place, code):
    """Return a kernel edit that puts code before a place."""
    return path, place, code + place


def loader(code):
    """Return a kernel edit: the state of the CPU that a boot loader leaves."""
    return insert("kernel/arch/x86/boot_x86.S", "    // Set up the stack\n", code)


class Case(NamedTuple):
    """A program, and what the report of its fault holds (None = no fault)."""
    body: str
    report: tuple = None
    kernel_edit: tuple = None   # the kernel then has a fault of its own, and stops
    min_ticks: int = 0      # the clock must run while the program runs
    endless: bool = False   # the program never ends, and the kernel runs beside it
    before_main: str = ""
    cpu_edit: tuple = None      # another state of the CPU, which must not matter
    cpu: tuple = ()             # QEMU options for another CPU
    log: tuple = ()             # (text, how often) that the log must hold


def cases(arch):
    """Return the hostile programs of an architecture by name."""
    x86, kernel = arch == "x86", KERNEL[arch]

    def data_fault(address):
        if x86:
            return "EXCEPTION 14 (Page Fault)", "cs=0x0000001b", f"cr2={address}"
        return "DABORT: ", f"va={address}", "mode=0x00000010"

    def illegal(vector):
        return (f"EXCEPTION {vector} ", "cs=0x0000001b") if x86 else (
            "UNDEF: ", "mode=0x00000010")

    undefined = '__asm__ volatile("ud2");' if x86 else \
        '__asm__ volatile(".word 0xe7f000f0");'
    found = {
        # The complete stack is the positive control for the memory tests.
        "exit": Case(f"for (volatile unsigned *p = (void *){STACK_BOTTOM};\n"
                     "         p < (unsigned *)__builtin_frame_address(0) - 128; p++) *p = 1u;\n"
                     "    syscall(SYS_EXIT, 0, 0, 0);"),
        "stack too large": Case(
            '__asm__ volatile("1: pushl %eax; jmp 1b");' if x86 else
            '__asm__ volatile("1: push {r0}; b 1b");', data_fault(BELOW_STACK)),
        f"write {CODE}": Case(f"*(volatile unsigned int *){CODE} = 0u;", data_fault(CODE)),
        # All frames hold the data of earlier owners. The exit code is what the
        # program found, and it must be 0.
        "memory at the start": Case(
            "static volatile unsigned bss[25000];\n"
            "    unsigned old = 0;\n"
            "    for (unsigned i = 0; i < 25000; i++) old |= bss[i];\n"
            f"    for (volatile unsigned *p = (void *){STACK_BOTTOM};\n"
            "         p < (unsigned *)__builtin_frame_address(0) - 128; p++) old |= *p;\n"
            "    syscall(SYS_EXIT, old, 0, 0);",
            cpu_edit=insert("kernel/main.c", "    /* All programs get their memory",
                            "    memset((void *)MM_FRAME_POOL_START, 0x5A,\n"
                            "           MM_FRAME_POOL_END - MM_FRAME_POOL_START);\n")),
        # A constant that holds an address has its own section. The exit code
        # shows if it is outside the read-only part, which the image header gives.
        "constant addresses": Case(
            "static const char *const names[] = { \"a\", \"b\" };\n"
            "    const char *const volatile *const name = names;\n"
            "    unsigned end = 0x400000u + *(volatile unsigned *)0x400004;\n"
            "    syscall(SYS_EXIT, *name[1] != 'b' || (unsigned)&name[2] > end, 0, 0);"),
        # Each address in the list is bad for each system call that takes one. Two
        # of them start or end in the stack. The two calls after the loop have an
        # address in the stack that is only misaligned.
        "addresses in system calls": Case(
            "static const unsigned bad[] = { 0u, 0xfffffff0u, "
            f"{kernel}, {HEAP}, {NO_PAGE},\n        {STACK_TOP}, {STACK_TOP} - 8u, "
            f"{STACK_BOTTOM} - 8u, 0x007ffff0u }};\n"
            "    for (unsigned i = 0; i < 9; i++) {\n"
            "        syscall(SYS_WRITE, bad[i], 16, 0);\n"
            "        syscall(SYS_IPC_SEND, OP_ADD_TASK, bad[i], 0);\n"
            "        syscall(SYS_CREATE_TASK, bad[i], 0, 0);\n"
            "    }\n"
            f"    syscall(SYS_IPC_SEND, OP_ADD_TASK, {STACK_BOTTOM} + 1u, 0);\n"
            f"    syscall(SYS_CREATE_TASK, {STACK_BOTTOM} + 1u, 0, 0);\n"
            "    syscall(SYS_EXIT, 0, 0, 0);", log=((REFUSED, 29),)),
        # The kernel must send its own copy. The exit code shows a change.
        "message in read-only memory": Case(
            "static const message_t msg = { .operation = 7u };\n"
            "    syscall(SYS_IPC_SEND, OP_ADD_TASK, (unsigned)&msg, 0);\n"
            "    syscall(SYS_EXIT, ((const volatile message_t *)&msg)->operation - 7u, 0, 0);",
            log=((REFUSED, 0), ("User IPC: op=0x00000001 sent", 1))),
        "long calculation": Case(
            "for (volatile int i = 0; i < 100000000; i++) { }\n"
            "    syscall(SYS_EXIT, 0, 0, 0);", min_ticks=5),
        "jump to the kernel": Case(
            f"((void (*)(void)){kernel})();",
            ("EXCEPTION 14 (Page Fault)", f"eip={kernel}", "cs=0x0000001b") if x86
            else ("PABORT: ", f"pc={kernel}", "mode=0x00000010")),
        "undefined instruction": Case(undefined, illegal(6)),
        "privileged instruction": Case(
            '__asm__ volatile("cli");' if x86 else
            '__asm__ volatile("mrc p15, 0, r0, c1, c0, 0" ::: "r0");', illegal(13)),
        "no stack": Case(
            '__asm__ volatile("xorl %esp, %esp; pushl %eax");' if x86 else
            '__asm__ volatile("mov sp, #0; push {r0}");', data_fault("0xfffffffc")),
        # The new tasks are ready to run but have no code. The kernel must not
        # switch to one of them when this program ends.
        "fill the task table": Case(
            "static unsigned long long spec[16];\n"
            "    for (int i = 0; i < 1100; i++)\n"
            "        syscall(SYS_CREATE_TASK, (unsigned int)spec, 0, 0);\n"
            f"    {undefined}", illegal(6)),
        # The heartbeats must follow the clock, and not the number of turns.
        "endless loop with yield": Case(
            "for (;;) syscall(SYS_YIELD, 0, 0, 0);", endless=True),
        "endless loop": Case("for (;;) { }", endless=True),
        # The new tasks have no code, so they must not take the turns.
        "endless loop and a full task table": Case(
            "static unsigned long long spec[16];\n"
            "    for (int i = 0; i < 1100; i++)\n"
            "        syscall(SYS_CREATE_TASK, (unsigned int)spec, 0, 0);\n"
            "    for (;;) { }", endless=True),
        # The exit code is what the program found, and it must be 0.
        "registers at the start": Case("syscall(SYS_EXIT, found, 0, 0);",
                                       before_main=at_start(arch),
                                       cpu_edit=insert(*FILL[arch])),
        "fault in the kernel": Case(
            "syscall(SYS_YIELD, 0, 0, 0);",
            ("EXCEPTION 14 (Page Fault)", "cs=0x00000008", "cr2=0xfffffff0") if x86
            else ("DABORT: ", "va=0xfffffff0", "mode=0x00000013"), KERNEL_FAULT),
    }
    for address in (kernel, HEAP, NO_PAGE, STACK_TOP, "0x007ffffc"):
        found[f"read {address}"] = Case(
            f"(void)*(volatile unsigned int *){address};", data_fault(address))
        found[f"write {address}"] = Case(
            f"*(volatile unsigned int *){address} = 0x41414141u;", data_fault(address))
    if not x86:
        found["registers after a system call"] = Case(
            "unsigned left;\n"
            '    __asm__ volatile("mov r7, #5; svc #0; orr r0, r0, r1; orr r0, r0, r2;"\n'
            '                     "orr r0, r0, r3; orr %0, r0, r12" : "=r"(left) ::\n'
            '                     "r0", "r1", "r2", "r3", "r7", "r12", "lr", "cc", "memory");\n'
            "    syscall(SYS_EXIT, left, 0, 0);")
        # vmov s0, r0. The kernel does not save these registers. This proves the
        # state after a reset only: the kernel does not turn the unit off.
        found["VFP"] = Case('__asm__ volatile(".word 0xee000a10");', illegal(6))
    if x86:
        # The kernel saves the x87 and MMX registers, but not those of SSE. So
        # SSE must be off and x87 on, whatever the boot loader did.
        found["SSE"] = Case(
            '__asm__ volatile("movups %xmm0, %xmm1");', illegal(6),
            cpu_edit=loader("    movl %cr4, %eax\n    orl $0x600, %eax\n"
                            "    movl %eax, %cr4\n"))
        found["AVX"] = Case(
            '__asm__ volatile("vmovups %ymm0, %ymm1");', illegal(6),
            cpu_edit=loader("    movl %cr4, %eax\n    orl $0x40600, %eax\n"
                            "    movl %eax, %cr4\n    xorl %ecx, %ecx\n"
                            "    xorl %edx, %edx\n    movl $7, %eax\n    xsetbv\n"),
            cpu=("-cpu", "max"))
        found["x87"] = Case(
            '__asm__ volatile("fninit; fld1; fstp %st(0); fwait");\n'
            "    syscall(SYS_EXIT, 0, 0, 0);",
            cpu_edit=loader("    movl %cr0, %eax\n    orl $0xC, %eax\n"
                            "    movl %eax, %cr0\n"))
        # This CPU does not have fxrstor, which the task switch uses.
        found["x87 on an old CPU"] = found["x87"]._replace(cpu=("-cpu", "qemu32,-fxsr"))
        # rdpkru. With protection keys on, a program can use one more register.
        found["protection keys"] = Case(
            '__asm__ volatile("xorl %%ecx, %%ecx; .byte 0x0f, 0x01, 0xee"\n'
            '                     ::: "eax", "ecx", "edx");',
            illegal(6),
            cpu_edit=loader("    movl %cr4, %eax\n    orl $0x400000, %eax\n"
                            "    movl %eax, %cr4\n"),
            cpu=("-cpu", "max"))
        found["divide by zero"] = Case(
            '__asm__ volatile("xorl %%ecx, %%ecx; divl %%ecx" ::: "eax", "ecx", "edx");',
            illegal(0))
        found["single step"] = Case(
            '__asm__ volatile("pushfl; orl $0x100, (%esp); popfl; nop");', illegal(1))
        # 1/0 with all x87 exceptions on. The CPU reports it at the fwait.
        found["x87 error"] = Case(
            "static unsigned short control = 0x0340;\n"
            '    __asm__ volatile("fninit; fldcw %0; fld1; fldz; fdivrp; fwait"'
            ' :: "m"(control));', illegal(16))
        # Selector 7 is entry 0 of the local descriptor table, for ring 3.
        found["local segment"] = Case(
            '__asm__ volatile("lcall $0x07, $0");', illegal(13))
        found["null segments"] = Case(
            '__asm__ volatile("xorl %%eax, %%eax; movw %%ax, %%ds; movw %%ax, %%es;"\n'
            '                     "movw %%ax, %%fs; movw %%ax, %%gs; std; ud2" ::: "eax");',
            illegal(6))
    return found


# Set when the test must end early. The threads would otherwise wait for their
# QEMU until the time limit.
stopping = threading.Event()


def read(path):
    if not os.path.exists(path):
        return b""
    with open(path, "rb") as f:
        return f.read()


def read_log(path):
    """Return the boot log. The timer interrupt of x86 can write its line into the
    middle of another one, so remove these lines."""
    return re.sub(r"\[[0-9a-f]{8}\] \[PIT\] tick .*\n\n?", "",
                  read(path).decode(errors="replace"))


def records(path):
    """Return the audit records. The last one of a live stream can be partial."""
    stream = read(path)
    found = [parse_record(stream[at:at + RECORD_SIZE])
             for at in range(0, len(stream) - RECORD_SIZE + 1, RECORD_SIZE)]
    if any(record["magic"] != MAGIC for record in found):
        raise ValueError("the audit stream is damaged")
    return found


def program_task(log):
    """Return the task id of the user program, or None before it exists."""
    found = re.search(r"User program ready \(id=(\d+)", log)
    return int(found.group(1)) if found else None


def is_report(line, parts):
    """The architectures print hexadecimal digits in a different case."""
    return all(part.lower() in line.lower() for part in parts)


def heartbeats(audit, task, since=REC_TASK_EXIT):
    """Return the times of the heartbeats after the end of a task, or after a
    different event in its life."""
    events = [i for i, r in enumerate(audit)
              if r["type"] == since and r["operation"] == task]
    return [r["jiffies"] for r in audit[events[-1]:]
            if r["type"] == REC_HEARTBEAT] if events else []


def boot(arch, tree, case):
    """Boot the kernel in tree until its result is known. Return its log, the
    audit records, and the registers of the CPU."""
    log, telemetry = os.path.join(tree, "boot.log"), os.path.join(tree, "telemetry.bin")
    qemu = subprocess.Popen(
        QEMU[arch] + [*case.cpu, "-kernel", f"build/{arch}/lughos.bin", "-display", "none",
                      "-monitor", "stdio", "-no-reboot", "-serial", f"file:{log}",
                      "-serial", f"file:{telemetry}"],
        cwd=tree, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + BOOT_LIMIT_S
        while time.monotonic() < deadline and not stopping.wait(0.2):
            text = read_log(log)
            if case.kernel_edit:
                if any(is_report(line, case.report) for line in text.splitlines()):
                    stopping.wait(2)    # time for an incorrect restart
                    break
            elif len(heartbeats(records(telemetry), program_task(text),
                                REC_TASK_CREATE if case.endless else REC_TASK_EXIT)) >= 3:
                break
        for _ in range(SAMPLES):
            qemu.stdin.write(b"info registers\n")
            qemu.stdin.flush()
            time.sleep(0.01)
        registers, _ = qemu.communicate(b"quit\n", timeout=10)
    finally:
        qemu.kill()
        qemu.wait()
    return read_log(log), records(telemetry), registers.decode()


def attempt(arch, base, name, case):
    """Run one hostile program. Return the reasons why the result is wrong."""
    tree = os.path.join(os.path.dirname(base), re.sub(r"\W+", "-", name))
    shutil.copytree(base, tree)
    with open(os.path.join(tree, "user/tests/hello.c"), "w", encoding="utf-8") as f:
        f.write(PROGRAM % (case.before_main, case.body))
    for path, old, new in filter(None, (case.kernel_edit, case.cpu_edit)):
        with open(os.path.join(tree, path), "r+", encoding="utf-8") as f:
            text = f.read()
            if text.count(old) != 1:
                return [f"cannot edit {path}"]
            f.seek(0)
            f.write(text.replace(old, new))
    build(arch, tree)
    whole_log, audit, registers = boot(arch, tree, case)
    task = program_task(whole_log)
    _, began, log = whole_log.partition("hostile: before")
    if not began:
        return [f"the program did not start; log: {whole_log[-300:]!r}"]

    wrong = []
    reports = [line for line in log.splitlines()
               if re.search(r"EXCEPTION |[DP]ABORT: |UNDEF: ", line)]
    expected = 1 if case.report else 0
    if len(reports) != expected:
        wrong.append(f"{len(reports)} fault reports, not {expected}")
    elif case.report and not is_report(reports[0], case.report):
        wrong.append(f"unexpected fault report: {reports[0]}")
    if "hostile: after" in log:
        wrong.append("the program continued")
    for text, count in case.log:
        if log.count(text) != count:
            wrong.append(f"{log.count(text)} times {text!r}, not {count}")

    if "PANIC" in log and not case.kernel_edit:
        wrong.append("the kernel stopped")
    continues = f"User task {task} ended, the kernel continues" in log
    if case.kernel_edit:
        if continues or heartbeats(audit, task):
            wrong.append("the kernel continued after a fault of its own")
    elif case.endless:
        if continues or heartbeats(audit, task):
            wrong.append("the program ended")
        wrong += clock_faults(heartbeats(audit, task, REC_TASK_CREATE))
    elif not continues:
        wrong.append("the kernel did not continue")
    else:
        wrong += audit_faults(audit, task, expected, case.min_ticks)
        if KERNEL_MODE[arch] not in registers:
            wrong.append(f"the kernel continued in the wrong CPU mode: {registers}")
    return [f"{reason}; log: {log[-300:]!r}" for reason in wrong]


def audit_faults(audit, task, expected, min_ticks):
    """Return what is wrong in the audit records of a task that ended."""
    wrong = []
    ends = [r for r in audit if r["type"] == REC_TASK_EXIT and r["operation"] == task]
    if len(ends) != 1:
        wrong.append(f"{len(ends)} audit records for the end of task {task}, not 1")
    elif ends[0]["checksum"] != (EXIT_FAULT if expected else 0):
        wrong.append(f"the audit record has exit code 0x{ends[0]['checksum']:08x}")
    ticks = [r["jiffies"] for r in audit if r["type"] in (REC_TASK_CREATE, REC_TASK_EXIT)
             and r["operation"] == task]
    if ticks and ticks[-1] - ticks[0] < min_ticks:
        wrong.append(f"the clock ran for only {ticks[-1] - ticks[0]} ticks")
    of_task = task.to_bytes(4, "little").hex()
    faults = [r for r in audit if r["type"] == REC_FAULT
              and r["payload_hash"][16:24] == of_task]
    if len(faults) != expected:
        wrong.append(f"{len(faults)} audit records for a fault, not {expected}")
    return wrong + clock_faults(heartbeats(audit, task))


def clock_faults(beats):
    """Return what is wrong in the times of the heartbeats."""
    if len(beats) < 3:
        return [f"{len(beats)} heartbeats, so the main loop does not run"]
    gaps = [after - before for before, after in zip(beats, beats[1:])]
    if min(gaps) < HEARTBEAT_TICKS * 9 // 10 or max(gaps) > HEARTBEAT_TICKS * 11 // 10:
        return [f"heartbeats do not follow the clock: {beats[:6]}"]
    return []


def build(arch, tree):
    env = dict(os.environ)
    # The copy does not hold .toolchain, because the compiler is large.
    pinned = os.path.abspath(".toolchain/goo/bin/goo")
    if os.path.exists(pinned):
        env.setdefault("GOO", pinned)
    result = subprocess.run(["make", arch], cwd=tree, capture_output=True, text=True,
                            check=False, env=env)
    if result.returncode != 0:
        raise RuntimeError(f"build failed: {result.stderr[-500:]}")


def main(arch):
    programs = cases(arch)
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor() as pool:
        # Each program then needs a build of its own files only.
        base = os.path.join(tmp, "base")
        os.mkdir(base)
        for source in SOURCES:
            if os.path.isdir(source):
                shutil.copytree(source, os.path.join(base, source))
            else:
                shutil.copy2(source, base)
        build(arch, base)
        results = pool.map(lambda name: attempt(arch, base, name, programs[name]),
                           programs)
        failures = [f"{name}: {reason}" for name, reasons in zip(programs, results)
                    for reason in reasons]

    if failures:
        print(f"FAIL ({arch}):")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"PASS: {len(programs)} hostile user programs harmed only themselves ({arch})")
    return 0


def stop(*_):
    stopping.set()
    sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in QEMU:
        sys.exit(f"usage: {sys.argv[0]} {{{'|'.join(QEMU)}}}")
    # A cancelled CI job sends SIGTERM. Exit through the cleanup code.
    signal.signal(signal.SIGTERM, stop)
    sys.exit(main(sys.argv[1]))
