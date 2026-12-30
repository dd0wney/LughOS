#!/usr/bin/env python3
"""Test that a task switch changes nothing in a user program.

Run from the repo root, with the toolchain of the architecture installed:
    python3 scripts/test_task_switch.py x86
Exit 0 = a calculation that uses every register gave the same result with and
without task switches, alone and beside a second program. The limit for one
boot is LUGHOS_TEST_TIMEOUT seconds (default 60).
"""
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from typing import NamedTuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_user_isolation import (  # noqa: E402
    BOOT_LIMIT_S, QEMU, SOURCES, build, read, stop, stopping)

# Each round changes every register, and the carry flag goes from one addition
# to the next. So one wrong bit after a switch changes the result. The counter
# is on the stack.
CALCULATE = {
    "x86": r"""
    .globl calculate
calculate:                      # unsigned calculate(unsigned seed, unsigned rounds)
    pushal
    pushl %gs
    movl 40(%esp), %eax
    movl 44(%esp), %ecx
    xorl %ebx, %ebx
    movw %bx, %gs               # the kernel must also keep this
    pushl %ecx
    leal 0x11111111(%eax), %ebx
    leal 0x22222222(%eax), %ecx
    leal 0x33333333(%eax), %edx
    leal 0x44444444(%eax), %esi
    leal 0x55555555(%eax), %edi
    leal 0x66666666(%eax), %ebp
    std                         # and this
    clc
1:  adcl %ebx, %eax
    adcl %ecx, %ebx
    adcl %edx, %ecx
    adcl %esi, %edx
    adcl %edi, %esi
    adcl %ebp, %edi
    rcll $7, %ebp
    YIELD
    decl (%esp)                 # keeps the carry flag
    jnz 1b
    adcl %ebx, %eax
    adcl %ecx, %eax
    adcl %edx, %eax
    adcl %esi, %eax
    adcl %edi, %eax
    adcl %ebp, %eax
    movl %gs, %ebx
    addl %ebx, %eax
    pushfl
    popl %ebx
    andl $0x400, %ebx           # the direction flag
    addl %ebx, %eax
    cld
    addl $4, %esp
    popl %gs
    movl %eax, 28(%esp)
    popal
    ret
""",
    "arm": r"""
    .globl calculate
calculate:                      @ unsigned calculate(unsigned seed, unsigned rounds)
    push {r4-r11, lr}
    push {r1}
    add  r1, r0, #0x11000000
    add  r2, r1, #0x00220000
    add  r3, r2, #0x00003300
    add  r4, r3, #0x00000044
    add  r5, r4, #0x55000000
    add  r6, r5, #0x00660000
    add  r7, r6, #0x00007700
    add  r8, r7, #0x00000088
    add  r9, r8, #0x99000000
    add  r10, r9, #0x00aa0000
    add  r11, r10, #0x0000bb00
    add  r12, r11, #0x000000cc
    add  lr, r12, #0xdd000000
    adds r0, r0, #0             @ carry = 0
1:  adcs r0, r0, r1, ror #3
    adcs r1, r1, r2
    adcs r2, r2, r3
    adcs r3, r3, r4
    adcs r4, r4, r5
    adcs r5, r5, r6
    adcs r6, r6, r7
    adcs r7, r7, r8
    adcs r8, r8, r9
    adcs r9, r9, r10
    adcs r10, r10, r11
    adcs r11, r11, r12
    adcs r12, r12, lr
    adcs lr, lr, r0, ror #7
    YIELD
    push {r0}
    ldr  r0, [sp, #4]
    sub  r0, r0, #1
    str  r0, [sp, #4]
    teq  r0, #0                 @ keeps the carry flag
    pop  {r0}
    bne  1b
    adcs r0, r0, r1
    adcs r0, r0, r2
    adcs r0, r0, r3
    adcs r0, r0, r4
    adcs r0, r0, r5
    adcs r0, r0, r6
    adcs r0, r0, r7
    adcs r0, r0, r8
    adcs r0, r0, r9
    adcs r0, r0, r10
    adcs r0, r0, r11
    adcs r0, r0, r12
    adc  r0, r0, lr
    add  sp, sp, #4
    pop  {r4-r11, pc}
""",
}
# SYS_YIELD in the middle of the calculation. On ARM a system call does not keep
# r0 to r3 and r12.
YIELD = {
    "x86": "pushl %eax; movl $5, %eax; int $0x80; popl %eax",
    "arm": "push {r0-r3, r7, r12}; mov r7, #5; svc #0; pop {r0-r3, r7, r12}",
}

PROGRAM = """\
#include "../lib/user.h"
__asm__(".section .text.calculate, \\"ax\\"\\n" %(calculate)s ".previous\\n");
unsigned calculate(unsigned seed, unsigned rounds);

static volatile unsigned checked, damaged;

static void show(const char *name, unsigned value) {
    char text[12] = "00000000\\n";
    for (int i = 7; i >= 0; i--, value >>= 4) text[i] = "0123456789abcdef"[value & 15u];
    print(name);
    print(text);
}

int main(void) {
    unsigned char here;
    if ((unsigned)&here < %(second_stack)s) {     /* the second program */
        const unsigned first = calculate(2u, %(rounds)s / 100u);
        for (;; checked++) if (calculate(2u, %(rounds)s / 100u) != first) damaged++;
    }
    show("result: ", calculate(1u, %(rounds)s));
    show("checked: ", checked);
    show("damaged: ", damaged);
    return 0;
}
"""

# A second task runs the same program on its own user stack.
SECOND_STACK = "0x006f0000u"
SECOND_PROGRAM = (
    ("kernel/main.c", "void kmain(void) {\n", f"""\
static void second_task(void) {{
    (void)spl0();
    enter_user_mode(0x400000u, {SECOND_STACK});
}}

void kmain(void) {{
"""),
    ("kernel/main.c", "            program = task_find(user_init_task.task_id);\n", """\
            program = task_find(user_init_task.task_id);
            static task_t second = { .cap_mask = CAP_IPC_SEND };
            if (create_task(&second) != 0 ||
                task_start(task_find(second.task_id), second_task) != 0)
                log_message(LOG_ERROR, "FAIL: no second program\\n");
"""),
)


class Run(NamedTuple):
    """One boot of the calculation."""
    rounds: int
    switches: bool = False      # with SYS_YIELD in each round
    second: bool = False        # beside a second program
    kernel_edits: tuple = ()


def runs(_arch):
    """Return groups of runs. In each group, the first run has no switches, and
    all the others must give the same result."""
    return {
        "yield": {
            "without a switch": Run(20000),
            "a switch in each round": Run(20000, switches=True),
            "a second program": Run(20000, switches=True, second=True,
                                    kernel_edits=SECOND_PROGRAM),
        },
    }


def calculate(arch, base, name, run):
    """Boot one run. Return (result, reasons why the run is wrong)."""
    tree = os.path.join(os.path.dirname(base), re.sub(r"\W+", "-", name))
    shutil.copytree(base, tree)
    code = CALCULATE[arch].replace("YIELD", YIELD[arch] if run.switches else "")
    with open(os.path.join(tree, "user/tests/hello.c"), "w", encoding="utf-8") as f:
        f.write(PROGRAM % {
            "calculate": "\n".join(f'"{line}\\n"' for line in code.splitlines()),
            "rounds": f"{run.rounds}u", "second_stack": SECOND_STACK})
    for path, old, new in run.kernel_edits:
        with open(os.path.join(tree, path), "r+", encoding="utf-8") as f:
            text = f.read()
            if text.count(old) != 1:
                return None, [f"cannot edit {path}"]
            f.seek(0)
            f.write(text.replace(old, new))
            f.truncate()
    build(arch, tree)
    log = boot(arch, tree)

    values = {key: int(value, 16) for key, value in
              re.findall(r"^(result|checked|damaged): ([0-9a-f]{8})$", log, re.M)}
    wrong = []
    if "the kernel continues" not in log or len(values) != 3:
        wrong.append(f"the program did not end; log: {log[-300:]!r}")
    if re.search(r"PANIC|FAIL: ", log):
        wrong.append(f"the kernel reports a problem; log: {log[-300:]!r}")
    if values.get("damaged"):
        wrong.append(f"{values['damaged']} wrong results in the second program")
    if bool(values.get("checked")) != run.second:
        wrong.append(f"the second program ended {values.get('checked')} calculations")
    return values.get("result"), wrong


def boot(arch, tree):
    """Boot the kernel in tree until the first program ended. Return its log."""
    path = os.path.join(tree, "boot.log")
    with subprocess.Popen(
            QEMU[arch] + ["-kernel", f"build/{arch}/lughos.bin", "-display", "none",
                          "-no-reboot", "-serial", f"file:{path}", "-serial", "null"],
            cwd=tree, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL) as qemu:
        try:
            deadline = time.monotonic() + BOOT_LIMIT_S
            while time.monotonic() < deadline and not stopping.wait(0.2):
                if re.search(rb"the kernel continues|PANIC", read(path)):
                    break
        finally:
            qemu.kill()
    return read(path).decode(errors="replace")


def main(arch):
    groups = runs(arch)
    names = [(group, name) for group, members in groups.items() for name in members]
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor() as pool:
        base = os.path.join(tmp, "base")
        os.mkdir(base)
        for source in SOURCES:
            if os.path.isdir(source):
                shutil.copytree(source, os.path.join(base, source))
            else:
                shutil.copy2(source, base)
        build(arch, base)
        results = dict(zip(names, pool.map(
            lambda key: calculate(arch, base, "-".join(key), groups[key[0]][key[1]]),
            names)))

    failures = [f"{group}, {name}: {reason}" for (group, name), (_, reasons)
                in results.items() for reason in reasons]
    for group, members in groups.items():
        expected = results[group, next(iter(members))][0]
        for name in members:
            result = results[group, name][0]
            if result is None or result != expected:
                failures.append(f"{group}, {name}: result {result}, not {expected}")
    if failures:
        print(f"FAIL ({arch}):")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"PASS: {len(names)} calculations, and no switch changed a result ({arch})")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in QEMU:
        sys.exit(f"usage: {sys.argv[0]} {{{'|'.join(QEMU)}}}")
    signal.signal(signal.SIGTERM, stop)
    sys.exit(main(sys.argv[1]))
