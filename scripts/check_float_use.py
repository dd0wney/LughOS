#!/usr/bin/env python3
"""Check that the kernel does not use floating-point or vector registers.

These registers belong to the user programs. The kernel does not save them when
an interrupt or a system call starts, so one instruction there would change the
data of a program. A compiler can also use them for code that has no
floating-point numbers, for example to copy memory. This check thus reads the
objects.

The task switch saves and restores the x87 registers, and the boot clears them.
Only those two functions can use the instructions for that.

What it does not prove: that assembly code has no such instruction written as a
number, because objdump shows that as data on ARM. It also proves nothing about
RISC-V. The kernel is built for a CPU without these registers there, and the
assembler refuses such an instruction.

Usage: check_float_use.py --objdump <objdump> <object>...
Exit status: 0 the kernel does not use the registers, 1 anything else.
"""
import argparse
import re
import subprocess
import sys

PERMITTED = {("x86_context_switch", "fnsave"), ("x86_context_switch", "frstor"),
             ("x86_context_switch", "fxrstor"), ("x86_fpu_init", "fninit")}
# Each x87 and old VFP instruction starts with f, and each AVX and VFP one with v.
# verr and verw test a segment, so they pass. The instructions for virtual
# machines, for example vmcall, do not pass, but this kernel uses none.
NAME = re.compile(r"(f|v(?!er[rw]$)|emms$|(ld|st)mxcsr$|xsave|xrstor)")
REGISTER = re.compile(r"%(st|[xyz]?mm\d|k[0-7])")
# The VFP unit is coprocessor 10 and 11 of an ARM CPU.
COPROCESSOR = re.compile(r"(mcr|mrc|cdp|ldc|stc)\S*\s+p?1[01],")
PREFIX = re.compile(r"((cs|ds|es|fs|gs|ss|lock|rep\w*|data16|addr16)\s+)+")


class CheckError(Exception):
    pass


def uses_float(instruction, function=""):
    """The arguments are an instruction as objdump prints it, and its function."""
    instruction = PREFIX.sub("", instruction, count=1)
    name = instruction.split(None, 1)[0]
    return (function, name) not in PERMITTED and bool(
        NAME.match(name) or REGISTER.search(instruction) or COPROCESSOR.match(instruction))


def read_code(objdump, obj):
    """Return (function, instruction) for all the code of an object."""
    try:
        result = subprocess.run([objdump, "-d", obj], capture_output=True, text=True,
                                check=False)
    except OSError as err:
        raise CheckError(f"cannot run {objdump}: {err}") from err
    if result.returncode != 0:
        raise CheckError(f"{objdump} {obj}: {result.stderr.strip()}")
    function, found = "?", []
    for line in result.stdout.splitlines():
        start = re.match(r"[0-9a-f]+ <(.*)>:$", line)
        if start:
            function = start.group(1)
        fields = line.split("\t", 2)    # address, bytes, instruction
        if len(fields) == 3 and fields[2].strip():
            found.append((function, fields[2].strip()))
    return found


def check(objdump, objects):
    count, refused = 0, []
    for obj in objects:
        code = read_code(objdump, obj)
        count += len(code)
        refused += [f"{obj}: {function} uses '{instruction}'"
                    for function, instruction in code if uses_float(instruction, function)]
    if count == 0:
        raise CheckError("no instruction in the objects, so the check would prove nothing")
    if refused:
        raise CheckError("\n".join(refused))
    print(f"{count} instructions, and none uses the floating-point registers of a program")


def main():
    parser = argparse.ArgumentParser(
        description="Check that the kernel does not use floating-point registers.")
    parser.add_argument("--objdump", required=True, help="objdump for the format of the objects")
    parser.add_argument("objects", nargs="+", help="every object of the link")
    args = parser.parse_args()
    try:
        check(args.objdump, args.objects)
    except CheckError as err:
        print(f"check_float_use: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
