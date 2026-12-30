#!/usr/bin/env python3
"""Check that an object needs only the symbols that its list permits.

A service that cannot reach an allocator or a panic function cannot allocate
or panic. The linker does not prove that: the kernel defines those functions,
so the link succeeds. This check reads the optimised object, because the
compiler can add library calls such as memcpy after the source is checked.

What it does not prove: that a permitted function is harmless, that the code
writes only to its own memory, or where an indirect call goes. A call through
a function pointer needs no symbol, so a service that takes one can reach an
allocator and pass.

The list has one symbol on each line. A '#' starts a comment.

Usage: check_symbols.py --nm <nm> --allow <file.symbols> <object>
Exit status: 0 the object needs only listed symbols, 1 anything else.
"""
import argparse
import subprocess
import sys

UNDEFINED = {"U", "w", "v"}     # needed, needed if present (weak)


class CheckError(Exception):
    pass


def read_allowed(path):
    allowed = set()
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
    except OSError as err:
        raise CheckError(f"cannot read the list: {err}") from err
    for number, line in enumerate(lines, start=1):
        names = line.split("#", 1)[0].split()
        if len(names) > 1:
            raise CheckError(f"{path}:{number}: more than one symbol on a line")
        allowed.update(names)
    return allowed


def read_symbols(nm, obj):
    """Return the names that obj needs, and its global definitions as {name: kind}."""
    try:
        result = subprocess.run([nm, "-P", obj], capture_output=True, text=True,
                                check=False)
    except OSError as err:
        raise CheckError(f"cannot run {nm}: {err}") from err
    if result.returncode != 0:
        raise CheckError(f"{nm} failed on {obj}: {result.stderr.strip()}")

    needed, defined = set(), {}
    for line in result.stdout.splitlines():
        name, kind = line.split()[:2]
        if kind in UNDEFINED:
            needed.add(name)
        elif kind.isupper():
            defined[name] = kind
    return needed, defined


def check(nm, allow, obj):
    allowed = read_allowed(allow)
    needed, defined = read_symbols(nm, obj)
    # An empty object needs nothing, so it would pass and prove nothing.
    if not defined:
        raise CheckError(f"{obj} defines no global symbol")
    refused = sorted(needed - allowed)
    if refused:
        raise CheckError(f"{obj} needs symbols that {allow} does not permit: "
                         + ", ".join(refused))
    print(f"{obj}: needs {', '.join(sorted(needed)) or 'no symbol'}")


def main():
    parser = argparse.ArgumentParser(description="Check the symbols that an object needs.")
    parser.add_argument("--nm", required=True, help="nm for the format of the object")
    parser.add_argument("--allow", required=True, help="file with the permitted symbols")
    parser.add_argument("object")
    args = parser.parse_args()
    try:
        check(args.nm, args.allow, args.object)
    except CheckError as err:
        print(f"check_symbols: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
