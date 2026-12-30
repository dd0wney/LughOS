#!/usr/bin/env python3
"""Check that no other object uses the variables of a Goo object.

Goo has no 'static', so each package variable becomes a global symbol. C code
could then declare it extern and write to it, for example to break the seal of
the domain matrix. The linker would accept that. The variables of an owner are
thus private here, and its functions are its interface.

What it does not prove: that nobody writes to the memory through a pointer.

Usage: check_private_data.py --nm <nm> --owners "<object> ..." <object>...
       Give every object of the link, the owners too.
Exit status: 0 the variables are private, 1 anything else.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_symbols import CheckError, read_symbols  # noqa: E402

FUNCTIONS = {"T", "W"}


def check(nm, owners, objects):
    if not owners:
        raise CheckError("no owners, so the check would prove nothing")
    not_linked = sorted(set(owners) - set(objects))
    if not_linked:
        raise CheckError(f"not in the link: {', '.join(not_linked)}")

    symbols = {obj: read_symbols(nm, obj) for obj in objects}
    refused = []
    for owner in owners:
        private = {name for name, kind in symbols[owner][1].items() if kind not in FUNCTIONS}
        for obj, (needed, defined) in symbols.items():
            used = sorted(private & (needed | defined.keys()))
            if obj != owner and used:
                refused.append(f"{obj} uses {', '.join(used)}, which is private to {owner}")
        if private:
            print(f"{owner}: only this object uses {', '.join(sorted(private))}")
    if refused:
        raise CheckError("\n".join(refused))


def main():
    parser = argparse.ArgumentParser(
        description="Check that no other object uses the variables of a Goo object.")
    parser.add_argument("--nm", required=True, help="nm for the format of the objects")
    parser.add_argument("--owners", required=True, help="Goo objects, with spaces between them")
    parser.add_argument("objects", nargs="+", help="every object of the link")
    args = parser.parse_args()
    try:
        check(args.nm, args.owners.split(), args.objects)
    except CheckError as err:
        print(f"check_private_data: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
