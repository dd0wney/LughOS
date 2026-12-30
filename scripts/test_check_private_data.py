#!/usr/bin/env python3
"""Tests for scripts/check_private_data.py.

Usage: python3 scripts/test_check_private_data.py
"""
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
CHECK = os.path.join(HERE, "check_private_data.py")

OWNER = """
unsigned matrix[8];
int sealed = 1;
int allowed(int i) { return sealed && matrix[i & 7]; }
"""
USES_FUNCTION = "extern int allowed(int);\nint user(void) { return allowed(1); }\n"
READS = "extern unsigned matrix[8];\nunsigned user(void) { return matrix[0]; }\n"
WRITES = "extern int sealed;\nvoid user(void) { sealed = 0; }\n"
# With -fcommon the linker merges this with the variable of the owner.
SAME_NAME = "unsigned matrix[8];\nunsigned user(void) { return matrix[0]; }\n"
OWN_STATIC = "static int sealed;\nint user(void) { return sealed++; }\n"


class CheckPrivateData(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.owner = self.compile("owner", OWNER)

    def compile(self, name, source, *flags):
        src = os.path.join(self._dir.name, name + ".c")
        with open(src, "w", encoding="utf-8") as f:
            f.write(source)
        obj = src[:-2] + ".o"
        subprocess.run(["cc", "-ffreestanding", *flags, "-c", src, "-o", obj], check=True)
        return obj

    def check(self, *objects, owners=None, nm="nm"):
        owners = [self.owner] if owners is None else owners
        return subprocess.run(
            [sys.executable, CHECK, "--nm", nm, "--owners", " ".join(owners), *objects],
            capture_output=True, text=True, check=False)

    def assert_refused(self, result, *words):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        for word in words:
            self.assertIn(word, result.stderr)

    def test_function_of_the_owner_is_public(self):
        result = self.check(self.owner, self.compile("user", USES_FUNCTION))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("matrix, sealed", result.stdout)

    def test_static_variable_with_the_same_name_passes(self):
        result = self.check(self.owner, self.compile("user", OWN_STATIC))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_read_is_refused(self):
        self.assert_refused(self.check(self.owner, self.compile("reader", READS)),
                            "reader.o", "matrix", "owner.o")

    def test_write_is_refused(self):
        self.assert_refused(self.check(self.owner, self.compile("writer", WRITES)),
                            "writer.o", "sealed")

    def test_second_definition_is_refused(self):
        for flag in ("-fcommon", "-fno-common"):
            with self.subTest(flag=flag):
                self.assert_refused(
                    self.check(self.owner, self.compile("twin", SAME_NAME, flag)),
                    "twin.o", "matrix")

    def test_owner_is_checked_against_another_owner(self):
        reader = self.compile("reader", READS)
        self.assert_refused(self.check(self.owner, reader, owners=[self.owner, reader]),
                            "reader.o", "matrix")

    def test_order_of_the_objects_does_not_matter(self):
        self.assert_refused(self.check(self.compile("writer", WRITES), self.owner), "sealed")

    def test_owner_that_is_not_linked_is_refused(self):
        self.assert_refused(self.check(self.compile("user", USES_FUNCTION)), "owner.o")

    def test_no_owners_is_refused(self):
        self.assert_refused(self.check(self.owner, owners=[]), "no owners")

    def test_nm_failure_is_refused(self):
        self.assert_refused(self.check(self.owner, nm="nm-that-does-not-exist"), "nm-that")
        broken = os.path.join(self._dir.name, "broken.o")
        with open(broken, "w", encoding="utf-8") as f:
            f.write("not an object")
        self.assert_refused(self.check(self.owner, broken), "broken.o")


if __name__ == "__main__":
    unittest.main()
