#!/usr/bin/env python3
"""Tests for scripts/check_symbols.py.

The check is the proof that a service allocates nothing and cannot panic, so
most of these tests are objects that it must refuse.

Usage: python3 scripts/test_check_symbols.py
"""
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
CHECK = os.path.join(HERE, "check_symbols.py")

CALLS_LOG = """
extern void log_message(int level, const char *text);
void service(void) { log_message(1, "x"); }
"""
CALLS_LOG_AND_ALLOC = """
extern void log_message(int level, const char *text);
extern void *goo_alloc(unsigned long n);
void *service(void) { log_message(1, "x"); return goo_alloc(8); }
"""
CALLS_WEAK = """
extern void hidden_path(void) __attribute__((weak));
void service(void) { if (hidden_path) hidden_path(); }
"""
CALLS_NOTHING = "int service(int a) { return a + 1; }\n"


class CheckSymbols(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)

    def path(self, name):
        return os.path.join(self._dir.name, name)

    def write(self, name, text):
        with open(self.path(name), "w", encoding="utf-8") as f:
            f.write(text)
        return self.path(name)

    def compile(self, source):
        src = self.write("service.c", source)
        obj = self.path("service.o")
        subprocess.run(["cc", "-ffreestanding", "-fno-stack-protector", "-c",
                        src, "-o", obj], check=True)
        return obj

    def check(self, obj, allowed, nm="nm"):
        listing = self.write("service.symbols", allowed)
        return self.run_check(nm, listing, obj)

    def run_check(self, nm, listing, obj):
        return subprocess.run(
            [sys.executable, CHECK, "--nm", nm, "--allow", listing, obj],
            capture_output=True, text=True, check=False)

    def assert_refused(self, result, *words):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        for word in words:
            self.assertIn(word, result.stderr)

    def test_listed_symbol_passes(self):
        result = self.check(self.compile(CALLS_LOG), "log_message\n")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_object_that_needs_nothing_passes(self):
        result = self.check(self.compile(CALLS_NOTHING), "# nothing\n")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_unlisted_symbol_is_named(self):
        result = self.check(self.compile(CALLS_LOG_AND_ALLOC), "log_message\n")
        self.assert_refused(result, "goo_alloc")
        self.assertNotIn("log_message", result.stderr)

    def test_weak_reference_counts(self):
        # A weak reference links with no definition, so the linker is silent.
        result = self.check(self.compile(CALLS_WEAK), "log_message\n")
        self.assert_refused(result, "hidden_path")

    def test_comment_allows_nothing(self):
        result = self.check(self.compile(CALLS_LOG_AND_ALLOC),
                            "log_message  # not goo_alloc\n# goo_alloc\n")
        self.assert_refused(result, "goo_alloc")

    def test_part_of_a_name_allows_nothing(self):
        result = self.check(self.compile(CALLS_LOG), "log_message_transaction\nlog\n")
        self.assert_refused(result, "log_message")

    def test_two_names_on_a_line_are_an_error(self):
        result = self.check(self.compile(CALLS_LOG), "log_message goo_alloc\n")
        self.assert_refused(result, "service.symbols:1")

    # "No undefined symbols" and "nm read nothing" must not look the same.
    def test_missing_object_fails(self):
        self.assert_refused(self.check(self.path("absent.o"), "log_message\n"), "absent.o")

    def test_file_that_is_no_object_fails(self):
        obj = self.write("text.o", "this is not an object\n")
        self.assert_refused(self.check(obj, "log_message\n"), "text.o")

    def test_object_with_no_function_fails(self):
        self.assert_refused(self.check(self.compile("\n"), "log_message\n"), "defines no")

    def test_missing_list_fails(self):
        obj = self.compile(CALLS_NOTHING)
        self.assert_refused(self.run_check("nm", self.path("absent.symbols"), obj),
                            "absent.symbols")

    def test_missing_nm_fails(self):
        obj = self.compile(CALLS_NOTHING)
        self.assert_refused(self.check(obj, "", nm="no-such-nm"), "no-such-nm")


if __name__ == "__main__":
    unittest.main()
