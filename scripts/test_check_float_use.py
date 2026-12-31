#!/usr/bin/env python3
"""Tests for scripts/check_float_use.py.

Usage: python3 scripts/test_check_float_use.py
"""
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
CHECK = os.path.join(HERE, "check_float_use.py")
sys.path.insert(0, HERE)
from check_float_use import uses_float  # noqa: E402

INTEGER = "int add(int a, int b) { return a + b; }\n"
DOUBLE = "double add(double a, double b) { return a + b; }\n"


def code(instruction):
    return f'void use(void) {{ __asm__ volatile("{instruction}"); }}\n'


class CheckFloatUse(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)

    def compile(self, name, source, *flags):
        src = os.path.join(self._dir.name, name + ".c")
        with open(src, "w", encoding="utf-8") as f:
            f.write(source)
        obj = src[:-2] + ".o"
        subprocess.run(["cc", "-m32", "-ffreestanding", *flags, "-c", src, "-o", obj],
                       check=True)
        return obj

    def check(self, *objects, objdump="objdump"):
        return subprocess.run([sys.executable, CHECK, "--objdump", objdump, *objects],
                              capture_output=True, text=True, check=False)

    def assert_refused(self, result, *words):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        for word in words:
            self.assertIn(word, result.stderr)

    def test_integer_code_passes(self):
        result = self.check(self.compile("integer", INTEGER))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_compiled_float_code_is_refused(self):
        for flags in (["-mno-sse"], ["-msse2", "-mfpmath=sse"]):
            with self.subTest(flags=flags):
                self.assert_refused(
                    self.check(self.compile("integer", INTEGER),
                               self.compile("double", DOUBLE, *flags)),
                    "double.o", "add")

    def test_single_instructions_are_refused(self):
        # fsave waits, and so reports the error of a user program in the kernel.
        for instruction in ("fwait", "fsave (%eax)", "fxsave (%eax)", "emms", "fld1",
                            "movd %eax, %mm0", "movups %xmm0, %xmm1", "ldmxcsr (%eax)",
                            "vzeroupper", "kmovw %eax, %k1", "kandw %k1, %k2, %k3"):
            with self.subTest(instruction=instruction):
                self.assert_refused(self.check(self.compile("one", code(instruction))),
                                    "one.o", "use")

    def test_the_task_switch_passes(self):
        for function, instruction in (("x86_context_switch", "fnsave (%esp)"),
                                      ("x86_context_switch", "frstor (%esp)"),
                                      ("x86_context_switch", "fxrstor (%esp)"),
                                      ("x86_fpu_init", "fninit")):
            with self.subTest(instruction=instruction):
                source = code(instruction).replace("use", function)
                result = self.check(self.compile("switch", source))
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_same_instruction_in_another_function_is_refused(self):
        for function, instruction in (("x86_fpu_init", "frstor (%esp)"),
                                      ("x86_context_switch", "fninit"),
                                      ("syscall_handler", "fninit"),
                                      ("syscall_handler", "fnsave (%esp)")):
            with self.subTest(function=function, instruction=instruction):
                source = code(instruction).replace("use", function)
                self.assert_refused(self.check(self.compile("other", source)), function)

    # As arm-none-eabi-objdump prints them. The x86 build has no ARM compiler.
    def test_arm_instructions(self):
        for instruction in ("vmov\ts0, r0", "vldr\td7, [r3]", "vmsr\tfpexc, r0",
                            "fmsr\ts0, r0", "mcr\t10, 0, r0, cr0, cr0, {0}",
                            "mrc\tp11, 0, r0, c0, c0, {0}", "ldc\t11, cr0, [r0]"):
            with self.subTest(instruction=instruction):
                self.assertTrue(uses_float(instruction))
        for instruction in ("mcr\t15, 0, r0, cr8, cr7, {0}", "mrc\tp15, 0, r0, c1, c0, {0}",
                            "ldmfd\tsp!, {r0, r1}", "b\t10 <fpu>", "mov\tr10, #11"):
            with self.subTest(instruction=instruction):
                self.assertFalse(uses_float(instruction))

    def test_x86_integer_instructions(self):
        for instruction in ("cs nopw 0x0(%eax,%eax,1)", "mov    %fs,%eax", "verw   %ax",
                            "movl   $0x10,%fs:0x0", "call   10 <fmm>"):
            with self.subTest(instruction=instruction):
                self.assertFalse(uses_float(instruction))

    def test_no_code_is_refused(self):
        self.assert_refused(self.check(self.compile("data", "int value = 1;\n")),
                            "no instruction")

    def test_objdump_failure_is_refused(self):
        self.assert_refused(self.check(self.compile("integer", INTEGER), objdump="no-objdump"),
                            "no-objdump")
        broken = os.path.join(self._dir.name, "broken.o")
        with open(broken, "w", encoding="utf-8") as f:
            f.write("not an object")
        self.assert_refused(self.check(self.compile("integer", INTEGER), broken), "broken.o")


if __name__ == "__main__":
    unittest.main()
