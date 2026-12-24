# Capture build without boot self-tests — design

*2026-12-15. Short design (small change). Resolves the open question in
`2026-05-19-fault-auditor-record-design.md`, section "Data provenance rule".*

## Intent

The energy model trains on the auditor telemetry stream. Today every boot runs
the self-tests in `kernel/main.c`, and they emit records that look like real
events: two fabricated `AUDITOR_REC_FAULT` records (`fault_pc` `0xDEAD0000` and
`0xCAFE0000`), provoked DENY records, a `DOMAIN_EDGE` record, and so on. Nothing
in the stream says which records are staged. Training captures must come from a
build that does not run the self-tests, so the stream holds no self-test record.
The stream is not free of all staged source: see "Known staged source: the user
test program".

## Goals

- A capture binary for x86 and ARM that contains no boot self-test code.
- The existing build (`make`, `make test`, CI) behaves exactly as it does today.
- A test binary can never be mistaken for a capture binary, and a stale object
  can never put self-test code into a capture binary.
- A check that proves the capture binary is clean, with a positive control.

## Non-goals

- RISC-V capture build. RISC-V boot is "not exercised" in CI, so a RISC-V
  capture binary would be an untested path. Add it when RISC-V boots in CI.
- Changing capture tooling (`read_telemetry.py`, QEMU serial setup) beyond what
  the check needs.
- Making the self-tests clean up after themselves in the test build.

## Anti-goals

- A capture binary that silently contains self-test code or self-test records.
- Any change to the security policy or boot path of the test build.

## Decided

- **Empty domain matrix in the capture build.** `test_ipc_enforcement()` calls
  `domain_edge_set(0, 1)` (`kernel/main.c:430`) and never removes the edge; it
  is the only `domain_edge_set` call on the boot path. The capture build therefore
  seals an empty matrix. The 0→1 edge is test pollution, not declared policy.
  Accepted cost: `make test` checks a policy (edge 0→1 present) that differs from
  the policy in the captures.
- **Compile-time flag, separate object for `main.c` only** (approach A below).

## Approaches

| Approach | For | Against |
|----------|-----|---------|
| **A. Compile-time flag; only `main.c` gets a second object (`kernel/main.capture.<arch>.o`) and the capture build links its own binary** — *picked* | Both binaries exist side by side under different names, so neither a stale object nor a wrong binary is possible. Test-binary path unchanged, so CI is unaffected. | One more link rule per arch. If another file ever uses the flag it needs its own variant; a build-time guard makes that visible. |
| B. Compile-time flag; a stamp file records the flags and forces a full rebuild when they change | Small Makefile change; also fixes stale objects for any future flag | One binary path for both builds, so a test binary can be used for a capture without warning; every switch rebuilds everything |
| C. Runtime boot argument | One binary | Self-test code stays in the capture binary; a forgotten argument corrupts the data silently (the failure mode the provenance rule rejects); `versatilepb` has no simple boot-argument path |

## Design

1. **Flag.** `LUGH_CAPTURE_BUILD`, defined only when compiling the capture
   object. Undefined means today's behaviour, so the default build needs no change.
2. **`kernel/main.c`.** `#ifndef LUGH_CAPTURE_BUILD` excludes every self-test:
   prototypes, definitions (including `static` helpers, which `-Werror` would
   otherwise flag as unused) and the calls in the boot sequence. The capture
   build logs `boot self-tests: disabled (capture build)` where the calls were.
   `domain_edges_seal()` and everything after it stay in both builds.
3. **Makefile.**
   - `X86_CAPTURE_OBJS = $(filter-out kernel/main.x86.o,$(X86_OBJS)) kernel/main.capture.x86.o`, and the same for ARM.
   - Pattern rules `%.capture.x86.o: %.c` and `%.capture.arm.o: %.c` add `-DLUGH_CAPTURE_BUILD`.
   - Binaries `build/x86/lughos-capture.bin` and `build/arm/lughos-capture.bin`.
   - Targets `capture-x86` and `capture-arm`; the `.d` files of the capture
     objects join `ALL_DEP_FILES`.
   - Guard: the capture targets fail if `LUGH_CAPTURE_BUILD` appears in any
     source file other than `kernel/main.c`.
4. **Check script** (`scripts/check_capture_build.sh`), every negative paired
   with a positive control:
   - `grep -a` on the ELF bytes of the capture binary finds none of three
     self-test strings; the same `grep -a` on the test binary finds all three.
     The strings are the symbol `test_fault_telemetry`, the log text
     `Testing auditor_fault() emit path`, and the log text
     `Workflow tests: %d/6 passed`. The third string is a log string because
     the compiler can inline the static `test_workflow` symbol away. The check
     uses `grep -a`, not `nm`, because the CI test job has no cross toolchain.
   - The boot check runs on x86 and ARM (QEMU, second serial to a file). The
     capture stream has no fault record with `fault_pc` `0xDEAD0000` or
     `0xCAFE0000` and no `DOMAIN_EDGE` record. The stream checker accepts
     "clean" only when the `kernel_task` backfill records are present. The test
     boot yields all three staged records.
   - The capture boot log contains `boot self-tests: disabled (capture build)`.
   - The capture console log has no match of `PASS|FAIL`, and the test console
     log has at least one. This catches a future self-test that the three
     strings and the three fingerprints do not know.
   - `SKIP_BINARY_CHECK=1` turns off the binary check. Use it only to prove that
     the boot check can fail. Never set it in CI.
5. **Spec update.** The "Open" paragraph in the fault-auditor spec becomes
   "Decided 2026-12-15", points here, and records the 0→1 edge as test pollution.

## Left to the builder

- Whether the check runs as a step in the existing reusable CI workflow or as a
  new `make` target that CI calls.
- Confirming that nothing outside the self-tests calls a `test_*` function.

## Known staged source: the user test program

The capture binary links and runs `user/tests/hello.c`. This is a test program,
so the capture stream is not free of staged records. On ARM the capture holds 6
records:

- `TASK_CREATE` 1
- `TASK_CREATE` 2
- `CHAN_CREATE` 1
- `DENY` op=0x200 (`OP_WRITE`, provoked by `hello.c`)
- `MSG` op=0x100 (the `hello.c` grid alert test)
- `TASK_EXIT` 2

The x86 capture holds only the first three. The x86 kernel stops at the first
switch to user mode ("qemu: fatal: invalid tss type").

Ruling: this branch does not remove these records and does not add fingerprints
for them.

Follow-up: give the capture build a boot workload that is not a test program, or
no user program. Then add a fingerprint or a clean-rule check for it.
