# Capture Build Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build an x86 and ARM kernel binary without boot self-tests, to capture telemetry for the energy model, and prove in CI that it is clean.

**Architecture:** A `LUGH_CAPTURE_BUILD` macro compiles the self-tests out of `kernel/main.c`. Only `main.c` gets a second object (`kernel/main.capture.<arch>.o`); every other object is shared, and the capture build links its own binary `build/<arch>/lughos-capture.bin`. A Python checker classifies a telemetry capture as clean or staged; a shell script checks both binaries' bytes and boots both under QEMU, each negative paired with a positive control on the test binary.

**Tech Stack:** C (freestanding, `-Werror`), GNU make, bash, Python 3 (stdlib only), QEMU (`qemu-system-i386`, `qemu-system-arm -M versatilepb`), GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-15-capture-build-design.md` (and the "Data provenance rule" section of `docs/superpowers/specs/2026-05-19-fault-auditor-record-design.md`).

## Global Constraints

- Macro name: `LUGH_CAPTURE_BUILD`. Undefined = today's behaviour.
- Capture binaries: `build/x86/lughos-capture.bin`, `build/arm/lughos-capture.bin`. Test binaries keep `build/<arch>/lughos.bin`.
- Make targets: `capture-x86`, `capture-arm`. No RISC-V capture target.
- Capture boot log line, exact: `boot self-tests: disabled (capture build)`
- Staged fingerprints: FAULT records (type 9) with `fault_pc` (the `operation` field) `0xDEAD0000` or `0xCAFE0000`; any DOMAIN_EDGE record (type 8).
- Record format: 44 bytes, `'<IHHQBBBBII16s'`, magic `0x4C474849` (see `scripts/read_telemetry.py`).
- x86 auditor stream: COM2, the second `-serial`. ARM auditor stream: PL011 UART1 (`0x101F2000`), also the second `-serial` on `versatilepb`.
- `-Werror` stays on: every `static` self-test helper must be excluded with its callers.
- `make`, `make test`, `run_unit_tests.sh` and existing CI results must not change.
- Quote every glob passed to `grep`/`find` (`--include='*.c'`): an unquoted glob that matches nothing is a hard error in zsh and prints nothing.

## Review Focus

1. **Switching builds back and forth** (`make x86`, `make capture-x86`, edit `main.c`, `make x86`): each binary must still be what its name says. Test in Task 2 Step 7.
2. **An empty or missing telemetry file** (serial path wrong, auditor not drained before timeout): "no staged records" must not read as clean. Test in Task 1 (`test_empty_file_fails_clean`).
3. **A truncated last record** (QEMU killed mid-write by `timeout`): the checker ignores the partial tail and reports it; it does not crash. Test in Task 1.
4. **The flag used in a second file later**: the build must fail and name the file. Test in Task 2 Step 8.
5. **The checker pointed at the test binary**: the capture check must fail, proving it can. Test in Task 3 Step 3.

---

### Task 0: Commit the pending docs

- [ ] **Step 1: Commit the provenance-rule amendment and the design doc**

```bash
git add docs/superpowers/specs/2026-05-19-fault-auditor-record-design.md \
        docs/superpowers/specs/2026-12-15-capture-build-design.md \
        docs/superpowers/plans/2026-12-15-capture-build.md
git commit -m "docs(jepa-prep): data provenance rule and capture build design"
```

### Task 1: Telemetry stream checker

**Files:**
- Create: `scripts/check_capture_stream.py`
- Test: `scripts/test_check_capture_stream.py` (same style as `scripts/test_fault_record.py`: builds records with `struct.pack`, runs the CLI with `subprocess`, asserts on exit code and output, exit 0 = all pass)

**Interfaces:**
- Produces: CLI `python3 scripts/check_capture_stream.py FILE --expect {clean,staged}`. Exit 0 = expectation met, 1 = not met or unreadable. Prints one verdict line that names FILE, the record count, and the staged count.
- Produces: `load_records(path: str) -> tuple[list[dict], int]` — records (dicts from `read_telemetry.parse_record`) and the number of trailing bytes ignored. Raises `ValueError` on a record whose magic is not `0x4C474849`.
- Produces: `staged_records(records: list[dict]) -> list[dict]` — the records that match the staged fingerprints.
- Rules: `clean` = at least one record and zero staged. `staged` = at least one FAULT `0xDEAD0000`, at least one FAULT `0xCAFE0000`, and at least one DOMAIN_EDGE.

- [ ] **Step 1: Write the failing tests** in `scripts/test_check_capture_stream.py`:
  - `test_clean_stream_passes`: one TASK_CREATE (type 4) record → `--expect clean` exits 0.
  - `test_dead_fault_fails_clean`: FAULT, `operation=0xDEAD0000` → `--expect clean` exits 1.
  - `test_cafe_fault_fails_clean`: FAULT, `operation=0xCAFE0000` → `--expect clean` exits 1.
  - `test_domain_edge_fails_clean`: DOMAIN_EDGE → `--expect clean` exits 1.
  - `test_real_fault_is_clean`: FAULT, `operation=0x00010234` → `--expect clean` exits 0.
  - `test_empty_file_fails_clean`: zero-byte file → `--expect clean` exits 1, output contains `no records`.
  - `test_trailing_partial_record_ignored`: one TASK_CREATE + 20 bytes → `--expect clean` exits 0, output contains `20 trailing bytes`.
  - `test_bad_magic_fails`: one record with magic `0` → exit 1 for both expectations.
  - `test_staged_requires_all_three`: DEAD + CAFE + DOMAIN_EDGE → `--expect staged` exits 0; each of the three subsets missing one → exits 1.

- [ ] **Step 2: Run the tests and confirm they fail**

Run: `python3 scripts/test_check_capture_stream.py`
Expected: non-zero exit; failures report that `scripts/check_capture_stream.py` does not exist.

- [ ] **Step 3: Implement `load_records` and the CLI** in `scripts/check_capture_stream.py`. Import `parse_record` and `RECORD_FMT` from `read_telemetry` (same directory, on `sys.path` when run as a script).

- [ ] **Step 4: Implement `staged_records(records)`** — *user contribution (5-10 lines)*. This function is the definition of "staged" that the training data depends on. Use the fingerprints in Global Constraints.

- [ ] **Step 5: Run the tests and confirm they pass**

Run: `python3 scripts/test_check_capture_stream.py; echo "exit=$?"`
Expected: every test reports PASS, `exit=0`.

- [ ] **Step 6: Commit**

```bash
git add scripts/check_capture_stream.py scripts/test_check_capture_stream.py
git commit -m "feat(scripts): classify a telemetry capture as clean or staged"
```

### Task 2: Capture build (main.c, Makefile, guard)

**Files:**
- Create: `scripts/check_capture_build.sh`
- Modify: `kernel/main.c` (prototypes `:19-29`, test definitions from `:50` on, boot calls `:1860-1878`)
- Modify: `Makefile` (object lists `:135-140`, binaries `:148-149`, link rules `:226-238`, pattern rules `:246-262`, `ALL_DEP_FILES` `:180`, `.PHONY` `:371`)

**Interfaces:**
- Produces: `make capture-x86` → `build/x86/lughos-capture.bin`; `make capture-arm` → `build/arm/lughos-capture.bin`.
- Produces: `scripts/check_capture_build.sh ARCH` (ARCH is `x86` or `arm`). Does not call `make`: CI's test job has no cross toolchain. Exit 0 = all checks pass, 1 = a check failed (prints which), 2 = unsupported ARCH. Env overrides `CAPTURE_BIN` and `TEST_BIN` default to `build/$ARCH/lughos-capture.bin` and `build/$ARCH/lughos.bin`.
- Binary check (my call, replaces `nm` from the design): `grep -aq` on the ELF bytes. The CI test job has no target `nm`; the symbol name lives in `.strtab` and the log string in `.rodata`, and the positive control proves both are findable.

- [ ] **Step 1: Write `scripts/check_capture_build.sh` with the binary checks only**
  - `TEST_BIN` contains `test_fault_telemetry` and `Testing auditor_fault() emit path` (positive control; if absent, fail with "instrument cannot see self-test code").
  - `CAPTURE_BIN` exists and contains neither string.

- [ ] **Step 2: Run it and confirm it fails**

Run: `make x86 && ./scripts/check_capture_build.sh x86; echo "exit=$?"`
Expected: `exit=1`, message names `build/x86/lughos-capture.bin` as missing.

- [ ] **Step 3: Exclude the self-tests in `kernel/main.c`**
  - Wrap the `test_*` prototypes and every contiguous run of self-test definitions (including the `static` helpers and their data: `nng_test_body_eq`, `test_task_lifecycle_body_a/b`, `fake_*_checkpoint` and `fake_storage_ops`, `wf_reset`, `wf_mark`, `wf_trace_is`, `wf_log_fail`; everything from `:30` to the line before `kmain` at `:1742` is self-test code, so one guard may cover it if that holds after a read) in `#ifndef LUGH_CAPTURE_BUILD`. Code between test definitions that is not a self-test stays outside the guard.
  - Replace the boot calls with `#ifndef LUGH_CAPTURE_BUILD` … calls … `#else` `log_message(LOG_INFO, "boot self-tests: disabled (capture build)\n");` `#endif`. A comment above it states why (provenance rule; link the design doc).
  - First confirm with `grep -rn 'test_[a-z_]*(' --include='*.c' --include='*.h' kernel services include user` that no file other than `kernel/main.c` calls a self-test.

- [ ] **Step 4: Add the capture build to the `Makefile`**
  - `X86_CAPTURE_OBJS = $(filter-out kernel/main.x86.o,$(X86_OBJS)) kernel/main.capture.x86.o`, same for ARM.
  - `X86_CAPTURE_BIN = $(X86_OUT)/lughos-capture.bin`, same for ARM; link rules copy the existing ones with the capture objects and `$(X86_USER_OBJ)` / `$(ARM_USER_OBJ)`.
  - Pattern rules `%.capture.x86.o: %.c` and `%.capture.arm.o: %.c`, each adding `-DLUGH_CAPTURE_BUILD` to the arch CFLAGS. Place them **before** `%.x86.o: %.c` / `%.arm.o: %.c`.
  - `capture-x86` / `capture-arm` follow the `x86:` / `arm:` toolchain-check shape and build `user_<arch>`, `capture-guard`, then the capture binary.
  - Capture objects' `.d` files join `ALL_DEP_FILES`; new targets join `.PHONY`. `make clean` already removes `kernel/*.o`.
  - A comment says why only `main.c` has a variant (the stale-object failure the design rules out).

- [ ] **Step 5: Add `capture-guard`**

The guard lists files that contain `LUGH_CAPTURE_BUILD` across `kernel services include lib user` with `--include='*.c' --include='*.h' --include='*.S'`. It fails if `kernel/main.c` is **not** in the list (instrument broken) or if any other file is (prints the file names).

- [ ] **Step 6: Build both variants and run the binary checks**

Run: `make clean && make x86 capture-x86 arm capture-arm && ./scripts/check_capture_build.sh x86 && ./scripts/check_capture_build.sh arm; echo "exit=$?"`
Expected: both builds succeed with `-Werror`; `exit=0`.

- [ ] **Step 7: Prove the default build is unchanged and switching is safe (Review Focus 1)**

Run: `touch kernel/main.c && make x86 && make capture-x86 && make arm && ./scripts/run_unit_tests.sh x86 && ./scripts/run_unit_tests.sh arm && ./scripts/check_capture_build.sh x86 && ./scripts/check_capture_build.sh arm; echo "exit=$?"`
Expected: both unit tests print `booted and passed`; `exit=0`.

- [ ] **Step 8: Prove the guard fires (Review Focus 4)**

Run: add the line `/* LUGH_CAPTURE_BUILD */` to the end of `kernel/log.c`, then `make capture-x86; echo "exit=$?"`.
Expected: non-zero exit, output names `kernel/log.c`. Then revert `kernel/log.c` (`git checkout kernel/log.c`) and confirm `make capture-x86` succeeds.

- [ ] **Step 9: Commit**

```bash
git add kernel/main.c Makefile scripts/check_capture_build.sh
git commit -m "feat(build): add capture build without boot self-tests"
```

### Task 3: Boot checks, CI and docs

**Files:**
- Modify: `scripts/check_capture_build.sh`
- Modify: `.github/workflows/reusable.yml` (Build step `:143-154`; test job after the "Run unit tests" step)
- Modify: `docs/superpowers/specs/2026-05-19-fault-auditor-record-design.md` (the "Open: synthetic records" paragraph)
- Modify: `docs/superpowers/specs/2026-12-15-capture-build-design.md` (check script bullet: `grep -a` replaces `nm`, with the reason)

**Interfaces:**
- Consumes: `check_capture_stream.py FILE --expect {clean,staged}` (Task 1); `CAPTURE_BIN` / `TEST_BIN` overrides (Task 2).

- [ ] **Step 1: Add the boot checks to `scripts/check_capture_build.sh`**
  - Boot each binary with `timeout "${LUGHOS_TEST_TIMEOUT:-40}"`, console to a log file (first `-serial`), auditor stream to a `.bin` file (second `-serial`), both under `test-logs/capture_<arch>_{capture,test}.*`. x86: `qemu-system-i386 -kernel … -initrd build/x86/user_hello -display none -monitor none -no-reboot -serial file:LOG -serial file:TEL`. ARM: `qemu-system-arm -M versatilepb -kernel … -initrd build/arm/user_hello -nographic -serial file:LOG -serial file:TEL`. Ignore QEMU's exit status (it always times out; the logs decide, as in `run_unit_tests.sh`).
  - Capture log must contain `boot self-tests: disabled (capture build)` and `user_init_task ready`, and must not match `EXCEPTION [0-9]+|PANIC|DABORT:|PABORT:`.
  - Test log must contain `Fault telemetry test: 2 records emitted` (positive control for the log path).
  - `check_capture_stream.py <capture TEL> --expect clean` and `<test TEL> --expect staged` must both exit 0.

- [ ] **Step 2: Run the full check on both architectures**

Run: `./scripts/check_capture_build.sh x86 && ./scripts/check_capture_build.sh arm; echo "exit=$?"`
Expected: `exit=0`. If the ARM test TEL file is empty, the ARM auditor stream is not on the second serial: stop and report it (it is a gap in the design's assumption, not something to work around).

- [ ] **Step 3: Prove the check can fail (Review Focus 5)**

Run: `CAPTURE_BIN=build/x86/lughos.bin ./scripts/check_capture_build.sh x86; echo "exit=$?"`
Expected: `exit=1`, and the reason names the self-test strings or staged records.

- [ ] **Step 4: Wire CI**
  - Build step: after `make "$ARCH"`, run `make "capture-$ARCH"` when `$ARCH` is `x86` or `arm`. The upload step already ships all of `build/<arch>`.
  - Test job: a new step "Check capture build" after "Run unit tests". It runs `python3 scripts/test_check_capture_stream.py`, then `./scripts/check_capture_build.sh "$arch"` for each of `x86` and `arm` that is in `$ARCHITECTURES` (read through `env:`, as the existing steps do). Any non-zero exit fails the step; append a line per arch to `test-logs/test-summary.md`.

- [ ] **Step 5: Update the docs**
  - Fault-auditor spec: the "Open: synthetic records" paragraph becomes "Decided 2026-12-15: training captures come from the capture build (`make capture-<arch>`)", links the design doc, and states that the domain edge 0→1 in the test build is test pollution, not declared policy.
  - Design doc: the check bullet says `grep -a` on the ELF bytes, because the CI test job has no target `nm`.

- [ ] **Step 6: Run the whole suite**

Run: `make clean && make && make capture-x86 capture-arm && ./scripts/run_unit_tests.sh x86 && ./scripts/run_unit_tests.sh arm && python3 scripts/test_check_capture_stream.py && python3 scripts/test_fault_record.py && python3 scripts/test_workflow_record.py && ./scripts/check_capture_build.sh x86 && ./scripts/check_capture_build.sh arm; echo "exit=$?"`
Expected: `exit=0`.

- [ ] **Step 7: Commit**

```bash
git add scripts/check_capture_build.sh .github/workflows/reusable.yml docs/superpowers/specs
git commit -m "ci: build and check the capture binaries on x86 and ARM"
```
