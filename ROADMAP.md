# LughOS Roadmap

[VISION.md](VISION.md) describes the target. This document says what the code does now, what is wrong with it, and what comes next. Status on 2026-12-24. It replaces the status marks in [TODO.md](TODO.md), an older task list from May 2025.

## What exists today

| Area | Exists | Does not exist yet |
| :--- | :--- | :--- |
| **Proof-carrying services** | LughOS follows the NASA Power of Ten and SEI CERT C rules. Goo has `--check-fpga`, a source check for heap allocation and unbounded loops | The symbol check for `noalloc` and `nopanic` on the optimised object. `extern "C"` and a freestanding target in Goo. Any service written in Goo |
| **Isolation** | User mode and system calls. One small test program runs in user space | Services in user space: they link into the kernel image today |
| **The time machine** | Goo's `--sim` replays goroutine schedules from a seed and detects deadlocks. It can inject two faults: a spurious wake-up and a failed thread start | Lost or damaged messages, clock skew, and swap faults. `--sim` refuses the `far` network layer, although its transport is already replaceable (`goo_far_transport_ops`) |
| **Laws for AI agents** | Four capability bits, which a child task can only narrow. Domain rules that are sealed at boot | Time limits, revocation, and human grants |
| **Live swap** | Workflow engine with undo steps. Swap hooks in the scheduler and storage interfaces | A real swap: the hooks are empty and nothing calls them |
| **The witness** | 11 auditor record types, sent out over a serial port. In QEMU, `scripts/witness.py` reads the domain matrix from the memory of the kernel and exposes every difference from the audit records | The same check for tasks, capabilities, and channels. A hash chain between records. A way to read memory on real hardware |
| **Platforms** | x86 and ARM boot in QEMU, and CI fails on any failed boot test. RISC-V builds | A boot on real hardware, drivers other than the console, and a target that runs beside Linux |

## Known defects

* **x86: the first system call from user mode crashes.** The kernel has no TSS, so QEMU stops with `invalid tss type`. This happens after the boot tests, so they still pass.
* **x86: nothing protects the memory of the kernel from a user program.** The user segments cover all 4 GB and paging is off, so a user program can read and write the kernel directly. On ARM the MMU stops this.
* **RISC-V: the boot never reaches the tests.** The console prints empty `[LOG]` lines. CI checks only that the kernel builds.
* **ARM: nothing guards the space between the kernel image and the exception stacks.** About 40 KB is left below `0xC0000`, and the linker script has no `ASSERT` for it.

## Milestones

Each of the first four steps needs the one before it. The witness does not depend on them, but it comes fifth so that the port stays the focus.

1. **Goo for the kernel.** Add `extern "C"`, `--target`, object output, and the symbol check on the optimised object to Goo.
2. **First port.** Move `services/` to Goo one file at a time, still inside the kernel image. Start with `services/scheduler/utils.c`, whose C version now has boot tests.
3. **User space.** Move the services out of the kernel, behind a real message protocol.
4. **Simulation, then hardware.** Test that protocol under `--sim` with injected faults. After that, add hardware features and drivers.
5. **The witness.** Extend the independent view of memory from the domain rules to tasks, capabilities, and channels. Then link the records into a hash chain.

These come later, and their order is open: capabilities with time limits and revocation, live replacement of a service under load, the root key of the owner, and a minimal reference target beside Linux.
