# LughOS Roadmap

[VISION.md](VISION.md) describes the target. This document says what the code does now, what is wrong with it, and what comes next. Status on 2026-12-31. It replaces the status marks in [TODO.md](TODO.md), an older task list from May 2025.

## What exists today

| Area | Exists | Does not exist yet |
| :--- | :--- | :--- |
| **Proof-carrying services** | LughOS follows the NASA Power of Ten and SEI CERT C rules. The message queue, the ring buffer of the auditor and the domain matrix are written in Goo. The build fails if the optimised object needs any symbol that the `.symbols` file beside the source does not list, which proves `noalloc` and `nopanic` for each on x86, ARM and RISC-V. The ring buffer needs no symbol at all. If an index of the ring is out of range, the auditor writes a `RING_DAMAGED` record, not an `OVERFLOW` record, and resets the ring. An index that is wrong but in range can still look like a full ring. Goo has `--check-fpga`, a source check for heap allocation and unbounded loops | The other services in Goo. A proof of bounded loops and of bounded stack usage |
| **Isolation** | User mode and system calls on x86 and ARM. The MMU keeps user programs out of kernel memory. A program that causes a CPU exception ends alone, and the kernel continues. A program that does not give the CPU back loses it after 10 to 20 ms, and the main loop continues. A program finds no register values of the kernel or of another program: a task switch on x86 saves the x87 and MMX registers, and it clears the SSE registers. The kernel turns SSE and AVX off. On ARM, VFP is off after a reset, and the kernel relies on that. Each pair of domains has its own places for messages. Each program has its own memory, at the same addresses as all others: up to 256 KB, with read-only code and a stack of 16 KB. The kernel clears this memory before the program gets it, and takes it back at the end. Each program also has its own message channel, with its own domain and rights. The kernel starts one small test program | Services in user space: they link into the kernel image today. A restart of a program. A right "do not execute": a program can execute its own data, because 32-bit x86 without PAE and ARMv5 have no such right |
| **The time machine** | Goo's `--sim` replays goroutine schedules from a seed and detects deadlocks. It can inject two faults: a spurious wake-up and a failed thread start | Lost or damaged messages, clock skew, and swap faults. `--sim` refuses the `far` network layer, although its transport is already replaceable (`goo_far_transport_ops`) |
| **Laws for AI agents** | Four capability bits, which a child task can only narrow. Domain rules that are sealed at boot | Time limits, revocation, and human grants |
| **Live swap** | Workflow engine with undo steps. Swap hooks in the scheduler and storage interfaces | A real swap: the hooks are empty and nothing calls them |
| **The witness** | 11 auditor record types, sent out over a serial port. In QEMU, `scripts/witness.py` reads the domain matrix from the memory of the kernel and exposes every difference from the audit records | The same check for tasks, capabilities, and channels. A hash chain between records. A way to read memory on real hardware |
| **Platforms** | x86 and ARM boot in QEMU, and CI fails on any failed boot test. RISC-V boots in QEMU and passes the tests that need no task switch and no MMU | A boot on real hardware, drivers other than the console, and a target that runs beside Linux |

## Known defects

* **RISC-V: no user program runs.** The kernel does not turn on the MMU there, so a program cannot get memory of its own. There is no task switch either. The kernel skips the tests that need them, and CI checks all others.

## Milestones

Each of the first four steps needs the one before it. The witness does not depend on them, but it comes fifth so that the port stays the focus.

1. **Goo for the kernel. Done.** Goo 0.1.0 has `extern "C"`, `--target`, object output, and a check that the object needs no Goo runtime. `scripts/check_symbols.py` adds the list for each service.
2. **First port. In progress.** Move `services/` to Goo one file at a time, still inside the kernel image. Four are done: the message queue, `services/scheduler/utils.goo`, the ring buffer of the auditor, `kernel/ring_buffer.goo`, the domain matrix, `kernel/security/domain_graph.goo`, and the page frame allocator, `kernel/mm/frames.goo`. SHA-256, `kernel/sha256.goo`, is new code that replaces a 32-bit checksum in the update check. Goo has no `static`, so the build refuses any other object that uses the variables of a Goo object (`scripts/check_private_data.py`). Goo has no volatile and no atomics, so code that an interrupt handler shares must stay in C until it has them.
3. **User space.** Move the services out of the kernel, behind a real message protocol.
4. **Simulation, then hardware.** Test that protocol under `--sim` with injected faults. After that, add hardware features and drivers.
5. **The witness.** Extend the independent view of memory from the domain rules to tasks, capabilities, and channels. Then link the records into a hash chain.

These come later, and their order is open: capabilities with time limits and revocation, live replacement of a service under load, the root key of the owner, and a minimal reference target beside Linux.

## The energy model

The witness compares two views of the system: the audit records that the kernel sends, and the memory of the kernel that the host reads. Not every difference has an exact rule. An energy-based model can score the rest. It gives one number, the energy, which is low when the views agree and high when they do not.

No model exists in this repository yet. The audit records, the capture build, and a way to read the memory in QEMU exist. Labelled captures of deliberate faults and attacks do not, and step 2 needs them first. The order is fixed, and each step must earn the next one:

1. **Exact rules.** Where a rule exists, the rule decides, as `scripts/witness.py` does today for the domain matrix. A rule needs no training, and anyone can check its verdict. A model never overrules it.
2. **A simple energy model.** It covers what has no rule. The records are small and structured, so a small model is the right start, for example one that scores each record from the records before it. It is worth keeping only if it finds faults that the rules miss. Then it is the baseline for step 3.
3. **JEPA.** A joint-embedding predictive architecture is one type of energy-based model. Its energy is the prediction error between encoded views, which can help with large and noisy input such as raw memory. It replaces the baseline only if it passes all three gates.

The gates compare JEPA with the baseline on the same input and the same held-out captures. Before the first comparison, write down the rate of false alarms, the kinds of faults and attacks, the number of examples of each kind, the number of training runs, and the limits for collapse. Every training run must pass, not only the best one or the average:

* **It finds more.** At the same rate of false alarms, it detects more of the faults and attacks than the baseline.
* **It has no worse false negatives.** For each kind of fault or attack, it misses no more than the baseline does. A better total must not hide a blind spot: JEPA can learn to ignore what it cannot predict, and the small change that it ignores can be the attack.
* **It has not collapsed.** Different inputs keep different encodings. The variance of each dimension and the rank of the encodings on held-out captures stay above their limits. A collapsed model gives every input a low energy.

Every model trains only on captures that pass `scripts/check_capture_stream.py --expect clean`. That check is necessary but not sufficient: the test program still provokes a DENY and a MSG record in each capture, as the [design of the capture build](docs/superpowers/specs/2026-12-15-capture-build-design.md) explains. The labels of deliberate faults stay outside the stream, as the [design of the fault record](docs/superpowers/specs/2026-05-19-fault-auditor-record-design.md) requires.
