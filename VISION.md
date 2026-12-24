# LughOS Vision

**The part of a machine that you can believe.**

Linux became ubiquitous because it runs on anything. LughOS is built for a different role: to be the minimal layer inside critical systems that is small enough to check. It is the referee that enforces what software is allowed to do, records what happened, and keeps running without rebooting.

LughOS does not try to replace general-purpose operating systems. It is designed to live *beside* or *under* them, as a security co-processor, management enclave, or isolated microkernel, and to scale across embedded devices, critical infrastructure, and hybrid control systems.

> **How to read this document.** The five pillars describe the **target**, not the current state. [What exists today](#what-exists-today) says what the code does now, and [Milestones](#milestones) says what comes next and in which order.

---

## Five pillars (target)

### 1. Proof-carrying, long-lived services
* **Contracts over signatures:** Today, systems trust code because of *who* signed it. LughOS will also check *what the code guarantees*. Services compiled with [Goo](https://github.com/goo-lang/goolang) will carry machine-checkable guarantees: no dynamic allocation, statically bounded loops, no panics, and bounded stack usage. Source rules give the early errors, and a symbol check on the optimised object gives the verdict.
* **Live swap with atomic undo:** Services, drivers, and policy modules upgrade in place without rebooting the machine. In-flight state is drained or checkpointed, the new binary is admitted, and any invariant violation rolls back atomically.
* **Minimal TCB:** The kernel handles only scheduling, memory protection, IPC routing, capability enforcement, and interrupt dispatch. Everything else lives in isolated user-space cells.
* **Hardware-fluid execution:** Goo can compile a restricted subset of the language to FPGA logic as well as to CPUs. The long-term aim is that a latency-critical service can move between the two without a rewrite of its logic.

### 2. The time machine (predictive self-testing)
* **Pre-flight simulation:** Services and IPC protocols run through thousands of adversarial futures in Goo's deterministic simulator before they touch real hardware: dropped messages, corrupted payloads, clock skew, and mid-swap faults.
* **Simulation falsifies, it does not prove:** One failing future is enough to reject a change. Any number of passing futures shows only that no failure was found. Guarantees come from the static checks in pillar 1.
* **Time-travel forensics:** A field failure exports a compact seed and event trace, so that engineers can replay the bug locally, step back to the root event, and test the fix against the same future.
* **Shared immunity, private data:** When a node survives a new fault or attack, it distils the failure into a minimal seed and policy rule. Other nodes test themselves against that seed, which shares the lesson without sharing user data.

### 3. Capabilities as laws for AI agents
* **Unforgeable, attenuable tokens:** Permissions are not ambient user accounts or fragile prompt rules. Capabilities are kernel-enforced tokens that can be narrowed, given a time limit, and revoked. An autonomous agent cannot invoke anything outside its capability set.
* **Sealed boot domains:** Domain rules and hardware boundaries are sealed at boot. A compromised service or hallucinating agent cannot escalate its own privileges.
* **Human-in-the-loop escalation:** High-impact actions hit a capability boundary, pause, log their exact intent, and need an out-of-band human grant to proceed.

### 4. The witness (tamper-evident record)
* **Flight recorder:** Every capability invocation, domain transition, live swap, and rejected access attempt is appended to a hash-chained, tamper-evident audit log.
* **Independent attestation:** An external verifier or physically isolated watchdog reads memory from outside the kernel and compares it with the record. A mismatch exposes a kernel that lies about its own state. A match is evidence, not proof.
* **Root sovereignty:** A machine that cannot hide what it did is also a perfect spy if someone else controls it. In LughOS, the owner of the device holds the root capability key, and the witness answers to the owner.

### 5. Live beside Linux
* **Pragmatic adoption:** LughOS starts as the small, checkable guard next to a Linux host. It protects keys, mediates the actions of AI agents, enforces network boundaries, and keeps safety-critical loops alive even if the general-purpose OS is compromised. This depends on the hardware assumption in the threat model.

---

## Threat model (target)

**What LughOS defends against**
* A faulty or compromised service, or an AI agent, that runs in user space.
* A compromised Linux host beside it, including one with full root access.
* Messages and audit records that are damaged or changed.

**What it assumes**
* **Hardware isolation.** When LughOS runs beside Linux, the hardware must keep Linux and its devices, including DMA, out of the memory of LughOS. A separate co-processor, a secure enclave, or a hypervisor partition with an IOMMU can do this. On shared hardware without such a boundary, a compromised Linux host can change LughOS, and the guarantees in this document do not hold.
* **A trusted start.** The boot chain loads the LughOS image that the owner chose.
* **A correct kernel.** The kernel is in the TCB, so a kernel bug can break every guarantee. This is the reason to keep it small, and the reason for the independent view in pillar 4.

**What it does not cover yet**
* Physical attacks, side channels, and malicious hardware.
* Loss of service, when the host or an attacker removes power or cuts a connection.

---

## What exists today

Status on 2026-12-24.

| Area | Exists | Does not exist yet |
| :--- | :--- | :--- |
| **Proof-carrying services** | LughOS follows the NASA Power of Ten and SEI CERT C rules. Goo has `--check-fpga`, a source check for heap allocation and unbounded loops | The symbol check for `noalloc` and `nopanic` on the optimised object. `extern "C"` and a freestanding target in Goo. Any service written in Goo |
| **Isolation** | User mode and system calls. One small test program runs in user space | Services in user space: they link into the kernel image today |
| **The time machine** | Goo's `--sim` replays goroutine schedules from a seed and detects deadlocks. It can inject two faults: a spurious wake-up and a failed thread start | Lost or damaged messages, clock skew, and swap faults. `--sim` refuses the `far` network layer, although its transport is already replaceable (`goo_far_transport_ops`) |
| **Laws for AI agents** | Four capability bits, which a child task can only narrow. Domain rules that are sealed at boot | Time limits, revocation, and human grants |
| **Live swap** | Workflow engine with undo steps. Swap hooks in the scheduler and storage interfaces | The hooks are empty and nothing calls them |
| **The witness** | 11 auditor record types, sent out over a serial port | A hash chain between records. A view of memory from outside the kernel |
| **Platforms** | x86 and ARM boot in QEMU, and CI fails on any failed boot test. RISC-V builds but is not boot-tested | A boot on real hardware, drivers other than the console, and a target that runs beside Linux. On x86, the first system call from user mode still crashes, because the kernel has no TSS |

---

## Milestones

Each of the first four steps needs the one before it. The witness does not depend on them, but it comes fifth so that the port stays the focus.

1. **Goo for the kernel.** Add `extern "C"`, `--target`, object output, and the symbol check on the optimised object to Goo.
2. **First port.** Move `services/` to Goo one file at a time, still inside the kernel image. Start with `services/scheduler/utils.c`, whose C version now has boot tests.
3. **User space.** Move the services out of the kernel, behind a real message protocol.
4. **Simulation, then hardware.** Test that protocol under `--sim` with injected faults. After that, add hardware features and drivers.
5. **The witness.** Build an independent view of memory from outside the kernel, starting in QEMU, and compare it with the audit records. Then link the records into a hash chain.

These come later, and their order is open: capabilities with time limits and revocation, live replacement of a service under load, the root key of the owner, and a minimal reference target beside Linux.

---

## Engineering principles

1. **Test before porting:** Every C subsystem gets deterministic kernel tests and clean failure behaviour before it moves to Goo.
2. **Soundness over heuristics:** Static source checks give good error messages, but the symbol table of the optimised object decides the final `noalloc` and `nopanic` guarantees.
3. **Zero silent failures:** CI and verification gates must fail loudly on partial test failures, ABI width mismatches, or unhandled faults.
