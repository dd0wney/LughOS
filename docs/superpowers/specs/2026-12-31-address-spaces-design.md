# An address space for each user program — proposal

*2026-12-31. Step 3 of 4 in "Isolation", after the message limits (#38) and the
limit for CPU time (#42). Approved on 2026-12-31, with all recommendations.*

## Intent

Today all user programs share one block of memory, `0x400000` to `0x7FFFFF`.
Each program can read and change the code, the data and the stack of the others.
The kernel is safe from a user program, but the programs are not safe from each
other.

After this step, each program has its own memory at the same addresses. A task
switch carries nothing from one program to the next, in memory or in registers.
The next step, the first service in user space with a restart, needs both.

## What exists today

Read in the code at `01d4462`:

| Fact | Where |
|---|---|
| One page directory with 4 MB pages (x86), one table with 1 MB sections (ARM) | `kernel/arch/x86/paging.c`, `kernel/mm/arm_mmu.c` |
| 512 frames of 4 KB. The kernel reaches each one at its physical address | `kernel/mm/frames.goo`, `include/memory.h` |
| The loader copies one flat file to `0x400000`. Nothing says how large the `.bss` of the program is | `kernel/user.c` |
| 8 kernel stacks, one of them for the kernel task: at most 7 user programs | `kernel/sched/task.c` |

**Three values exist once for all programs.** With two programs, the second
start overwrites the value of the first:

- `user_entry` and `user_stack` in `kernel/user.c`.
- `user_bootstrap_channel` in `kernel/main.c`. `SYS_IPC_SEND` uses it, and the
  kernel checks the rights of the channel and not those of the task (#39). The
  messages of program A would thus go out with the domain and the rights of
  program B.

**Measured on 2026-12-31**, with two user programs or changed start code in
temporary copies of the tree. The Goo objects came from the last local build:

| Question | x86 | ARM |
|---|---|---|
| Does program B see the floating-point registers of A? | **Yes.** B read the value that A put in `mm0`, and A then read the value of B. Same result in the emulator and with KVM | No program can use them: a VFP instruction ends the program |
| Can a program use SSE? | No. `movups` gives exception 6, in the emulator and with KVM | Does not apply |
| Can a program turn the unit on? | No. That needs a privileged register | No. A write to `FPEXC` ends the program |
| Does the kernel use these registers? | No such instruction in the kernel image | No such instruction in the kernel image |
| Which kernel values does a new program find in its registers? | `ebx` holds a kernel address | `r4` holds a kernel address |
| Which kernel values remain after a system call? | None: all registers are restored | `r1`, `r2` and `r3` hold kernel addresses. `r0` and `r12` hold other kernel values |

So limit 4 of PR #42 is real for x87 and MMX, but not for SSE. ARM needs no
save of floating-point registers, but it has a different leak: system calls.

## Goals

1. A program cannot read or change the memory of another program.
2. A program finds no value of another program or of the kernel in its memory or
   its registers. This is true at its start, after a switch, and after a system
   call.
3. Code pages are read-only. A stack that grows too far ends the program and
   damages nothing.
4. No address that a program gives to a system call can stop the kernel.
5. All memory of a program returns to the pool when the program ends.

## Not in this step

- Restart of a program, and reuse of its task slot and kernel stack. This is the
  next step.
- Shared memory, more than one task in a space, and a system call that asks for
  memory.
- RISC-V. It has no task switch and does not turn on its MMU. Its behaviour stays
  the same.
- The owner check for channels (#39).

## Approaches

| | A. One table, change the user part | B. A full table for each program | C. A fixed area for each program |
|---|---|---|---|
| **Idea** | The kernel has one top table. A switch changes only its entries for `0x400000` to `0x7FFFFF` | Each program has its own top table. A switch loads its address in `CR3` or `TTBR0` | Each program is linked for its own addresses. A switch opens one area and closes the others |
| **Memory for each program** | One 4 KB frame for its tables | x86: 2 frames. ARM: 16 KB that must start at a multiple of 16 KB, and one frame | None for tables, but 4 MB of addresses and RAM on x86 |
| **For** | The same shape on x86 and ARM. The map of the kernel exists once, so it cannot differ between programs | The usual design. Works with more than one CPU | The smallest change |
| **Against** | Works with one CPU only. More CPUs need one top table for each | The frame allocator gives single frames, so ARM needs 112 KB of fixed memory for 7 programs. Only 56 KB are free below its stacks | No read-only code and no guard below the stack. Each program needs its own link address |

**Recommendation: A.** User memory is 4 MB. That is exactly one entry of the x86
directory, and four entries of the ARM table. The second-level tables for 4 MB
take 4 KB on both: one table of 4 KB on x86, and four tables of 1 KB on ARM. So
one frame holds the complete map of a program on each architecture.

LughOS uses one CPU, so the point against A has no effect today. A move from A to
B later changes only the code that does the switch.

## Design

### Memory of a program

| Addresses | Content | Rights of the program |
|---|---|---|
| from `0x400000` | code and constants | read, execute |
| next page | data and `.bss` | read, write |
| `0x6FC000` to `0x6FFFFF` | stack, 16 KB | read, write |
| all others | not mapped | none: an access ends the program |

- **Limit:** 64 frames (256 KB) for each program, with its table. Seven programs
  need 448 of the 512 frames, and the build checks this. No program can thus use
  the memory of another one.
- **Clean frames:** the kernel fills each frame with zeros before a program gets
  it. Today a frame keeps the data of its last owner.
- **Kernel task:** it has no user memory. While it runs, the user part is not
  mapped, and a wrong kernel access there gives a fault.

### Program image

The loader must know where the read-only part ends and how large the `.bss` is.
The linker script writes a header of four words: a fixed mark, the size of the
read-only part, the size in the file, and the size in memory. The loader checks
all four before it takes a frame.

An ELF reader in the kernel is the alternative. It accepts normal program files,
but it is much more code that reads input, and nothing needs it today.

The programs to start are in one constant table: image, domain and rights. The
normal build has one entry. Issue #43 can later make this table from the policy
file.

### Task switch

`switch_to` in `kernel/sched/task.c` already runs with interrupts off. It gets
one more action: write the user entries of the next task, and then clear the
address cache (TLB) of the CPU. For the kernel task, these entries are empty.

The address of the table is in an array beside the task table, and not in
`task_t`. A user program gives a `task_t` to `SYS_CREATE_TASK`, so that structure
must not hold it.

### Registers

| State | x86 | ARM |
|---|---|---|
| **x87 and MMX** | Save and restore at each switch, on the kernel stack of the task (108 bytes). A new program starts with a clean state | Does not exist |
| **SSE and AVX** | Stay off. The kernel sets `CR4` to 0 at boot, and does not trust the boot loader. A switch also loads a clean image with `fxrstor`, because `fxrstor` and `fxsave` reach `MXCSR` with SSE off (measured with KVM), and on some CPUs perhaps the XMM registers | Does not exist |
| **VFP** | Does not exist | Stays off, as the CPU starts. A test proves it |
| **General registers at the start** | All zero, except the stack pointer | The same |
| **After a system call** | No change | `r0` to `r3` and `r12` are zero |

Three rules for the x87 part:

- **Save at each switch, not at the first use.** The method that waits for the
  first use ("lazy" switching) leaves the values of the old program in the CPU.
  On many Intel CPUs, another program can read them (CVE-2018-3665).
- **Save with `fnsave`, which does not wait.** A program can leave an x87 error
  that is not yet reported. An instruction that waits would report it in the
  kernel, and a fault in the kernel stops the system.
- **The kernel itself uses none of these registers.** The build refuses a kernel
  object with an x87, MMX, SSE or VFP instruction. Today there are none.

The alternative is to turn x87 off too. Then nothing exists to save, and x86 and
ARM are equal. But a program on x86 could then not calculate with floating-point
numbers, and that works today. A program on ARM can do it in software.

### Addresses in system calls

This is the largest new risk. Today all of user memory is mapped, so a check of
the limits is sufficient. With 4 KB pages, an address can be inside the limits
but not mapped. The kernel would then fault, and that stops the system: one
system call of a hostile program would be enough.

- The check reads the table of the program, for each page that the buffer
  touches, and also tests the right to read.
- `SYS_IPC_SEND` copies the message into kernel memory once, and uses only the
  copy. Today it changes the message of the user, and it reads it more than once.
- The check stays correct until the access: a program has one task, no other CPU
  exists, and a system call is not interrupted by a different task.

### End of a program

The kernel first removes the user entries and clears the TLB. Then it returns the
frames. The kernel stack of the task is not in user memory, so this is safe
before the last switch. A load that fails in the middle returns its frames too.

## Tests

Each test comes before its code and fails first.

| What | How |
|---|---|
| Two programs, same addresses, different values | Each one reads only its own values, during many switches |
| No shared frame | The host reads the RAM of the guest and rebuilds all maps, as `scripts/witness.py` does. No frame is in two maps, and none belongs to the kernel |
| Hostile programs | Write to code, read an address that is not mapped, let the stack grow too far |
| Hostile addresses in each system call | Not mapped, and a buffer that starts in a mapped page and ends in one that is not. The kernel refuses and continues |
| Frames return | Load and end a program 100 times. The number of free frames stays the same, also after a load that fails |
| Clean start | The `.bss`, the stack and all registers are zero in a program that starts after another one ended |
| x87 and MMX | `scripts/test_task_switch.py` gets a calculation with these registers. The result is the same with and without switches, beside a second program |
| SSE and VFP stay off | One hostile program for each |
| Right sender | Two programs in two domains send messages. Each audit record names the correct domain |
| Random runs | A host test compares the map code with a simple model |

All x86 tests also run with `-accel kvm` on this machine, because the emulator
hid two defects before. As in PR #42, planted faults in the finished code test the
tests. Some existing tests expect that all of user memory is mapped, for example
the address `0x7FFFFC`. They must change.

## Order of the work

1. **PR 1, registers.** It has the x87 and MMX part, clean registers, SSE off, and
   the build check. It is small, and it does not need the memory part. It repairs
   leaks that exist now.
2. **PR 2, address spaces.** It has the values for each task and the check of
   addresses. Then come the 4 KB maps, the loader, and the end of a program.

The new code is in C. The map code writes to a frame at a physical address, and
Goo has no type for that yet.

## Limits that stay

1. **Data can be executed.** 32-bit x86 without PAE and ARMv5 have no right
   "do not execute". Only the code is protected against changes.
2. **`SYS_CREATE_TASK` can still fill the task table.** After that, no new
   program can start. All programs start before the first user code runs, so this
   has no effect in this step. The restart step must solve it.
3. **Caches stay off on ARM.** The ARM926 finds cache data by virtual address, so
   all programs would share entries. Whoever turns the caches on must clean them
   at each switch.
4. **The start state of VFP on a real board** depends on its firmware. QEMU starts
   with it off.
5. **Time is not hidden.** A program can still measure how long others run.
6. **The clean SSE state is not tested on an Intel CPU.** The kernel runs
   `fxrstor` with `CR4.OSFXSR` = 0. In that case, the Intel manual leaves it to the
   CPU whether the instruction restores the XMM registers and `MXCSR`. The CPU of
   the test machine is from AMD. A program cannot use SSE on either.

## Changes during the work

- **The end of a program also closes its channel.** Only 16 channels exist, and a
  channel that stays open keeps the rights of a program that is gone.
- **RISC-V runs no user program.** Its boot stopped before, at the first write to
  user memory, because that board has no RAM there. Now the kernel skips what
  needs the MMU, and it reaches its main loop.
- **The security module refuses each `memcpy` of the kernel into user memory.**
  Nothing in the kernel needs one. Only a boot test writes there, in the place of
  a program, and it does not use `memcpy`.
- **`arm_section_set_ap` is gone.** Only a test used it.

## Decisions

Approved on 2026-12-31:

1. **Approach A:** one top table, and a switch changes only the user part. It
   works with one CPU only.
2. **x87 and MMX on x86:** save and restore them at each switch.
3. **Two PRs:** first the registers, then the address spaces.
4. **Sizes:** 256 KB for each program, with 16 KB of stack.
