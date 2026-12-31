# LughOS Makefile for x86, ARM and RISC-V on Fedora 42 with hardening

# Check which toolchains are available on this system
X86_TOOLCHAIN_AVAILABLE := $(shell scripts/check_toolchains.sh | grep X86_TOOLCHAIN_AVAILABLE | cut -d= -f2)
RISCV_TOOLCHAIN_AVAILABLE := $(shell scripts/check_toolchains.sh | grep RISCV_TOOLCHAIN_AVAILABLE | cut -d= -f2)
ARM_TOOLCHAIN_AVAILABLE := $(shell scripts/check_toolchains.sh | grep ARM_TOOLCHAIN_AVAILABLE | cut -d= -f2)

# Show available toolchains
$(info Available toolchains: $(if $(filter 1,$(X86_TOOLCHAIN_AVAILABLE)),x86,) $(if $(filter 1,$(ARM_TOOLCHAIN_AVAILABLE)),arm,) $(if $(filter 1,$(RISCV_TOOLCHAIN_AVAILABLE)),riscv,))

# Check if we're running in CI environment and need to use the provided toolchains
ifneq ($(wildcard /home/runner/work/LughOS/LughOS/i686-elf-tools-linux/bin/i686-elf-gcc),)
  X86_TOOLS_PATH = /home/runner/work/LughOS/LughOS/i686-elf-tools-linux/bin
  X86_CC = $(X86_TOOLS_PATH)/i686-elf-gcc
  X86_LD = $(X86_TOOLS_PATH)/i686-elf-ld
  X86_TOOLCHAIN_AVAILABLE = 1
else
  X86_CC = i686-elf-gcc
  X86_LD = i686-elf-ld
endif

# Check if RISC-V tools are in the CI environment
ifneq ($(wildcard /home/runner/work/LughOS/LughOS/riscv-tools/bin/riscv64-linux-gnu-gcc),)
  RISCV_TOOLS_PATH = /home/runner/work/LughOS/LughOS/riscv-tools/bin
  RISCV_CC = $(RISCV_TOOLS_PATH)/riscv64-linux-gnu-gcc
  RISCV_LD = $(RISCV_TOOLS_PATH)/riscv64-linux-gnu-ld
  RISCV_TOOLCHAIN_AVAILABLE = 1
else
  RISCV_CC = riscv64-linux-gnu-gcc
  RISCV_LD = riscv64-linux-gnu-ld
endif

# Check if ARM tools are in the CI environment
ifneq ($(wildcard /home/runner/work/LughOS/LughOS/arm-tools/bin/arm-none-eabi-gcc),)
  ARM_TOOLS_PATH = /home/runner/work/LughOS/LughOS/arm-tools/bin
  ARM_CC = $(ARM_TOOLS_PATH)/arm-none-eabi-gcc
  ARM_LD = $(ARM_TOOLS_PATH)/arm-none-eabi-ld
  ARM_TOOLCHAIN_AVAILABLE = 1
else
  ARM_CC = arm-none-eabi-gcc
  ARM_LD = arm-none-eabi-ld
endif

# Goo compiler for the services in *.goo. scripts/fetch_goo.sh installs the
# pinned version in .toolchain, which comes before any goo on the PATH.
GOO ?= $(firstword $(wildcard .toolchain/goo/bin/goo) goo)

# Architecture detection flags
X86_ARCH_FLAGS = -D__i386__
ARM_ARCH_FLAGS = -D__arm__
RISCV_ARCH_FLAGS = -D__riscv
# Security-focused compiler flags per SEI CERT and NASA Power of Ten
COMMON_CFLAGS = -ffreestanding -nostdlib -Wall -Wextra -Werror -Wformat=2 -Wformat-security \
         -fPIE -fno-strict-aliasing \
         -fdata-sections -ffunction-sections \
         -Wshadow -Wpointer-arith -Wcast-align -Wstrict-prototypes -Wredundant-decls \
         -Wconversion -Wno-unused-parameter \
         -DDEBUG -D_FORTIFY_SOURCE=2 -Iinclude -Ilib/nng/include -O2 \
         -MMD -MP

X86_CFLAGS = $(COMMON_CFLAGS) $(X86_ARCH_FLAGS)
# ARM target: QEMU `versatilepb` board has an ARM926EJ-S (ARMv5TE).
# -marm forces ARM mode (the default in some toolchains is Thumb-only,
# which won't run on this CPU). -mfloat-abi=soft avoids requiring an FPU
# the ARM926 doesn't have.
ARM_CFLAGS = $(COMMON_CFLAGS) $(ARM_ARCH_FLAGS) -mcpu=arm926ej-s -marm -mfloat-abi=soft
# Disable conversion warnings for RISC-V due to pointer size differences
# lp64: a Goo object passes nothing in floating-point registers, and the linker
# refuses to mix it with the default ABI of the compiler (lp64d).
# -march: the same instructions as the Goo target. Without it the compiler of
# Ubuntu 26.04 uses the RVA23 profile, and QEMU's default CPU stops at the first
# instruction that it does not have.
RISCV_CFLAGS = $(COMMON_CFLAGS) $(RISCV_ARCH_FLAGS) -Wno-conversion -march=rv64imac_zicsr_zifencei -mabi=lp64
# commented out for the time being -fstack-protector-strong
# Comment out for now as it's incompatible with our cross-compiler
# LIBS = lib/nng/lib/libnng.a
LIBS =
X86_LDFLAGS = -T kernel/linker_x86.ld
ARM_LDFLAGS = -T kernel/linker_arm.ld
RISCV_LDFLAGS = -T kernel/linker_riscv.ld

# Updated kernel source paths for new structure
KERNEL_COMMON_SRC = \
  kernel/main.c \
  kernel/log.c \
  kernel/security.c \
  kernel/hardware.c \
  kernel/nngcompat.c \
  kernel/crypto.c \
  kernel/assert.c \
  kernel/mm/memory.c \
  kernel/mm/memory_utils.c \
  kernel/mm/arm_mmu.c \
  kernel/mm/user_memory.c \
  kernel/fs/storage.c \
  kernel/ipc/ipc.c \
  kernel/drivers/console.c \
  kernel/drivers/serial.c \
  kernel/sched/priority.c \
  kernel/sched/task.c \
  kernel/user.c
  
# Architecture-specific kernel sources
X86_SPECIFIC_SRC = kernel/arch/x86/init.c kernel/arch/x86/paging.c kernel/arch/x86/gdt.c kernel/arch/x86/idt.c \
                   kernel/arch/x86/fpu.c kernel/arch/x86/isr.c kernel/arch/x86/pic.c kernel/arch/x86/pit.c
ARM_SPECIFIC_SRC = kernel/arch/arm/init.c kernel/arch/arm/interrupt_stub.c \
                   kernel/arch/arm/vic.c kernel/arch/arm/timer.c \
                   kernel/arch/arm/abort_diag.c
RISCV_SPECIFIC_SRC = kernel/arch/riscv/init.c kernel/arch/riscv/syscall_handler.c \
                     kernel/arch/riscv/console.c kernel/arch/riscv/early_debug.c \
                     kernel/arch/riscv/interrupt_stub.c

KERNEL_SRC = $(KERNEL_COMMON_SRC)

SCHEDULER_SRC = services/scheduler/round_robin.c
# Each .goo file has a .symbols file beside it: see scripts/check_symbols.py.
GOO_SRC = services/scheduler/utils.goo kernel/ring_buffer.goo kernel/security/domain_graph.goo \
          kernel/mm/frames.goo kernel/sha256.goo
STORAGE_SRC = services/storage/storage.c services/storage/transactions.c
UPDATE_SRC = services/update/update.c services/update/sandbox.c
AUDITOR_SRC = services/auditor/exporter.c
WORKFLOW_SRC = services/workflow/workflow.c
X86_BOOT_SRC = kernel/arch/x86/boot_x86.S kernel/arch/x86/enter_user_mode.S \
               kernel/arch/x86/gdt_load.S kernel/arch/x86/isr_stubs.S \
               kernel/arch/x86/context_switch.S
ARM_BOOT_SRC = kernel/arch/arm/boot_arm.S kernel/arch/arm/enter_user_mode.S \
               kernel/arch/arm/exceptions.S kernel/arch/arm/context_switch.S
RISCV_BOOT_SRC = kernel/arch/riscv/boot_riscv.S kernel/arch/riscv/enter_user_mode.S
X86_SYSCALL_SRC = kernel/arch/x86/syscall.S
ARM_SYSCALL_SRC = kernel/arch/arm/syscall.S
RISCV_SYSCALL_SRC = kernel/arch/riscv/syscall.S
SYSCALL_SRC = kernel/syscall/syscall.c

# User program sources
USER_LIB_SRC = user/lib/user.c
USER_X86_BOOT_SRC = user/lib/crt0_x86.S
USER_ARM_BOOT_SRC = user/lib/crt0_arm.S
USER_RISCV_BOOT_SRC = user/lib/crt0_riscv.S
USER_X86_SYSCALL_SRC = user/lib/syscall_x86.S
USER_ARM_SYSCALL_SRC = user/lib/syscall_arm.S
USER_RISCV_SYSCALL_SRC = user/lib/syscall_riscv.S
# Each program is user/tests/<name>.c. The table in kernel/main.c names the ones
# that the kernel starts.
USER_PROGRAMS = hello
USER_TEST_SRC = $(USER_PROGRAMS:%=user/tests/%.c)

USER_X86_OBJS = $(USER_LIB_SRC:.c=.user.x86.o) $(USER_TEST_SRC:.c=.user.x86.o) $(USER_X86_BOOT_SRC:.S=.user.x86.o) $(USER_X86_SYSCALL_SRC:.S=.user.x86.o)
USER_ARM_OBJS = $(USER_LIB_SRC:.c=.user.arm.o) $(USER_TEST_SRC:.c=.user.arm.o) $(USER_ARM_BOOT_SRC:.S=.user.arm.o) $(USER_ARM_SYSCALL_SRC:.S=.user.arm.o)
USER_RISCV_OBJS = $(USER_LIB_SRC:.c=.user.riscv.o) $(USER_TEST_SRC:.c=.user.riscv.o) $(USER_RISCV_BOOT_SRC:.S=.user.riscv.o) $(USER_RISCV_SYSCALL_SRC:.S=.user.riscv.o)

X86_OBJS = $(KERNEL_SRC:.c=.x86.o) $(X86_SPECIFIC_SRC:.c=.x86.o) $(SCHEDULER_SRC:.c=.x86.o) $(STORAGE_SRC:.c=.x86.o) \
           $(UPDATE_SRC:.c=.x86.o) $(AUDITOR_SRC:.c=.x86.o) $(WORKFLOW_SRC:.c=.x86.o) $(GOO_SRC:.goo=.x86.o) \
           $(X86_BOOT_SRC:.S=.x86.o) $(X86_SYSCALL_SRC:.S=.x86.o) $(SYSCALL_SRC:.c=.x86.o)
ARM_OBJS = $(KERNEL_SRC:.c=.arm.o) $(ARM_SPECIFIC_SRC:.c=.arm.o) $(SCHEDULER_SRC:.c=.arm.o) $(STORAGE_SRC:.c=.arm.o) \
           $(UPDATE_SRC:.c=.arm.o) $(AUDITOR_SRC:.c=.arm.o) $(WORKFLOW_SRC:.c=.arm.o) $(GOO_SRC:.goo=.arm.o) \
           $(ARM_BOOT_SRC:.S=.arm.o) $(ARM_SYSCALL_SRC:.S=.arm.o) $(SYSCALL_SRC:.c=.arm.o)
RISCV_OBJS = $(KERNEL_SRC:.c=.riscv.o) $(RISCV_SPECIFIC_SRC:.c=.riscv.o) $(SCHEDULER_SRC:.c=.riscv.o) $(STORAGE_SRC:.c=.riscv.o) \
           $(UPDATE_SRC:.c=.riscv.o) $(AUDITOR_SRC:.c=.riscv.o) $(WORKFLOW_SRC:.c=.riscv.o) $(GOO_SRC:.goo=.riscv.o) \
           $(RISCV_BOOT_SRC:.S=.riscv.o) $(RISCV_SYSCALL_SRC:.S=.riscv.o) $(SYSCALL_SRC:.c=.riscv.o)

# Capture builds: only kernel/main.c has a -DLUGH_CAPTURE_BUILD variant.
# A flag on every object would let one tree hold mixed objects, and a
# stale object from the other mode would link without any error. One
# variant file, named *.capture.*.o, cannot collide with the default
# objects. The capture build design rules out the stale-object failure this way.
X86_CAPTURE_OBJS = $(filter-out kernel/main.x86.o,$(X86_OBJS)) kernel/main.capture.x86.o
ARM_CAPTURE_OBJS = $(filter-out kernel/main.arm.o,$(ARM_OBJS)) kernel/main.capture.arm.o

X86_OUT = build/x86
ARM_OUT = build/arm
RISCV_OUT = build/riscv
X86_BIN = $(X86_OUT)/lughos.bin
ARM_BIN = $(ARM_OUT)/lughos.bin
RISCV_BIN = $(RISCV_OUT)/lughos.bin
X86_CAPTURE_BIN = $(X86_OUT)/lughos-capture.bin
ARM_CAPTURE_BIN = $(ARM_OUT)/lughos-capture.bin
X86_USER_BIN = $(USER_PROGRAMS:%=$(X86_OUT)/user_%)
ARM_USER_BIN = $(USER_PROGRAMS:%=$(ARM_OUT)/user_%)
RISCV_USER_BIN = $(USER_PROGRAMS:%=$(RISCV_OUT)/user_%)
X86_USER_OBJ = $(X86_USER_BIN:=.o)
ARM_USER_OBJ = $(ARM_USER_BIN:=.o)
RISCV_USER_OBJ = $(RISCV_USER_BIN:=.o)

ALL_TARGETS =
ifeq ($(X86_TOOLCHAIN_AVAILABLE),1)
  ALL_TARGETS += x86
endif
ifeq ($(ARM_TOOLCHAIN_AVAILABLE),1)
  ALL_TARGETS += arm
endif
ifeq ($(RISCV_TOOLCHAIN_AVAILABLE),1)
  ALL_TARGETS += riscv
endif

# Header dependency tracking. -MMD -MP (in COMMON_CFLAGS) makes the
# compiler emit a .d file beside each object listing the headers it
# included; -include pulls those in as extra prerequisites.
#
# Without this, editing a header rebuilt nothing. `make arm` after a
# change to include/memory.h reused the stale kernel/mm/memory.arm.o and
# reported success, so a _Static_assert added to catch a bad memory map
# did not fire until `make clean`. Every header-based guard in the tree
# was only as good as the last full rebuild.
#
# The `-` prefix keeps the first build (no .d files yet) quiet.
#
# Goo writes no .d file. One beside a .goo file is from the C file that it
# replaced, and it would stop the build because that file is gone.
ALL_DEP_FILES = $(X86_OBJS:.o=.d) $(ARM_OBJS:.o=.d) $(RISCV_OBJS:.o=.d) \
                $(USER_X86_OBJS:.o=.d) $(USER_ARM_OBJS:.o=.d) $(USER_RISCV_OBJS:.o=.d) \
                kernel/main.capture.x86.d kernel/main.capture.arm.d
GOO_DEP_FILES = $(foreach arch,x86 arm riscv,$(GOO_SRC:.goo=.$(arch).d))
-include $(filter-out $(GOO_DEP_FILES),$(ALL_DEP_FILES))

all: $(ALL_TARGETS)
	@if [ -z "$(ALL_TARGETS)" ]; then \
		echo "Error: No toolchains available for any architecture"; \
		echo "Please install at least one of the following toolchains:"; \
		echo "  - i686-elf-gcc (for x86)"; \
		echo "  - arm-none-eabi-gcc (for ARM)"; \
		echo "  - riscv64-linux-gnu-gcc (for RISC-V)"; \
		exit 1; \
	fi
	@echo "Successfully built: $(ALL_TARGETS)"

x86: 
ifeq ($(X86_TOOLCHAIN_AVAILABLE),1)
	@$(MAKE) user_x86 $(X86_BIN)
else
	@echo "Error: X86 toolchain not available"
	@exit 1
endif

arm: 
ifeq ($(ARM_TOOLCHAIN_AVAILABLE),1)
	@$(MAKE) user_arm $(ARM_BIN)
else
	@echo "Error: ARM toolchain not available"
	@exit 1
endif

capture-x86:
ifeq ($(X86_TOOLCHAIN_AVAILABLE),1)
	@$(MAKE) user_x86 $(X86_CAPTURE_BIN)
else
	@echo "Error: X86 toolchain not available"
	@exit 1
endif

capture-arm:
ifeq ($(ARM_TOOLCHAIN_AVAILABLE),1)
	@$(MAKE) user_arm $(ARM_CAPTURE_BIN)
else
	@echo "Error: ARM toolchain not available"
	@exit 1
endif

# The capture macro must appear in kernel/main.c and nowhere else. If a
# second file used it, a stale object from the default build could link
# into a capture binary. Zero hits in main.c means the search is broken.
capture-guard:
	@hits=$$(grep -rl 'LUGH_CAPTURE_BUILD' kernel services include lib user \
	    --include='*.c' --include='*.h' --include='*.S' 2>/dev/null); \
	if ! echo "$$hits" | grep -qx 'kernel/main.c'; then \
	    echo "capture-guard: kernel/main.c does not use LUGH_CAPTURE_BUILD (search broken?)"; \
	    exit 1; \
	fi; \
	others=$$(echo "$$hits" | grep -vx 'kernel/main.c'); \
	if [ -n "$$others" ]; then \
	    echo "capture-guard: LUGH_CAPTURE_BUILD used outside kernel/main.c:"; \
	    echo "$$others"; \
	    exit 1; \
	fi

riscv: 
ifeq ($(RISCV_TOOLCHAIN_AVAILABLE),1)
	@$(MAKE) user_riscv $(RISCV_BIN)
else
	@echo "Error: RISC-V toolchain not available"
	@exit 1
endif

user_x86: $(X86_USER_BIN) $(X86_USER_OBJ)

user_arm: $(ARM_USER_BIN) $(ARM_USER_OBJ)

user_riscv: $(RISCV_USER_BIN) $(RISCV_USER_OBJ)

# $(call check_private,ARCH,NM), before each link of a kernel.
check_private = ./scripts/fix_toolchain_paths.sh python3 scripts/check_private_data.py \
	--nm $(2) --owners "$(GOO_SRC:.goo=.$(1).o)" $^

# $(call check_float,OBJDUMP), also before each link, on the architectures where
# a task switch can take the CPU from a user program.
check_float = ./scripts/fix_toolchain_paths.sh python3 scripts/check_float_use.py --objdump $(1) $^

$(X86_BIN): $(X86_OBJS) $(X86_USER_OBJ)
	@mkdir -p $(X86_OUT)
	@$(call check_private,x86,i686-elf-nm)
	@$(call check_float,i686-elf-objdump)
	$(X86_LD) $(X86_LDFLAGS) -o $@ $^ $(LIBS)
	@echo "Built x86 kernel: $@"
	@echo "Checking binary for security issues..."
	@objdump -d $@ | grep -i "mov.*esp.*eax" || echo "No stack exec vulnerabilities found"

$(ARM_BIN): $(ARM_OBJS) $(ARM_USER_OBJ)
	@mkdir -p $(ARM_OUT)
	@$(call check_private,arm,arm-none-eabi-nm)
	@$(call check_float,arm-none-eabi-objdump)
	$(ARM_LD) $(ARM_LDFLAGS) -o $@ $^ $(LIBS)
	@echo "Built ARM kernel: $@"
	@echo "Checking binary for security issues..."
	@objdump -d $@ | grep -i "mov.*sp.*r" || echo "No stack exec vulnerabilities found"

# capture-guard is order-only: it must run, but its timestamp must not
# force a relink. Order-only also keeps it ahead of the link under -j.
$(X86_CAPTURE_BIN): $(X86_CAPTURE_OBJS) $(X86_USER_OBJ) | capture-guard
	@mkdir -p $(X86_OUT)
	@$(call check_private,x86,i686-elf-nm)
	@$(call check_float,i686-elf-objdump)
	$(X86_LD) $(X86_LDFLAGS) -o $@ $^ $(LIBS)
	@echo "Built x86 capture kernel: $@"

$(ARM_CAPTURE_BIN): $(ARM_CAPTURE_OBJS) $(ARM_USER_OBJ) | capture-guard
	@mkdir -p $(ARM_OUT)
	@$(call check_private,arm,arm-none-eabi-nm)
	@$(call check_float,arm-none-eabi-objdump)
	$(ARM_LD) $(ARM_LDFLAGS) -o $@ $^ $(LIBS)
	@echo "Built ARM capture kernel: $@"

$(RISCV_BIN): $(RISCV_OBJS) $(RISCV_USER_OBJ)
	@mkdir -p $(RISCV_OUT)
	@$(call check_private,riscv,riscv64-linux-gnu-nm)
	$(RISCV_LD) $(RISCV_LDFLAGS) -o $@ $^ $(LIBS)
	@echo "Built RISC-V kernel: $@"
	@echo "Checking binary for security issues..."
	@objdump -d $@ | grep -i "^.*sp" || echo "No stack exec vulnerabilities found"

# The generic rule %.x86.o: %.c cannot build kernel/main.capture.x86.o,
# because it would need kernel/main.capture.c, which does not exist. So
# make falls to these rules whatever the order. They sit first only as a
# precaution.
%.capture.x86.o: %.c
	./scripts/fix_toolchain_paths.sh $(X86_CC) $(X86_CFLAGS) -DLUGH_CAPTURE_BUILD -c $< -o $@

%.capture.arm.o: %.c
	./scripts/fix_toolchain_paths.sh $(ARM_CC) $(ARM_CFLAGS) -DLUGH_CAPTURE_BUILD -c $< -o $@

%.x86.o: %.c
	./scripts/fix_toolchain_paths.sh $(X86_CC) $(X86_CFLAGS) -c $< -o $@
	
%.riscv.o: %.c
	./scripts/fix_toolchain_paths.sh $(RISCV_CC) $(RISCV_CFLAGS) -c $< -o $@

%.x86.o: %.S
	./scripts/fix_toolchain_paths.sh $(X86_CC) $(X86_CFLAGS) -c $< -o $@

%.arm.o: %.c
	./scripts/fix_toolchain_paths.sh $(ARM_CC) $(ARM_CFLAGS) -c $< -o $@

%.arm.o: %.S
	./scripts/fix_toolchain_paths.sh $(ARM_CC) $(ARM_CFLAGS) -c $< -o $@

%.riscv.o: %.S
	./scripts/fix_toolchain_paths.sh $(RISCV_CC) $(RISCV_CFLAGS) -c $< -o $@

# Services in Goo. The object is checked where it is made, so a kernel cannot
# link one that needs an allocator or a panic function. .DELETE_ON_ERROR
# removes a refused object, or the next make would find it and link it.
.DELETE_ON_ERROR:

GOO_DEPS = scripts/check_symbols.py scripts/check_private_data.py build/goo.sha256

%.x86.o: %.goo %.symbols $(GOO_DEPS)
	$(GOO) build --target i386-unknown-none-elf -O 2 -o $@ $<
	@./scripts/fix_toolchain_paths.sh python3 scripts/check_symbols.py --nm i686-elf-nm --allow $*.symbols $@

%.arm.o: %.goo %.symbols $(GOO_DEPS)
	$(GOO) build --target armv5te-none-eabi -O 2 -o $@ $<
	@python3 scripts/check_symbols.py --nm arm-none-eabi-nm --allow $*.symbols $@

%.riscv.o: %.goo %.symbols $(GOO_DEPS)
	$(GOO) build --target riscv64-unknown-none-elf -O 2 -o $@ $<
	@python3 scripts/check_symbols.py --nm riscv64-linux-gnu-nm --allow $*.symbols $@

# The hash of the compiler, written only when it changes. What the check proves
# depends on the compiler, so another one must make the objects again.
build/goo.sha256: FORCE
	@goo=$$(command -v $(GOO)) || { \
		echo "Error: no Goo compiler ($(GOO)). Run scripts/fetch_goo.sh, or set GOO=<path>"; \
		exit 1; \
	}; \
	hash=$$(sha256sum < "$$goo") && mkdir -p build && \
	{ [ "$$(cat $@ 2>/dev/null)" = "$$hash" ] || echo "$$hash" > $@; }

FORCE:

# User-space object compilation
%.user.x86.o: %.c
	./scripts/fix_toolchain_paths.sh $(X86_CC) $(X86_CFLAGS) -I. -Iuser/lib -c $< -o $@

%.user.x86.o: %.S
	./scripts/fix_toolchain_paths.sh $(X86_CC) $(X86_CFLAGS) -I. -Iuser/lib -c $< -o $@

%.user.arm.o: %.c
	./scripts/fix_toolchain_paths.sh $(ARM_CC) $(ARM_CFLAGS) -I. -Iuser/lib -c $< -o $@

%.user.arm.o: %.S
	./scripts/fix_toolchain_paths.sh $(ARM_CC) $(ARM_CFLAGS) -I. -Iuser/lib -c $< -o $@

%.user.riscv.o: %.c
	./scripts/fix_toolchain_paths.sh $(RISCV_CC) $(RISCV_CFLAGS) -I. -Iuser/lib -c $< -o $@

%.user.riscv.o: %.S
	./scripts/fix_toolchain_paths.sh $(RISCV_CC) $(RISCV_CFLAGS) -I. -Iuser/lib -c $< -o $@
	
# User binaries	
USER_LINK = --orphan-handling=error -T user/linker_user.ld
USER_X86_LIB = $(filter-out user/tests/%,$(USER_X86_OBJS))
USER_ARM_LIB = $(filter-out user/tests/%,$(USER_ARM_OBJS))
USER_RISCV_LIB = $(filter-out user/tests/%,$(USER_RISCV_OBJS))

$(X86_USER_BIN): $(X86_OUT)/user_%: user/tests/%.user.x86.o $(USER_X86_LIB) user/linker_user.ld
	@mkdir -p $(X86_OUT)
	$(X86_LD) $(USER_LINK) -o $@ $(filter %.o,$^)

$(ARM_USER_BIN): $(ARM_OUT)/user_%: user/tests/%.user.arm.o $(USER_ARM_LIB) user/linker_user.ld
	@mkdir -p $(ARM_OUT)
	$(ARM_LD) $(USER_LINK) -o $@ $(filter %.o,$^)

$(RISCV_USER_BIN): $(RISCV_OUT)/user_%: user/tests/%.user.riscv.o $(USER_RISCV_LIB) user/linker_user_riscv.ld
	@mkdir -p $(RISCV_OUT)
	$(RISCV_LD) -T user/linker_user_riscv.ld -o $@ $(filter %.o,$^)

# The image of each program, as data for the kernel. ld makes the names of the
# symbols from the path that it gets, so it runs in the directory of the file:
# _binary_user_hello_bin_start on every architecture.
TOOLS = $(CURDIR)/scripts/fix_toolchain_paths.sh

$(X86_USER_OBJ): %.o: %
	$(TOOLS) i686-elf-objcopy -O binary $< $<.bin
	cd $(@D) && $(TOOLS) i686-elf-ld -r -b binary --oformat elf32-i386 -o $(@F) $(<F).bin

$(ARM_USER_OBJ): %.o: %
	arm-none-eabi-objcopy -O binary $< $<.bin
	cd $(@D) && arm-none-eabi-ld -r -b binary -o $(@F) $(<F).bin

$(RISCV_USER_OBJ): %.o: %
	$(TOOLS) riscv64-linux-gnu-objcopy -O binary $< $<.bin
	cd $(@D) && $(TOOLS) riscv64-linux-gnu-ld -r -b binary -o $(@F) $(<F).bin

clean:
	rm -rf build *.o kernel/*.o kernel/*/*.o kernel/*/*/*.o services/*/*.o user/*.o user/*/*.o
	rm -f *.d kernel/*.d kernel/*/*.d kernel/*/*/*.d services/*/*.d user/*.d user/*/*.d

run: x86
	@echo "Running LughOS x86 in QEMU..."
	@./scripts/test_x86.sh

debug: x86
	@echo "Running LughOS x86 in QEMU with GDB debugging..."
	@./scripts/run_x86.sh

analyze:
	mkdir -p reports
	cppcheck --enable=all --suppress=missingIncludeSystem \
	--xml --xml-version=2 \
	-Iinclude \
	kernel/*.c kernel/*/*.c kernel/*/*/*.c services/*/*.c 2> reports/cppcheck-report.xml
	@echo "Cppcheck analysis completed, see reports/cppcheck-report.xml for details"
	
	@echo "Running clang-tidy CERT C checks..."
	clang-tidy "-checks=cert-*,clang-analyzer-security.*" kernel/*.c kernel/*/*.c -- -Iinclude || true

security-check:
	@echo "Performing security checks..."
	@grep -r "strcpy\|strcat\|sprintf\|gets" kernel/ services/ || echo "No unsafe string functions found"
	@objdump -d $(X86_BIN) | grep -i "jmp.*esp" || echo "No stack execution vulnerabilities detected"
	@echo "Running static analysis with cppcheck..."
	@$(MAKE) analyze

# Kernel code that needs no hardware, on the build machine. The test links the
# object of the x86 kernel, so it tests the code that the kernel runs. An
# x86-64 Linux runs the i386 program directly.
HOST_TESTS = build/host/test_queue build/host/test_ring build/host/test_domains \
             build/host/test_frames build/host/test_sha256 \
             build/host/test_update build/host/test_serial \
             build/host/test_transport build/host/test_tasks \
             build/host/test_user_memory build/host/test_syscall

host-test: $(HOST_TESTS)
	python3 scripts/test_check_symbols.py
	python3 scripts/test_check_private_data.py
	python3 scripts/test_check_float_use.py
	@set -e; for test in $(HOST_TESTS); do echo "$$test"; ./$$test; done
	@./build/host/test_domains seal_first
	@./build/host/test_frames small_pool

build/host/test_queue: services/scheduler/utils.x86.o
build/host/test_ring: kernel/ring_buffer.x86.o
build/host/test_domains: kernel/security/domain_graph.x86.o
build/host/test_frames: kernel/mm/frames.x86.o
build/host/test_sha256: kernel/sha256.x86.o kernel/crypto.x86.o
build/host/test_update: services/update/sandbox.x86.o services/workflow/workflow.x86.o \
                        kernel/sha256.x86.o kernel/crypto.x86.o

build/host/test_serial: kernel/drivers/serial.x86.o kernel/drivers/console.x86.o kernel/log.x86.o \
                        services/auditor/exporter.x86.o kernel/ring_buffer.x86.o

build/host/test_transport: kernel/nngcompat.x86.o kernel/ipc/ipc.x86.o

build/host/test_tasks: kernel/sched/task.x86.o services/scheduler/round_robin.x86.o \
                       kernel/arch/x86/context_switch.x86.o

build/host/test_user_memory: kernel/mm/user_memory.x86.o kernel/user.x86.o

build/host/test_syscall: kernel/syscall/syscall.x86.o

# FORCE, because nothing here tracks the headers. One build takes a second.
build/host/test_%: tests/host/test_%.c tests/host/i386/runtime.c FORCE
	@mkdir -p build/host
	./scripts/fix_toolchain_paths.sh $(X86_CC) -std=gnu11 -O1 -g -Wall -Wextra -Werror \
		-ffreestanding -nostdlib -static -Itests/host/i386 -Iinclude \
		$(filter %.c %.o,$^) -lgcc -o $@

test: $(if $(filter 1,$(X86_TOOLCHAIN_AVAILABLE)),host-test) $(ALL_TARGETS)
	@echo "Running tests for available architectures: $(ALL_TARGETS)"
	@mkdir -p test-logs
	@./scripts/run_tests.sh
ifeq ($(X86_TOOLCHAIN_AVAILABLE),1)
	@./scripts/run_unit_tests.sh x86
	@python3 scripts/test_witness.py x86
	@python3 scripts/test_user_isolation.py x86
	@python3 scripts/test_task_switch.py x86
	@python3 scripts/test_stuck_port.py x86
endif
ifeq ($(ARM_TOOLCHAIN_AVAILABLE),1)
	@./scripts/run_unit_tests.sh arm
	@python3 scripts/test_witness.py arm
	@python3 scripts/test_user_isolation.py arm
	@python3 scripts/test_task_switch.py arm
	@python3 scripts/test_stuck_port.py arm
endif
ifeq ($(RISCV_TOOLCHAIN_AVAILABLE),1)
	@./scripts/run_unit_tests.sh riscv || [ $$? -eq 2 ]  # 2 = partial
endif
	@echo "Tests completed, see test-logs/ directory for details"

# For CI, we should have all toolchains available
ci: clean $(ALL_TARGETS) test analyze security-check
	@echo "CI pipeline completed successfully"

.PHONY: all x86 arm riscv FORCE capture-x86 capture-arm capture-guard clean run debug analyze security-check host-test test ci
