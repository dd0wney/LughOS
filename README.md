# LughOS

LughOS is a secure microkernel operating system focused on critical infrastructure, emphasizing security, modularity, and reliability. It follows SEI CERT Secure Coding guidelines and NASA's Power of Ten rules.

[VISION.md](VISION.md) describes where LughOS is going. [ROADMAP.md](ROADMAP.md) shows what exists today, the known defects, and the next steps.

## Features

- **Security-focused design**: Implements memory protection, secure I/O, and protection against common vulnerabilities
- **Multiarchitecture support**: Targets both x86 and ARM platforms
- **Modular design**: Microkernel architecture with minimal TCB (Trusted Computing Base)
- **Hardware abstraction**: Clean separation between hardware and higher-level services
- **Built-in security validation**: Runtime and build-time security checks
- **SEI CERT compliant**: Follows SEI CERT C Secure Coding Standard
- **NASA Power of Ten compliant**: Follows NASA's Power of Ten rules for safety-critical code

## Security Features

- **Memory safety**: Strict memory access validation, buffer protection, and pointer validation
- **Static memory allocation**: Fixed-size allocations following NASA Power of Ten rule 3
- **Runtime assertions**: Critical invariant checking per NASA Power of Ten rule 10
- **Data integrity**: Checksum validation of messages and critical data structures
- **Secure messaging**: NNG integration for secure message passing
- **Update check**: SHA-256 digest of each update image, compared in constant time. It finds a changed image, but nothing here proves who made an image or a message
- **Explicit padding**: Proper structure padding per SEI CERT DCL39-C
- **Bounds checking**: Fixed loop bounds with explicit checks per NASA Power of Ten rule 2

## Setup (Fedora 42)

### Install dependencies

```bash
sudo dnf install -y gcc-arm-none-eabi binutils-arm-none-eabi qemu-system-x86 qemu-system-arm cmake make git cppcheck
# Install i686-elf-gcc (see instructions below)
```

### Cross-compiler setup

For x86 target development, you need an i686-elf cross-compiler. For instructions, visit: https://wiki.osdev.org/GCC_Cross-Compiler

### Goo compiler

Some of the kernel is written in [Goo](https://github.com/goo-lang/goolang), so every build needs its compiler. This installs the pinned release in `.toolchain/` and checks its hash:

```bash
scripts/fetch_goo.sh
```

To use another Goo compiler, set `GOO`, for example `make x86 GOO=/path/to/goo`.

### Building

Build for x86 platform:

```bash
make x86
```

Build for ARM platform:

```bash
make arm
```

Build for RISC-V platform:

```bash
make riscv
```

### Testing

Run all tests:

```bash
make test
```

Run security checks:

```bash
make security-check
```

Run static analysis:

```bash
make analyze
```

Run complete CI pipeline locally:

```bash
make ci
```

## Continuous Integration

LughOS uses GitHub Actions for CI/CD with the following workflows:

- **Build Workflow**: Compiles for all supported architectures and runs basic tests
- **Matrix Build**: Builds for multiple architectures in parallel
- **Static Analysis**: Performs CERT C compliance checks and code quality analysis
- **Reusable Workflow**: Provides a reusable workflow for LughOS-based projects

See [CI/CD Documentation](docs/ci_cd.md) and [CI/CD Quick Start Guide](docs/ci_cd_quickstart.md) for more details.

Build both:

```bash
make all
```

### Running

Run the x86 build in QEMU:

```bash
make run
```

Debug with GDB:

```bash
make debug
```

## Security Checks

Run security validation:

```bash
make security-check
```

## Project Structure

- `kernel/`: Core kernel functionality
- `services/`: System services (scheduler, storage, etc.)
- `include/`: Header files
- `lib/`: External libraries
- `scripts/`: Build and runtime scripts
- `docs/`: Documentation
- `tests/`: Test suites

## Current Status

The kernel boots and passes its self-tests in QEMU on x86 and ARM. On RISC-V it passes the tests that need no task switch and no MMU, and it runs no user program yet. [ROADMAP.md](ROADMAP.md) has the details and the known defects.

## License

LughOS is released under the [Apache License v2.0 with LLVM Exceptions](LICENSE)
(SPDX: `Apache-2.0 WITH LLVM-exception`), the same licence as
[Goo](https://github.com/goo-lang/goolang), so code can move between the two
projects.

The NNG headers in `lib/nng/` keep their own licence, MIT
([`lib/nng/LICENSE.txt`](lib/nng/LICENSE.txt)).
