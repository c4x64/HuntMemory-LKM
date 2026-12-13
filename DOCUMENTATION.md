# Singularity Kernel Platform - Documentation

## Overview

Singularity is a unified kernel-level platform that makes a modified Android device indistinguishable from a stock, unmodified, unrooted device to any software-based observer — including game anticheat, OS integrity systems, hardware attestation, and any process running in normal world — while simultaneously providing guaranteed invisible code injection into any target process.

## Architecture

### Six-Layer Defense-in-Depth

```
┌─────────────────────────────────────────────────────────────────┐
│                        SINGULARITY                              │
│                                                                  │
│  USERSPACE                                                       │
│  ┌────────────────────────────────────────────────┐             │
│  │  caller (zygisk / any process with CAP_SYS_ADMIN)│           │
│  │  sg_inject(pid, so_path)                        │            │
│  │  sg_exit(pid, so_path)                          │            │
│  └──────────────────────┬─────────────────────────┘            │
│                         │ ioctl → /dev/singularity              │
│─────────────────────────┼────────────────────────────────────── │
│  KERNEL EL1                                                      │
│                         ▼                                        │
│           ┌─────────────────────────┐                           │
│           │      COMMAND BUS        │                           │
│           │   ioctl handler         │                           │
│           │   capability check      │                           │
│           │   request router        │                           │
│           └────────────┬────────────┘                           │
│                        │                                        │
│          ┌─────────────▼──────────────────────────────┐        │
│          │            LAYER ORCHESTRATOR               │        │
│          │  fires layer init in dependency order       │        │
│          │  tracks which layers are active             │        │
│          │  routes inject/exit to all relevant layers  │        │
│          └──┬──────┬──────┬──────┬──────┬──────┬──────┘        │
│             │      │      │      │      │      │                │
│             ▼      ▼      ▼      ▼      ▼      ▼                │
│           ┌──┐  ┌──┐  ┌──┐  ┌──┐  ┌──┐  ┌──┐                  │
│           │L1│  │L2│  │L3│  │L4│  │L5│  │L6│                  │
│           └──┘  └──┘  └──┘  └──┘  └──┘  └──┘                  │
│           CPU   HW    KERN  ROOT  INJ   .SO                     │
│           ARCH  ATST  MOD   HIDE  HIDE  HIDE                    │
│                                                                  │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │                   SHARED INFRASTRUCTURE                   │   │
│  │  symbol resolver │ hook engine │ entry registry           │   │
│  │  WP bypass       │ watchdog    │ forensic logger          │   │
│  │  debugfs interface                                         │   │
│  └──────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

The compact surface gate, per-pid flag cache, descriptor registry and
utilization reporting are specified in
[ARCHITECTURE-EXTENSION.md](ARCHITECTURE-EXTENSION.md).

### Layer Descriptions

| Layer | Name | Purpose | Key Surfaces Protected |
|-------|------|---------|------------------------|
| **L1** | CPU/Arch Identity | Prevent CPU state, timing, and architecture registers from revealing hook presence | `MIDR_EL1`, `MPIDR_EL1`, `CTR_EL0`, `ID_AA64*` registers, `CNTVCT_EL0`, `perf_event_open`, `clock_gettime`, `getauxval`, cache topology |
| **L2** | Hardware Attestation | Intercept all hardware-backed identity and integrity verification | TrustZone SMC calls, hwBinder transactions, Keystore2, Play Integrity API, SafetyNet |
| **L3** | Kernel Modification Hiding | Hide the fact that the kernel has been modified | Kernel audit logs, dmesg, /proc/modules, dm-verity/fs-verity, SELinux, sysctl |
| **L4** | Root Hiding | Make the device appear completely unrooted | su binaries, mount points, /data/adb, UID/GID, build properties, root daemons |
| **L5** | Injection Hiding | Hide the act of injection itself | Linker traces, dlopen audit trail, ptrace artifacts, Zygisk, anti-debugging |
| **L6** | .SO Hiding | Make the injected library invisible on all enumerable surfaces | `/proc/pid/maps`, `/proc/pid/mem`, `process_vm_readv`, `getdents64`, `/proc/pid/fd`, `/proc/pid/pagemap`, `mincore`, `/proc/pid/auxv`, network connections |

## Building

### Prerequisites

- Android kernel source tree (matching target device)
- Clang toolchain (`aarch64-linux-android-`)
- Kernel headers for target kernel version (4.19+)

### Build Commands

```bash
# Set kernel directory
export KDIR=/path/to/android/kernel

# Build everything
./build_all.sh

# Or manually:
make KDIR=$KDIR ARCH=arm64 CC=clang CROSS_COMPILE=aarch64-linux-android- -j$(nproc)
make -C userspace
make -C tests
```

### Output

- `singularity.ko` - Kernel module
- `userspace/singularity_ctl` - CLI control tool
- `userspace/libsingularity.so` - Shared library for programmatic access
- `tests/libtest_singularity.so` - Test library for injection
- `tests/test_integration` - Test target binary

## Installation

```bash
# Load module (requires root)
sudo insmod singularity.ko

# Verify device node
ls -l /dev/singularity
# crw------- 1 root root 10, 123 Dec 5 12:00 /dev/singularity

# Check debugfs
ls /sys/kernel/debug/singularity/
# config  entries  forensic  hooks  surfaces

# Verify module loaded
dmesg -T | grep singularity
```

## Userspace API

### CLI Tool (`singularity_ctl`)

```bash
# Inject library into process
singularity_ctl inject <pid> <so_path> [flags]

# Remove injection
singularity_ctl exit <pid> <so_path>

# Dump forensic log
singularity_ctl forensic

# Flags (64-bit bitmask, see singularity_api.h for every vector):
# 0x00000001  HK_FLAG_MAPS      - Hide from /proc/pid/maps
# 0x00000002  HK_FLAG_SMAPS     - Hide from /proc/pid/smaps
# 0x00000004  HK_FLAG_MEM       - Zero reads from /proc/pid/mem
# 0x00000008  HK_FLAG_VM_READV  - Zero process_vm_readv
# 0x00000010  HK_FLAG_GETDENTS  - Hide from getdents64
# 0x00000020  HK_FLAG_FD        - Hide from /proc/pid/fd
# 0x00000040  HK_FLAG_PAGEMAP   - Zero /proc/pid/pagemap
# 0x00000080  HK_FLAG_MINCORE   - Zero mincore residency
# 0x00000100  HK_FLAG_AUXV      - Sanitize /proc/pid/auxv
# ...         HK_FLAG_*       - One bit per procfs surface (43 bits)
# 0x7FFFFFFFFFF HK_FLAG_ALL    - Every registered vector
```

The full vector map, gate semantics and the "add a surface" checklist are in
[ARCHITECTURE-EXTENSION.md](ARCHITECTURE-EXTENSION.md).

### Library API (`libsingularity.so`)

```c
#include <libsingularity.h>

// Create context
sg_context_t *ctx = sg_context_create();

// Inject library
int ret = sg_inject(ctx, target_pid, "/path/to/lib.so", HK_FLAG_ALL);

// Async injection
sg_inject_async_t *async;
sg_inject_async(ctx, target_pid, "/path/to/lib.so", HK_FLAG_ALL, &async);
// ... do other work ...
sg_inject_async_wait(async, 5000); // 5 second timeout
sg_inject_async_free(async);

// Forensic dump
struct sg_forensic_record *records;
uint32_t count;
sg_forensic_dump_alloc(ctx, &records, &count);
for (uint32_t i = 0; i < count; i++) {
    printf("[%llu] pid=%d surface=%s detail=%s\n",
           records[i].timestamp_ns, records[i].pid,
           records[i].surface, records[i].detail);
}
sg_forensic_free(records);

// Cleanup
sg_context_destroy(ctx);
```

### Ioctl Interface (Direct)

```c
#include <singularity_api.h>

int fd = open("/dev/singularity", O_RDWR);

// Inject
struct hk_inject_req req = {
    .pid = target_pid,
    .flags = HK_FLAG_ALL,
};
strcpy(req.so_path, "/path/to/lib.so");
ioctl(fd, SINGULARITY_INJECT, &req);

// Exit
struct hk_exit_req req = {
    .pid = target_pid,
};
strcpy(req.so_path, "/path/to/lib.so");
ioctl(fd, SINGULARITY_EXIT, &req);

// Forensic dump
struct sg_forensic_dump_req dump = {
    .max_records = 256,
    .records_ptr = (uint64_t)(uintptr_t)buffer,
};
ioctl(fd, SINGULARITY_FORENSIC_DUMP, &dump);
```

## Debugfs Interface

The module exposes a debugfs interface at `/sys/kernel/debug/singularity/`:

```bash
# View active injections
cat /sys/kernel/debug/singularity/entries

# View installed hooks
cat /sys/kernel/debug/singularity/hooks

# View forensic log
cat /sys/kernel/debug/singularity/forensic

# View configuration
cat /sys/kernel/debug/singularity/config

# View filter registration and hit counts
cat /sys/kernel/debug/singularity/surfaces
```

## Testing

### Unit Tests

```bash
# Build tests
make -C tests

# Run symbol verification
./tests/test_symbols.sh singularity.ko

# Run integration test
./tests/integration_test.sh singularity.ko \
    tests/libtest_singularity.so tests/test_integration

# Run comprehensive test
./tests/test_comprehensive.sh singularity.ko
```

### Manual Testing

```bash
# Start test target
./tests/test_integration &
TARGET_PID=$!

# Inject test library
./userspace/singularity_ctl inject $TARGET_PID ./tests/libtest_singularity.so

# Check if library is hidden
grep test_singularity /proc/$TARGET_PID/maps
# Should return nothing

# Check forensic log
./userspace/singularity_ctl forensic

# Remove injection
./userspace/singularity_ctl exit $TARGET_PID ./tests/libtest_singularity.so

# Cleanup
kill $TARGET_PID
```

## Design Principles

1. **Bottom-up Guarantee** — No layer works without the layer below it. The .SO hider means nothing if root is visible. Root hiding means nothing if the kernel modification is visible.

2. **Single Entry Point** — Userspace sees exactly two commands: `inject()` and `exit()`. Everything else is internal.

3. **Deception Over Deletion** — Never refuse a query. Always answer it with a lie that is indistinguishable from truth. A missing file is suspicious. A file that returns the right bytes is not.

4. **Zero Trust in Any Layer** — Every layer assumes the layer above it has been compromised. Every layer assumes the adversary may be reading its own output. No layer depends on another layer's guarantee — each one stands alone.

5. **Adversary-Scoped** — The adversary is a game anticheat running in normal world at EL0. TrustZone, hypervisor, and hardware are out of scope as adversaries — they are surfaces to intercept, not opponents to defeat.

6. **Arms Race Ready** — Every subsystem is designed to accept new hook sections without touching existing ones. Discovering a new detection surface adds one file. Nothing else changes.

## Compatibility

### Supported Kernel Versions

- 4.19 (Android 10)
- 5.4 (Android 11)
- 5.10 (Android 12)
- 5.15 (Android 13)
- 6.1 (Android 14)
- 6.6 (Android 15)

### Architecture Support

- ARM64 (primary)
- x86_64 (secondary)

### Android Versions

- Android 10 (Q) through Android 15 (VanillaIceCream)

## What Singularity Is Not

- **Not self-hiding** — It appears in `lsmod` intentionally. The assumption is the device owner controls the device.
- **Not a hypervisor** — It does not drop to EL2.
- **Not a TrustZone replacement** — It intercepts SMC calls but cannot modify secure world.
- **Not a network layer** — No traffic interception, no SSL bypass.
- **Not autonomous** — It does nothing without an explicit `inject()` call.

## What Singularity Is

The most complete software-layer deception system possible on a Linux/Android kernel running at EL1 — built as a single coherent platform with a two-command API, layered dependency architecture, arms-race-ready hook sections, and a forensic subsystem that tells you what the adversary looked at so you can close the next surface before they exploit it.

The roof is the .SO hider. The foundation is the CPU. Every layer between them is load-bearing. Remove any one of them and the whole guarantee collapses.

This is Singularity.

## Troubleshooting

### Module fails to load

```bash
# Check kernel version match
uname -r
# Verify KDIR points to correct kernel source

# Check for missing symbols
./tests/test_symbols.sh singularity.ko
```

### Device node not created

```bash
# Check dmesg for errors
dmesg -T | grep -i singularity

# Verify CAP_SYS_ADMIN
sudo ./userspace/singularity_ctl inject <pid> <so>
```

### Injection not hiding

```bash
# Check forensic log
cat /sys/kernel/debug/singularity/forensic

# Verify hooks installed
cat /sys/kernel/debug/singularity/hooks

# Check if target PID is tracked
cat /sys/kernel/debug/singularity/entries
```

## License

GPL-2.0 (Kernel module)
MIT (Userspace library and tools)

## Contributing

See CONTRIBUTING.md for contribution guidelines.

## Security Considerations

This software is designed for authorized security research, testing, and educational purposes only. Misuse may violate laws and terms of service. Users are responsible for ensuring compliance with applicable regulations.