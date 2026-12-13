# Singularity — Ultimate Form Kernel Platform

A unified kernel-level system that makes a modified Android device indistinguishable from a stock, unmodified, unrooted device to any software-based observer — including game anticheat, OS integrity systems, hardware attestation, and any process running in normal world — while simultaneously providing guaranteed invisible code injection into any target process.

Supported kernels: **4.14 and newer** (arm64 primary, x86_64 for the
non-vendor layers). The tree is verified against Linux 4.14.357 in CI; API
differences live in `compat/`.

## Continuous Build

`.github/workflows/build.yml` builds `singularity.ko` against
[c4x64/customKernelF22](https://github.com/c4x64/customKernelF22) with ZyC
clang 14 and uploads the module, `Module.symvers`, the compile logs, and the
effective `.config` as the `singularity-build` artifact.

## Quick Start

```bash
# Build everything
export KDIR=/path/to/android/kernel
./build_all.sh

# Load the module
sudo insmod singularity.ko

# Verify it loaded
ls -l /dev/singularity
# crw------- 1 root root 10, 123 Dec 5 12:00 /dev/singularity

# Check procfs interface
ls -l /proc/singularity/
# control  forensic  injections  status  surfaces

# Check debugfs interface
ls -l /sys/kernel/debug/singularity/
# config  entries  forensic  hooks  surfaces
```

The compact gate and flag-utilization design is documented in
[ARCHITECTURE-EXTENSION.md](ARCHITECTURE-EXTENSION.md).

## Interfaces

### 1. Character Device (`/dev/singularity`)
Ioctl-based control (requires `CAP_SYS_ADMIN`):

```c
// Inject
struct hk_inject_req req = { .pid = 1234, .so_path = "/data/local/tmp/lib.so", .flags = HK_FLAG_ALL };
ioctl(fd, SINGULARITY_INJECT, &req);

// Exit
struct hk_exit_req req = { .pid = 1234, .so_path = "/data/local/tmp/lib.so" };
ioctl(fd, SINGULARITY_EXIT, &req);

// Forensic dump
struct sg_forensic_dump_req dump = { .max_records = 256, .records_ptr = (uint64_t)buffer };
ioctl(fd, SINGULARITY_FORENSIC_DUMP, &dump);
```

### 2. Procfs (`/proc/singularity/`)
Simple text-based control (requires `CAP_SYS_ADMIN`):

```bash
# Inject via procfs
echo "inject 1234 /data/local/tmp/lib.so 0xFFFFFFFF" > /proc/singularity/control

# Exit via procfs
echo "exit 1234 /data/local/tmp/lib.so" > /proc/singularity/control

# View status
cat /proc/singularity/status

# List injections
cat /proc/singularity/injections

# View forensic log
cat /proc/singularity/forensic

# View registered filters, flags, layers and hit counts
cat /proc/singularity/surfaces

# Other commands
echo "forensic_dump" > /proc/singularity/control
echo "forensic_clear" > /proc/singularity/control
echo "ac_threshold 32" > /proc/singularity/control
echo "verbose_logging 1" > /proc/singularity/control
echo "watchdog_interval 1000" > /proc/singularity/control
echo "disable_layer 6" > /proc/singularity/control
echo "enable_layer 6" > /proc/singularity/control
```

### 3. Debugfs (`/sys/kernel/debug/singularity/`)
Debugging and introspection:

```bash
# View active entries
cat /sys/kernel/debug/singularity/entries

# View installed hooks
cat /sys/kernel/debug/singularity/hooks

# View forensic log
cat /sys/kernel/debug/singularity/forensic

# View configuration
cat /sys/kernel/debug/singularity/config

# View filter utilization
cat /sys/kernel/debug/singularity/surfaces
```

## Userspace Tools

```bash
# CLI tool (ioctl-based)
./userspace/singularity_ctl inject 1234 /data/local/tmp/lib.so
./userspace/singularity_ctl exit 1234 /data/local/tmp/lib.so
./userspace/singularity_ctl forensic

# CLI tool (procfs-based)
./userspace/singularity_ctl_proc proc-inject 1234 /data/local/tmp/lib.so
./userspace/singularity_ctl_proc proc-exit 1234 /data/local/tmp/lib.so
./userspace/singularity_ctl_proc proc-status
./userspace/singularity_ctl_proc proc-injections
./userspace/singularity_ctl_proc proc-forensic
./userspace/singularity_ctl_proc proc-cmd "inject 1234 /data/local/tmp/lib.so"
```

## Module Parameters

```bash
# Load with custom parameters
insmod singularity.ko \
    disable_l1=0 \
    disable_l2=0 \
    disable_l3=0 \
    disable_l4=0 \
    disable_l5=0 \
    disable_l6=0 \
    verbose_logging=0 \
    watchdog_interval_ms=500 \
    ac_threshold=16
```

## Layer Architecture

| Layer | Purpose | Status |
|-------|---------|--------|
| **L1: CPU/Arch** | CPU register spoofing, timing jitter, cache topology, feature flags | ✅ |
| **L2: Attestation** | TrustZone SMC, hwBinder, Keystore, Play Integrity, SafetyNet, Keymaster, Gatekeeper, Weave | ✅ |
| **L3: Kernel Hiding** | Audit logs, dmesg, module list, dm-verity/fs-verity, SELinux, sysctl, cpuinfo, version | ✅ |
| **L4: Root Hiding** | su paths, mounts, /data/adb, UID spoofing, build props, root procs, fstab, exe symlink | ✅ |
| **L5: Injection Hiding** | Linker traces, dlopen audit, ptrace artifacts, Zygisk, anti-debugging, thread hiding | ✅ |
| **L6: .SO Hiding** | maps, mem, vm_readv, getdents, fd, pagemap, mincore, auxv, net, statm, cgroup, ns, environ, cmdline, stat, syscall, wchan, oom, limits, io, fdinfo, smaps_rollup, kpageflags, kpagecount, numa_maps | ✅ |

## Surfaces Protected (25+ /proc surfaces)

**Process-specific:**
- `/proc/pid/maps`, `/proc/pid/smaps`, `/proc/pid/smaps_rollup`
- `/proc/pid/mem`, `/proc/pid/cmdline`, `/proc/pid/environ`
- `/proc/pid/stat`, `/proc/pid/status`, `/proc/pid/statm`
- `/proc/pid/auxv`, `/proc/pid/pagemap`, `/proc/pid/wchan`
- `/proc/pid/oom_score`, `/proc/pid/oom_score_adj`
- `/proc/pid/limits`, `/proc/pid/io`, `/proc/pid/cgroup`
- `/proc/pid/ns/`, `/proc/pid/fd/`, `/proc/pid/fdinfo/`
- `/proc/pid/task/`, `/proc/pid/syscall`, `/proc/pid/exe`

**System-wide:**
- `/proc/version`, `/proc/cpuinfo`, `/proc/modules`
- `/proc/mounts`, `/proc/kpageflags`, `/proc/kpagecount`
- `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6`

## Attestation Surfaces (21 Function IDs)

- **Keymaster/Keymint**: Gen keypair, Attest key, Import/Export key
- **Gatekeeper**: Enroll, Verify, Delete user
- **StrongBox**: Gen keypair, Attest key, Get pubkey
- **Identity Credential**: Create, Get, Attest, Delete credential
- **Weave**: Get cert, Attest, Get device info
- **Device**: ID, Boot state, Verified boot, Rollback index

## Testing

```bash
# Build tests
make -C tests

# Symbol verification
./tests/test_symbols.sh singularity.ko

# Integration test
./tests/integration_test.sh singularity.ko tests/libtest_singularity.so tests/test_integration

# Comprehensive test
./tests/test_comprehensive.sh singularity.ko

# Test all surfaces
./tests/test_all_surfaces [pid]
```

## Design Principles

1. **Bottom-up guarantee** — No layer works without the layer below it
2. **Single entry point** — Only `inject()` and `exit()` exposed
3. **Deception over deletion** — Always answer with indistinguishable lies
4. **Zero trust in any layer** — Each layer stands alone
5. **Adversary-scoped** — Game anticheat at EL0; TZ/hypervisor are intercept surfaces
6. **Arms race ready** — New detection surfaces add one file

## What Singularity Is Not

- Not self-hiding (appears in `lsmod` intentionally)
- Not a hypervisor (no EL2 drop)
- Not a TrustZone replacement (intercepts SMC, cannot modify secure world)
- Not a network layer (no traffic interception, no SSL bypass)
- Not autonomous (does nothing without explicit `inject()` call)

## License

GPL-2.0 (Kernel module)
MIT (Userspace library and tools)