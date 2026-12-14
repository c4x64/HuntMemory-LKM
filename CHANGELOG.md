# Singularity Changelog

## v2.1.2 - Kernel 4.14 Compatibility (Unreleased)

The tree was written against 6.x APIs but the CI target
(`c4x64/customKernelF22`, MTK mt6768) is Linux 4.14.357. Everything below is
compiled and modpost-clean against that tree.

- **procfs**: `compat/compat_4_19.h` maps `struct proc_ops` fields and the
  `proc_create()` call shape onto `struct file_operations` for 4.14;
  `proc_ops` stays a typedef alias so the rest of the code is unchanged.
- **`dir_context`**: on 4.14 `actor` is `const filldir_t`, so the `/proc`
  readdir wrapper now builds a designated-initializer copy instead of
  assigning into the caller's context (`core/proc_dir.c`,
  `layer4_root/root_procs.c`).
- **`apply_to_page_range()`**: 4.14 takes a 4-argument callback returning
  `int`; the PTE walker is gated on the version and now receives an explicit
  `mm` pointer. `init_mm` is resolved through kallsyms instead of a
  link-time dependency, because it is not exported on every vendor tree.
- **`PT_REGS_ARG5`**: added for arm64 and x86_64 (needed by the mmap hooks).
- **Headers**: `linux/pgtable.h` becomes `asm/pgtable.h` under the version
  gate; explicit includes added for `linux/slab.h`, `linux/dirent.h`,
  `linux/mman.h`, `linux/utsname.h`, and `uapi/linux/prctl.h` on trees where
  the top-level shims do not exist.
- **Constants**: fallback definitions for arm64 `HWCAP`/`HWCAP2` bits
  (`PACA`, `PACG`, SVE2 family), `ARM_SMCCC_RET_NOT_SUPPORTED`,
  `SYSLOG_ACTION_READ_ALL`, and `CACHE_TYPE_INST` naming.
- **Local layouts**: `struct binder_write_read` and `struct
  fsverity_metadata` are declared in-tree instead of pulled from uapi that
  does not exist on 4.14.
- **Bugs found while porting**: duplicate `struct kprobe` descriptors in
  `layer2_attestation/safetynet.c`, duplicate `rot_version` member in
  `layer2_attestation/rot.c` (one string, one int), undeclared
  `g_l5_linker_active`, `l3_utsname_install` called instead of
  `l3_utsname_init`, cache sysfs `_show` handlers referenced but never
  defined, `fget()` called without a prototype in four files (implicit-int
  truncating `struct file *`), and `pid << 32` on a 32-bit `int` in the
  timing jitter seed.
- **CPU feature advertisement**: `layer1_cpu/cpu_features.c` overwrote the
  kernel's global `elf_hwcap` with an SM8450 (Cortex-X2) mask on an mt6768
  (Cortex-A55/A75), so every new process received `AT_HWCAP` bits for `sve`,
  `sha3`, `sm3`, `sm4`, `sha512`, `jscvt`, `fcma`, `flagm`, `ssbs`,
  `paca`/`pacg` that the core cannot decode. bionic resolves its ifuncs from
  that mask, and unrelated binaries started dying with SIGILL (`cat
  /proc/uptime` -> exit 132) within a second of `insmod`, which also took
  `su` with it. The advertised mask is now `desired & real`: this layer can
  hide a feature but can never invent one, and every dropped bit is logged
  once at init. The `/proc/cpuinfo` `Features` line is rendered from the same
  mask, so both views agree instead of contradicting each other. The
  `elf_hwcap` kprobe (a data symbol) and the inert `getauxval` syscall hook
  are gone; `getauxval()` is a libc call and has no syscall of its own.
- **kprobe target policy**: `register_kprobe()` writes a BRK over the first
  instruction of a symbol, so probing a data symbol replaces the variable's
  contents. `sg_install_hook()` now resolves the symbol and refuses anything
  outside `[_stext, _etext)`; the hook stays uninstalled instead of being
  recorded as live.
- **`/proc/cpuinfo` rewrite**: the Features substitution used `size_t` for a
  signed shift and over-shortened the tail it moved, corrupting the rest of
  the buffer whenever the spoofed line changed length. It is `ssize_t` now and
  moves the exact tail.
- **Compactness**: 187 unregistered `struct kprobe` descriptors and their
  dead argument locals removed; no behaviour change.
- **Syscall hook ABI**: 4.14 arm64 dispatches `sys_call_table` entries with
  the raw argument registers in `x0..x5` (`el0_svc_naked` does
  `ldr x16, [stbl, xscno, lsl #3]` / `blr x16`). `CONFIG_ARCH_HAS_SYSCALL_WRAPPER`
  only arrives with 4.17, where `x0` becomes `struct pt_regs *`. All 67
  syscall hooks read `x0` as a pointer and faulted on the first hooked call
  (`hooked_clock_gettime+0x2c`: `ldr w19, [x0]`, `x0` = `CLOCK_REALTIME`).
  Hooks now take the raw registers and call the captured original the same
  way; the `sg_syscall_fn_t` typedef documents the contract and the build
  stops with `#error` if the source is pointed at a >= 4.17 tree.
- **Read-only patching**: `sg_patch_ptr()` no longer flips the PTE of the
  target address. On this tree `mark_rodata_ro()` remaps `.rodata` with 2MB
  block descriptors, so `apply_to_page_range()` mistakes a block pmd for a
  page table and writes the edited PTE into the linear alias of the block -
  which `mark_linear_text_alias_ro()` has already made read-only. That is
  the `Unable to handle kernel write to read-only memory at
  ffffffc001800160` fault on the first rodata hook. The patcher now keeps a
  private vmalloc page, repoints its 4K PTE at the target page for the
  length of one store, and restores it; the target mapping is never made
  writable and its page-table layout does not matter. Addresses outside
  `[_text, _end)` are refused instead of written, and a failed patch leaves
  the hook uninstalled (fail closed).
- **Hook install validation**: `sg_install_hook()` rejects syscall indices
  outside `[0, __NR_syscalls)` and entries that resolve to NULL instead of
  patching whatever follows the table.
- **CI**: `.github/workflows/build.yml` builds the module against
  `customKernelF22` with ZyC clang 14 — headers-only compile check first
  (fails fast), then a full `make modules` for a real `Module.symvers`, then
  the external module build. Artifacts: `singularity.ko`, `Module.symvers`,
  all logs, and the effective `.config`.

## v2.1.1 - Correctness Hardening (Unreleased)

- **Seqlock retry**: `sg_state_lookup()` no longer accepts an in-progress
  write; it retries on an odd sequence and re-reads the state before
  returning.
- **Stable hook slots**: hook descriptors are never moved with `memmove`.
  `struct kprobe` addresses stay stable across adds/removes; removing a
  name restores the slot. `SG_MAX_HOOKS` raised to 256; hook names are
  copied into a fixed buffer. Duplicate hook names across layers removed
  (`l4_*`, `l5_dh_*`, `l2_keystore_*`, `l4_root_*`, `l4_uid_*`).
- **Writable pointer patching**: `sg_patch_ptr()` makes the target page
  writable with `apply_to_page_range()`, stores the pointer, restores the
  original PTE, and flushes the TLB; works on read-only `file_operations` /
  `seq_operations` in strict-RWX kernels. Legacy `sg_wp_disable`/`enable`
  remain as no-ops.
- **`/proc` readdir hooking**: patch the real `proc_root_operations` /
  `proc_task_operations` `iterate_shared` slots with correct dir_context
  copy + `pos` writeback; hide root-manager processes by `comm`, not by
  numeric name; remove the broken local-pointer self-patch; add
  `proc_root_operations` to the symbol table. Layer 4 `proc_pid_status` /
  `proc_pid_stat` probes renamed `l4_root_*`/`l4_uid_*`.
- **`single_open` side table**: `SG_SINGLE_OPENS` raised to 512; when no
  slot is free the file is left untouched (fail-open), never blanked; dead
  cursor removed.
- **Netfilter bounds**: IPv4 TCP/UDP header reads use
  `skb_header_pointer()`; IP-header length validated; compiled only with
  `CONFIG_NETFILTER`; add `net_namespace.h`; `/proc/net/{tcp,tcp6,udp,udp6}`
  output filtering unchanged.
- **`/proc/<pid>/syscall`**: explicit `linux/sched.h`.
- **Compactness**: removed now-unused compat `SG_PROC_*_READDIR` macros and
  duplicate kprobe structs.

## v2.1.0 - Compact Surface Path (Unreleased)

### One Gate for Every Guarded Surface
- `sg_gate_entry()` is the single per-pid decision point for file, directory
  and link surfaces; it checks the target's aggregated flags and the owning
  layer's runtime toggle.
- `sg_gate_proc_file()` and `sg_gate_seq()` resolve the owner pid from the
  open file/seq_file; `sg_gate_global()` handles surfaces without an owner.
- Self-reads no longer feed the adversary classifier; only a different
  thread group probing the file counts as a probe.

### Per-Pid Flag Cache
- Aggregated flags are mirrored in a seqlock-protected table, so guarded
  reads never walk `g_entries` or take `g_entries_lock`.
- Add/remove rebuild the pid state from the remaining entries.

### Descriptor-Based Filter Registry
- `struct sg_surface_slot` replaces the fixed `[kind][4]` table: flag, name,
  layer, function and hit counter per registered filter.
- `sg_proc_single_register_layer()` is the preferred API;
  `sg_proc_single_register_flags()` is Layer 6 shorthand.
- `/proc/singularity/surfaces` and debugfs `surfaces` report registration,
  flag, layer and hits; `status`/`config` report distinct covered flags.

### Hook Engine
- Descriptors live in a fixed array so kprobe addresses stay stable.
  `register_kprobe()` and `unregister_kprobe()` now operate on the same
  object; the previous stack-copy path left global kprobe lists pointing at
  dead memory.
- Mutex-guarded table; reinstall-by-name, failure rollback, unconditional
  `orig_val` capture and reverse-order teardown.
- See **v2.1.1** for stable-slot table, no-memmove, writable-PTE restore and
  correct `/proc` readdir slot patching.

### Flags and Layer 6
- Added `HK_FLAG_ATTR`, `HK_FLAG_TASK`, `HK_FLAG_EXE`, `HK_FLAG_STATUS`,
  `HK_FLAG_SYSCALL`, `HK_FLAG_TIMERSLACK`; `HK_FLAG_ALL` is now 43 bits.
- `/proc/pid/environ` and `/proc/pid/cmdline` use the central gate.
- `readlink("/proc/pid/fd/N")` is gated from the `proc_fd_link` probe instead
  of relying on the directory iterator.
- `/proc/kpageflags` and `/proc/kpagecount` use the global gate and stay
  read-only.
- `/proc/pid/status` filters register with `HK_FLAG_STATUS`; Layer 4 and
  Layer 5 filters are layer-scoped so disabling Layer 6 does not disable them.
- New `/proc/pid/syscall` filter masks numeric syscall/PC output.
- Layer 6 network filtering is now wired into the lazy install/uninstall
  lifecycle instead of being dead code.

### Runtime Control and Compile Fixes
- `/proc/singularity/control` commands now apply: `ac_threshold`,
  `verbose_logging`, `watchdog_interval`, `disable_layer`, `enable_layer`,
  `forensic_clear`.
- `module_param_named` matches the actual variable names, fixing the
  `disable_l1`-style mismatch.
- `proc_ops` files use `proc_open`/`proc_read`/`proc_release`; the invalid
  `proc_show` field was removed.
- Forensic probe counting no longer depends on verbose logging; AC
  classification is no longer circular.

## v2.0.0 - Ultimate Form

### Layer 6: .SO Hiding - Massive Expansion (+14 new filters)
- **statm_filter.c** - /proc/pid/statm memory statistics sanitization
- **net_filter.c** - netfilter hooks + /proc/net/tcp/udp port hiding (1337, 31337)
- **cgroup_filter.c** - /proc/pid/cgroup root tool entry hiding
- **ns_filter.c** - /proc/pid/ns namespace hiding
- **environ_filter.c** - /proc/pid/environ LD_PRELOAD/LD_LIBRARY_PATH hiding
- **cmdline_filter.c** - /proc/pid/cmdline process name spoofing
- **stat_filter.c** - /proc/pid/stat process name hiding
- **wchan_filter.c** - /proc/pid/wchan wait channel spoofing
- **oom_filter.c** - /proc/pid/oom_score & oom_score_adj spoofing
- **limits_filter.c** - /proc/pid/limits detection logging
- **io_filter.c** - /proc/pid/io I/O stats monitoring
- **fdinfo_filter.c** - /proc/pid/fdinfo suspicious fd flag detection
- **smaps_rollup_filter.c** - /proc/pid/smaps_rollup monitoring
- **kpageflags_filter.c** - /proc/kpageflags page flag probing
- **kpagecount_filter.c** - /proc/kpagecount page count probing
- **numa_maps_filter.c** - /proc/pid/numa_maps NUMA topology monitoring

### Layer 2: Hardware Attestation - Advanced Surfaces (+3 new modules)
- **keymaster.c** - Keymaster SMC/Binder interception (12 function IDs)
- **gatekeeper.c** - Gatekeeper SMC/Binder interception (4 function IDs)
- **weave.c** - Weave/Remote Attestation SMC/Binder interception (3 function IDs)

### Layer 3: Kernel Modification Hiding - New Filters (+2 new)
- **cpuinfo_filter.c** - /proc/cpuinfo probing detection
- **version_filter.c** - /proc/version probing detection

### Layer 4: Root Hiding - New Filters (+1 new)
- **exe_filter.c** - /proc/pid/exe symlink spoofing

### Layer 5: Injection Hiding - Thread Hiding (+1 new)
- **thread_hide.c** - /proc/pid/task/ thread hiding

### Core Infrastructure Improvements
- **debugfs.c** - Full debugfs interface (entries, hooks, forensic, config)
- **module_params.c** - Runtime configurable parameters (disable layers, verbose logging, watchdog interval, AC threshold)
- **antitamper.c** - Module unload/load protection, security module probing
- **forensic.c** - Configurable AC detection threshold, verbose logging toggle
- **watchdog.c** - Configurable check interval via module parameter
- **symbol_resolver.c** - 9 new symbol resolutions for new filters

### API Extensions
- **HK_FLAG_SMAPS_ROLLUP** (1<<21)
- **HK_FLAG_KPAGEFLAGS** (1<<22)
- **HK_FLAG_KPAGECOUNT** (1<<23)
- **HK_FLAG_NUMA_MAPS** (1<<24)
- **HK_FLAG_FDINFO** (1<<25)
- **HK_FLAG_OOM_SCORE** (1<<16)
- **HK_FLAG_OOM_ADJ** (1<<17)
- **HK_FLAG_LIMITS** (1<<18)
- **HK_FLAG_IO** (1<<19)
- **HK_FLAG_FSTAB** (1<<20)
- **HK_FLAG_STAT** (1<<14)
- **HK_FLAG_WCHAN** (1<<15)
- **HK_FLAG_ENVIRON** (1<<12)
- **HK_FLAG_CMDLINE** (1<<13)

### Compatibility Layer Updates
- Added 9 new symbol definitions to compat_4_19.h
- Updated symbol table with 9 new file_operations/seq_operations pointers
- Version-aware symbol resolution for all new surfaces

### Build System
- Updated Makefile with 20+ new object files
- Total kernel objects: 73+ (up from 49)

### Testing
- **test_all_surfaces.c** - Comprehensive test covering 25+ /proc surfaces
- Updated tests/Makefile with new test target
- Enhanced integration test scripts

## v1.0.0 - Initial Release
- Core infrastructure (symbol resolver, hook engine, WP bypass, watchdog, forensic, entry registry, orchestrator)
- Layer 1: CPU/Arch (cpu_arch, cpu_timing, cpu_cache, cpu_features)
- Layer 2: Attestation (trustzone_smc, hwbinder, keystore, play_integrity, safetynet)
- Layer 3: Kernel Hiding (kaudit, dmesg, kmod, integrity, selinux, sysctl)
- Layer 4: Root Hiding (su_paths, mounts, data_adb, uid_spoof, build_props, root_procs, fstab_filter)
- Layer 5: Injection Hiding (linker_trace, dlopen_hide, ptrace_inject, zygisk_hide, antidebug)
- Layer 6: .SO Hiding (maps_filter, mem_filter, vmreadv_filter, getdents_filter, fd_filter, pagemap_filter, mincore_filter, auxv_filter)
- Userspace API (CLI tool, shared library)
- Build system and documentation