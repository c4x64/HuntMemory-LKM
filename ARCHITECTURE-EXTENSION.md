# Singularity Architecture Extension

This document describes the compact surface-gating path added to Singularity:
one decision point for every guarded procfs surface, per-pid flag
aggregation with lock-free reads, a descriptor registry for `single_open`
filters, and centralized utilization reporting.  The goal is a module where a
surface cannot be half-wired: adding a file means registering one descriptor
with the flag it protects, and `surfaces` immediately shows whether it is
registered and how often it fires.

## 1. Read Path

```
userspace read
    |
    v
procfs VFS
    |
    +-- file_operations hook ----------------+
    |   (environ, cmdline, fd, pagemap, ...) |
    |                                        v
    |                                  sg_gate_entry(owner, caller, flag)
    |                                        |
    +-- seq_operations / single_open --------+ 
    |   (maps, smaps, statm, status, ...)    |
    |                                        v
    |                                  sg_surface_applies(slot, target)
    |                                        |
    +-- global proc_ops ---------------------+
        (kpageflags, kpagecount)              v
                                         sg_gate_global(caller, flag)
                                              |
                                              v
                                   per-pid flag state + hit accounting
```

Every path answers the same two questions:

1. Does the target pid own an injection whose flags include this surface?
2. Is the owning layer enabled at runtime?

A yes runs the filter and records the probe.  A no returns the original
kernel output untouched.  There is no second hiding policy inside the filter
files.

### Self-read exclusion

`sg_gate_entry()` only feeds `sg_forensic_note()` when the reader differs from
the target thread group.  An injected process reading its own `/proc/self/*`
does not gradually classify itself as an adversary.  A different process
probing the file does.

## 2. Entry Registry and Flag Cache

`core/entry_registry.c` stores the authoritative list under
`g_entries_lock`, but the read path never walks that list for per-pid flag
questions.  Instead:

- `g_pid_states[]` mirrors aggregated flags per pid.
- Writers update it under the existing spinlock and bump a sequence counter.
- Readers use a seqlock (`g_state_seq`) without taking the lock; a writer in
  progress (odd sequence) makes readers retry until a stable snapshot is
  seen.
- A 64-entry linear scan costs less than one seq-file line and needs no
  second cache, so there is no cache-invalidation race on add/remove.

Aggregation is OR-based: two libraries injected into the same pid contribute
the union of their flags.  Removing one entry rebuilds the pid's state from
the remaining entries.

Global surfaces such as `/proc/kpageflags` have no owning pid.  They use
`sg_entry_any_has_flags()` through `sg_gate_global()`: the surface is armed
when at least one live injection requests that vector.  The reader is then
recorded as a probe.  This preserves the original intent (observe, do not
corrupt page metadata) without pretending a per-pid decision exists.

## 3. Surface Descriptor Registry

`core/proc_single.c` no longer keeps a `[kind][N]` function table.  It keeps
`SG_MAX_SURFACES` descriptors:

```c
struct sg_surface_slot {
    enum sg_single_kind kind;
    uint64_t flag;              /* 0 = legacy "any tracked pid" */
    const char *name;           /* debugfs label */
    sg_single_filter_fn fn;
    atomic64_t hits;
    u8 layer;                   /* 0 = always active, else 1..6 */
    bool used;
};
```

Registration APIs:

| API | Use |
|-----|-----|
| `sg_proc_single_register_layer(kind, flag, name, layer, fn)` | Preferred. Names the vector, the layer toggle, and the report label. |
| `sg_proc_single_register_flags(kind, flag, name, fn)` | Layer 6 shorthand. |
| `sg_proc_single_register(kind, fn)` | Legacy: any tracked pid, always active. |

`sg_surface_applies()` checks the descriptor's layer first, then the target
pid's aggregated flags.  This is why the Layer 4 UID filter and the Layer 5
ptrace filter can both protect `/proc/<pid>/status` with `HK_FLAG_STATUS`
without being disabled when Layer 6 is toggled off.

Each applied filter increments its own `hits` counter.  `sg_single_show()`
records one probe per read, not one per filter, so two filters on the same
file do not double-count the reader.

## 4. Hook Engine

`core/hook_engine.c` stores descriptors in a fixed array and mutates it under
a mutex.  The important invariant is address stability: `register_kprobe()`
links the kprobe's own list node, so it must be called on the array element
that is later passed to `unregister_kprobe()`.  Registering a stack copy and
copying it into the table leaves the global kprobe list pointing at dead
stack memory; the previous implementation did exactly that.

Lifecycle rules:

- Reinstalling a name uninstalls the old descriptor first.
- `orig_val` is captured for every function-pointer and syscall hook, even
  when the caller does not ask for it.
- A failed registration never enters the table.
- The table is never compacted: an empty `name[0]` marks a free slot and
  addresses are reused, which keeps embedded `struct kprobe`s stable for
  `register_kprobe()`/`unregister_kprobe()`.  No `memmove`, ever.
- `SG_MAX_HOOKS` is 256; hook names are copied into a fixed
  `SG_HOOK_NAME_MAX` buffer and must be unique per owner.  Two modules on the
  same symbol use distinct names, not distinct probes on one name.
- Pointer restore uses `sg_patch_ptr()`: it makes the target page writable
  via `apply_to_page_range()`, stores the pointer, restores the original
  PTE, and flushes the TLB.  It needs page-granular read-only mappings and
  process context; it never runs inside a probe handler.
- `sg_hook_verify_all()` re-patches drifted function-pointer and syscall
  slots; kprobes are owned by the kernel and are not re-registered.

## 5. Forensic Accounting

`sg_forensic_note()` and `sg_forensic_log()` are deliberately separate:

- `note()` increments the per-pid probe counter.  It never allocates and does
  not depend on logging.
- `log()` writes a ring record, but only when verbose logging is on or the pid
  has crossed the AC threshold.

This removes the old circular condition where a pid could only be classified
as an adversary after it was already classified as one.

## 6. Runtime Controls

Module parameters are declared with `module_param_named`, so the names in the
source match the names in `insmod`.  Runtime writes through
`/proc/singularity/control` update the same variables:

| Command | Effect |
|---------|--------|
| `ac_threshold <n>` | Probe count that classifies a pid, clamped 1..65536. |
| `verbose_logging <0\|1>` | Forces ring records for every logged event. |
| `watchdog_interval <ms>` | Hook verification period, clamped 50..60000. |
| `disable_layer <1-6>` | Stops new layer notifications and gates the layer's surfaces. |
| `enable_layer <1-6>` | Re-arms the layer immediately. |
| `forensic_clear` | Clears the ring and all probe counters. |

Layer 6 is the only layer whose existing file hooks consult the runtime
toggle on every read.  Other layers skip future `on_inject` notifications
when disabled; already-installed syscall/kprobe hooks remain in place.

## 7. Utilization Reporting

Two views expose the same state:

- `/proc/singularity/surfaces`
- `/sys/kernel/debug/singularity/surfaces`

Columns: surface name, kind, flag, layer, hit count, and whether the slot is
flag-gated or global.  `/proc/singularity/status` reports registered filters
and distinct covered flags.  A filter that never appears in `surfaces` is not
registered; a filter with zero hits after a known probe is not being reached.

## 8. Flag Map

| Bit | Flag | Surface family |
|-----|------|----------------|
| 0 | `HK_FLAG_MAPS` | `/proc/pid/maps` |
| 1 | `HK_FLAG_SMAPS` | `/proc/pid/smaps` |
| 2 | `HK_FLAG_MEM` | `/proc/pid/mem` |
| 3 | `HK_FLAG_VM_READV` | `process_vm_readv` |
| 4 | `HK_FLAG_GETDENTS` | directory enumeration |
| 5 | `HK_FLAG_FD` | `/proc/pid/fd`, fd symlinks |
| 6 | `HK_FLAG_PAGEMAP` | `/proc/pid/pagemap` |
| 7 | `HK_FLAG_MINCORE` | `mincore` |
| 8 | `HK_FLAG_AUXV` | `/proc/pid/auxv` |
| 9 | `HK_FLAG_STATM` | `/proc/pid/statm` |
| 10 | `HK_FLAG_CGROUP` | `/proc/pid/cgroup` |
| 11 | `HK_FLAG_NS` | `/proc/pid/ns` |
| 12 | `HK_FLAG_ENVIRON` | `/proc/pid/environ` |
| 13 | `HK_FLAG_CMDLINE` | `/proc/pid/cmdline` |
| 14 | `HK_FLAG_STAT` | `/proc/pid/stat` |
| 15 | `HK_FLAG_WCHAN` | `/proc/pid/wchan` |
| 16 | `HK_FLAG_OOM_SCORE` | `/proc/pid/oom_score` |
| 17 | `HK_FLAG_OOM_ADJ` | `/proc/pid/oom_score_adj` |
| 18 | `HK_FLAG_LIMITS` | `/proc/pid/limits` |
| 19 | `HK_FLAG_IO` | `/proc/pid/io` |
| 20 | `HK_FLAG_FSTAB` | fstab filtering |
| 21 | `HK_FLAG_SMAPS_ROLLUP` | `/proc/pid/smaps_rollup` |
| 22 | `HK_FLAG_KPAGEFLAGS` | `/proc/kpageflags` (global) |
| 23 | `HK_FLAG_KPAGECOUNT` | `/proc/kpagecount` (global) |
| 24 | `HK_FLAG_NUMA_MAPS` | `/proc/pid/numa_maps` |
| 25 | `HK_FLAG_FDINFO` | `/proc/pid/fdinfo` |
| 26 | `HK_FLAG_MOUNTINFO` | `/proc/pid/mountinfo` |
| 27 | `HK_FLAG_MOUNTS` | `/proc/pid/mounts` |
| 28 | `HK_FLAG_CWD` | `/proc/pid/cwd` |
| 29 | `HK_FLAG_ROOT` | `/proc/pid/root` |
| 30 | `HK_FLAG_SESSIONID` | `/proc/pid/sessionid` |
| 31 | `HK_FLAG_LOGINUID` | `/proc/pid/loginuid` |
| 32 | `HK_FLAG_COMM` | `/proc/pid/comm` |
| 33 | `HK_FLAG_COREDUMP_FILTER` | `/proc/pid/coredump_filter` |
| 34 | `HK_FLAG_PERSONALITY` | `/proc/pid/personality` |
| 35 | `HK_FLAG_SCHED` | `/proc/pid/sched` |
| 36 | `HK_FLAG_CPUSET` | `/proc/pid/cpuset` |
| 37 | `HK_FLAG_ATTR` | `/proc/pid/attr` |
| 38 | `HK_FLAG_TASK` | `/proc/pid/task` |
| 39 | `HK_FLAG_EXE` | `/proc/pid/exe` |
| 40 | `HK_FLAG_STATUS` | `/proc/pid/status` (L4 UID + L5 ptrace) |
| 41 | `HK_FLAG_SYSCALL` | `/proc/pid/syscall` |
| 42 | `HK_FLAG_TIMERSLACK` | `/proc/pid/timerslack_ns` |

`HK_FLAG_ALL` is `(1ULL << 43) - 1`.

## 9. Adding a Surface

1. Choose the file type:
   - `file_operations`/`proc_ops` slot: hook the slot and call
     `sg_gate_proc_file(file, HK_FLAG_X)`.
   - `single_open`: add a kind to `enum sg_single_kind`, detect it in
     `sg_single_kind_of()`, register with
     `sg_proc_single_register_layer()`.
   - Global file: call `sg_gate_global(current->tgid, HK_FLAG_X)`.
2. Add the flag to `singularity_api.h` and extend `HK_FLAG_ALL`.
3. Make the filter mutate only the buffer it was handed; never re-read the
   file or allocate a second copy.
4. Register a label; without one `surfaces` shows `unnamed`.
5. Verify with `cat /proc/singularity/surfaces` that the slot appears and its
   hit count moves on a test read.
6. Add the object to `singularity-y` in `Makefile` and, for lazy Layer 6
   filters, wire install/uninstall into `layer6_so/maps_filter.c`.

## 10. Known Limits

- `/proc/kpageflags` and `/proc/kpagecount` cannot be filtered per target pid;
  the flag arms observation for the whole system while any injection requests
  it.  The files are never mutated.
- Global `/proc/net/*` filtering is a Layer 6-wide behaviour rather than a
  per-pid flag; it is armed only while at least one entry exists and is
  bypassed when Layer 6 is disabled.
- The repository does not vendor a kernel tree.  A compile test requires a
  matching `KDIR`; static review replaced the previous `module_param` name
  mismatch, the `proc_ops.proc_show` field error, the stack-copy kprobe
  lifetime bug, a hook-table `memmove` that moved live `struct kprobe`s, a
  seqlock retry that accepted an in-progress write, a `single_open` side
  table that silently blanked a file when full, a duplicate-hook-name
  collision across layers, and `/proc` readdir hooking that patched a local
  pointer variable instead of the real `file_operations` slot.
- Global netfilter filtering (ports 1337/31337) is compiled only with
  `CONFIG_NETFILTER`; header parsing is `skb_header_pointer()`-safe.
- `proc_pid_status` kprobe `TracerPid`/`PtraceScope` masking and `status`
  filters share `HK_FLAG_STATUS`; self-reads are filtered but do not feed
  the anti-cheat classifier.
- `/proc/<pid>/fd/<n>` readlink hiding is probe-only on `proc_fd_link`; the
  fd directory listing filter is the one that hides entries.
- Static `proc_*` symbols (e.g. `proc_root_operations`, `proc_task_operations`,
  `tcp6_seq_ops`, `task_lookup_fd_rcu`, `proc_fd_link`) require
  `CONFIG_KALLSYMS_ALL`; a miss disables that vector, not the module.
- `apply_to_page_range()` patching assumes page-granular read-only mappings
  (`CONFIG_RODATA_FULL_DEFAULT_ENABLED` / strict kernel RWX at page
  granularity) and is not safe on huge-page kernel mappings.
