/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _SINGULARITY_CORE_H
#define _SINGULARITY_CORE_H

#include <linux/types.h>
#include <linux/version.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/atomic.h>
#include <linux/seq_file.h>
#include <linux/fs.h>
#include <linux/kprobes.h>
#include <asm/ptrace.h>
#include <linux/cred.h>
#include <linux/sched.h>

#include "compat_6_6.h"
#include "singularity_api.h"

struct task_struct;
struct proc_ops;

#define SG_LOG_TAG     "singularity"
#define SG_MAX_ENTRIES 64
#define SG_MAX_HOOKS   256
#define SG_IOV_MAX     1024
#define SG_MAX_SURFACES 96

/*
 * Root (0), system (1000) and shell (2000) are trusted viewers and must always
 * see the real kernel state.  Hiding proc entries, mounts or socket lines from
 * them breaks root managers, crash_dump, init and tooling; only app uids are
 * untrusted callers.
 */
static inline bool sg_untrusted_caller(void)
{
	return current_uid().val >= 10000;
}

/*
 * sys_call_table calling convention.
 *
 * This tree is 4.14: arch/arm64/kernel/entry.S dispatches with
 *
 *     ldr x16, [stbl, xscno, lsl #3]
 *     blr x16
 *
 * leaving x0..x6 as the syscall arguments.  CONFIG_ARCH_HAS_SYSCALL_WRAPPER
 * (4.17+) is what changes this to a pt_regs pointer in x0; a hook written for
 * that ABI reads x0 as an address and faults on the first call.  Hooks here
 * therefore take the raw argument registers, in order.
 */
#if defined(CONFIG_ARM64) && (LINUX_VERSION_CODE >= KERNEL_VERSION(4, 17, 0))
#error "sys_call_table hooks assume the pre-4.17 raw-argument ABI"
#endif

typedef asmlinkage long (*sg_syscall_fn_t)(unsigned long, unsigned long,
					   unsigned long, unsigned long,
					   unsigned long, unsigned long);

/* ============================================================================
 * Symbol Resolver
 * ========================================================================= */

struct sg_symbol_table {
	void *kallsyms_lookup;

	/* VMA / memory surfaces */
	struct seq_operations *maps_ops;	/* proc_pid_maps_op */
	struct seq_operations *smaps_ops;	/* proc_pid_smaps_op */
	struct file_operations *mem_fops;	/* proc_mem_operations */
	struct file_operations *pagemap_fops;	/* proc_pagemap_operations */
	struct file_operations *auxv_fops;	/* proc_auxv_operations */
	struct file_operations *numa_maps_fops;	/* proc_pid_numa_maps_operations */
	struct seq_operations *numa_maps_ops;	/* proc_pid_numa_maps_op */
	struct proc_ops *kpageflags_proc_ops;	/* kpageflags_proc_ops */
	struct proc_ops *kpagecount_proc_ops;	/* kpagecount_proc_ops */

	/* Per-pid text surfaces */
	struct file_operations *environ_fops;	/* proc_environ_operations */
	struct file_operations *cmdline_fops;	/* proc_pid_cmdline_ops */
	struct file_operations *sessionid_fops;
	struct file_operations *loginuid_fops;
	struct file_operations *coredump_filter_fops;
	struct file_operations *oom_adj_fops;
	struct file_operations *oom_score_adj_fops;
	struct file_operations *attr_fops;	/* proc_pid_attr_operations */

	/* Directory / link surfaces */
	struct file_operations *root_fops;	/* proc_root_operations */
	struct file_operations *fd_dir_fops;	/* proc_fd_operations */
	struct file_operations *fdinfo_dir_fops;/* proc_fdinfo_operations */
	struct file_operations *task_fops;	/* proc_task_operations */
	struct file_operations *ns_fops;	/* proc_ns_dir_operations */
	struct file_operations *fstab_fops;

	/* Non-exported helper resolved through kallsyms. */
	struct file *(*task_lookup_fd_rcu_fn)(struct task_struct *task,
					      unsigned int fd);

	/* Mount surfaces */
	struct file_operations *mounts_fops;	/* proc_mounts_operations */
	struct file_operations *mountinfo_fops;	/* proc_mountinfo_operations */
	struct seq_operations *mounts_ops;	/* mounts_op */
	struct seq_operations *mountinfo_ops;	/* mountinfo_op */

	/* Kernel / audit surfaces */
	struct seq_operations *modules_ops;	/* modules_op */
	struct seq_operations *cpuinfo_ops;	/* cpuinfo_op */
	struct seq_operations *unix_seq_ops;	/* unix_seq_ops */
	struct seq_operations *tcp4_seq_ops;	/* tcp4_seq_ops */
	struct seq_operations *udp_seq_ops;	/* udp_seq_ops */

	/* SELinux selinuxfs */
	struct file_operations *selinux_enforce_fops;	/* sel_enforce_ops */
	struct file_operations *selinux_checkreqprot_fops; /* sel_checkreqprot_ops */

	void **sys_call_table;
	void *tgid_base_stuff;
	void *do_exit_fn;
	void *audit_log_start_fn;
	void *do_syslog_fn;
	void *security_compute_av_fn;
};

extern struct sg_symbol_table g_syms;

int sg_symbol_resolver_init(void);
void *sg_ksym(const char *name);

/* ============================================================================
 * WP Bypass
 * ========================================================================= */

int sg_patch_ptr(void **slot, void *val);
void sg_patch_window_free(void);
bool sg_kaddr_is_text(unsigned long addr);

/* ============================================================================
 * Hook Engine
 * ========================================================================= */

enum sg_hook_strategy {
	SG_HOOK_FNPTR = 0,
	SG_HOOK_SYSCALL,
	SG_HOOK_FTRACE,
	SG_HOOK_KPROBE,
};

#define SG_HOOK_NAME_MAX 40

struct sg_hook_desc {
	char name[SG_HOOK_NAME_MAX]; /* empty = free slot */
	enum sg_hook_strategy strategy;
	void *target;       /* void **slot for FNPTR, nr cast for SYSCALL, symbol for KPROBE */
	void *new_fn;
	void **orig_out;
	void *orig_val;     /* restored on uninstall even without orig_out */
	void *expected_val; /* stored for watchdog verification */
	bool installed;
	struct kprobe kp;   /* must stay at a stable address */
	kprobe_pre_handler_t user_pre;	/* called by the trampoline */
};

int sg_install_hook(const char *name, enum sg_hook_strategy strategy,
		    void *target, void *new_fn, void **orig_out);
void sg_uninstall_hook(const char *name);
void sg_uninstall_all_hooks(void);
void sg_hook_verify_all(void);
int sg_hook_count(void);
void sg_hook_show(struct seq_file *m);

/* ============================================================================
 * Entry Registry
 * ========================================================================= */

struct sg_entry {
	pid_t pid;
	char so_path[SG_PATH_MAX];
	unsigned long inode;
	unsigned long base;
	unsigned long size;
	uint64_t flags;
	uint32_t layer_state;
	struct list_head list;
};

extern struct list_head g_entries;
extern spinlock_t g_entries_lock;

void sg_entry_registry_init(void);
void sg_entry_registry_cleanup(void);
int sg_entry_add(pid_t pid, const char *so_path, uint64_t flags,
		 struct sg_entry **out_entry);
int sg_entry_remove(pid_t pid, const char *so_path);
bool sg_entry_find_pid_any(pid_t pid);
bool sg_entry_pid_has_flags(pid_t pid, uint64_t flags);
bool sg_entry_any_has_flags(uint64_t flags);
uint64_t sg_entry_pid_flags(pid_t pid);
int sg_entry_count(void);
uint32_t sg_entry_checksum(void);
const char *sg_basename(const char *path);
void sg_entry_refresh_va(struct sg_entry *e);
void sg_entry_show(struct seq_file *m);

/* ============================================================================
 * Forensic & Watchdog
 * ========================================================================= */

void sg_forensic_init(void);
void sg_forensic_exit(void);
void sg_forensic_reset(void);
void sg_forensic_note(pid_t pid);
void sg_forensic_log(pid_t pid, const char *surface, const char *detail, int result);
int sg_forensic_dump(struct sg_forensic_dump_req *req);
bool sg_forensic_is_ac_pid(pid_t pid);
uint32_t sg_forensic_count(void);
void sg_forensic_show(struct seq_file *m);

int sg_watchdog_init(void);
void sg_watchdog_exit(void);
bool sg_watchdog_is_running(void);

/* ============================================================================
 * Debugfs Interface
 * ========================================================================= */
int sg_debugfs_init(void);
void sg_debugfs_exit(void);

/* ============================================================================
 * Module Parameters
 * ========================================================================= */
bool sg_is_layer_disabled(int layer);
bool sg_is_verbose_logging(void);
int sg_get_watchdog_interval(void);
int sg_get_ac_threshold(void);
void sg_module_params_init(void);
void sg_set_layer_disabled(int layer, bool disabled);
void sg_set_verbose_logging(bool enabled);
bool sg_allow_unload(void);
void sg_set_watchdog_interval(int ms);
void sg_set_ac_threshold(int threshold);

/* ============================================================================
 * Anti-Tamper
 * ========================================================================= */
int sg_antitamper_init(void);
void sg_antitamper_exit(void);

/* ============================================================================
 * Procfs Interface
 * ========================================================================= */
int sg_procfs_init(void);
void sg_procfs_exit(void);

/* ============================================================================
 * Seq-file Post-Processing
 *
 * single_open() allocates a private seq_operations for every open.  The
 * kretprobe below patches that private copy's ->show callback, so a filter
 * applies to exactly one file type and never to unrelated seq files.  The
 * original show callback is captured per file kind.
 * ========================================================================= */

enum sg_single_kind {
	SG_SINGLE_STATUS = 0,
	SG_SINGLE_STAT,
	SG_SINGLE_STATM,
	SG_SINGLE_LIMITS,
	SG_SINGLE_PERSONALITY,
	SG_SINGLE_SYSCALL,
	SG_SINGLE_CGROUP,
	SG_SINGLE_TIMERSLACK,
	SG_SINGLE_SCHED,
	SG_SINGLE_FDINFO,
	SG_SINGLE_VERSION,
	SG_SINGLE_OOM_SCORE,
	SG_SINGLE_CPUSET,
	SG_SINGLE_IO,
	SG_SINGLE_WCHAN,
	SG_SINGLE_COMM,
	SG_SINGLE_SMAPS_ROLLUP,
	SG_SINGLE_MAX,
};

typedef void (*sg_single_filter_fn)(struct seq_file *m);

int sg_proc_single_init(void);
void sg_proc_single_exit(void);
int sg_proc_single_register(enum sg_single_kind kind, sg_single_filter_fn fn);
int sg_proc_single_register_flags(enum sg_single_kind kind, uint64_t flag,
				  const char *name, sg_single_filter_fn fn);
int sg_proc_single_register_layer(enum sg_single_kind kind, uint64_t flag,
				  const char *name, int layer,
				  sg_single_filter_fn fn);
void sg_proc_single_unregister(enum sg_single_kind kind, sg_single_filter_fn fn);
void sg_proc_single_show(struct seq_file *m);
unsigned int sg_proc_single_registered(void);
unsigned int sg_proc_single_flags(void);

/* Thread-group id of the process that owns this open seq_file (0 if none). */
pid_t sg_single_pid(struct seq_file *m);
bool sg_single_pid_hidden(struct seq_file *m);

/* In-place seq_file buffer editing (see core/seq_util.c). */
bool sg_seq_has(struct seq_file *m, const char *needle);
void sg_seq_set(struct seq_file *m, const char *text);
void sg_seq_filter_records(struct seq_file *m, char sep,
			   bool (*match)(const char *rec, size_t len, void *arg),
			   void *arg);
bool sg_seq_replace(struct seq_file *m, const char *needle,
		    const char *replacement);

/* Rewrite a userspace read buffer in place (returns the new count). */
ssize_t sg_user_set(char __user *buf, size_t count, const char *text);

/* ============================================================================
 * Compact Surface Gate
 *
 * One yes/no decision for every guarded surface.  The gate is lock-free on
 * the read side: per-pid flag state lives outside g_entries_lock and a
 * one-entry cache absorbs the repeated lookups a single procfs read makes.
 * ========================================================================= */

bool sg_gate_entry(pid_t owner, pid_t caller, uint64_t flag);
bool sg_gate_proc_file(struct file *file, uint64_t flag);
bool sg_gate_seq(struct seq_file *m, uint64_t flag);

/*
 * Surfaces with no owning pid (e.g. /proc/kpageflags).  The flag still names
 * the vector; the decision becomes "is any live injection using it?".
 */
bool sg_gate_global(pid_t caller, uint64_t flag);

/* ============================================================================
 * Directory Entry Filtering
 *
 * /proc/pid/fd, /proc/pid/fdinfo and /proc/pid/task are directories whose
 * entries are emitted through a caller-supplied dir_context actor.  The
 * helper swaps in a filtering actor for the duration of the original
 * iterate_shared() call and restores it afterwards.
 * ========================================================================= */

typedef bool (*sg_dir_skip_fn)(struct file *file, const char *name,
			       int namelen, u64 ino);

int sg_dir_filtered_iterate(struct file *file, struct dir_context *ctx,
			    int (*orig_iterate)(struct file *,
						struct dir_context *),
			    sg_dir_skip_fn skip);

/* Parse /proc/<pid>/{fd,fdinfo,task} from the file's dentry path. */
pid_t sg_dir_pid_from_file(const struct file *file);

/* Normalize a dentry pid (possibly a thread id) to its thread-group id. */
pid_t sg_tgid_of_pid(pid_t pid);

/* pid of the /proc/<pid>/... file, normalized to the thread-group id. */
pid_t sg_pid_from_proc_file(struct file *file);

/* True when path belongs to a hidden .so entry registered for pid. */
bool sg_entry_path_hidden(pid_t pid, const char *path);

/* ============================================================================
 * Layer Orchestrator & Layer Lifecycle Hooks
 * ========================================================================= */

int sg_orchestrator_init(void);
void sg_orchestrator_exit(void);
int sg_orchestrator_inject(pid_t pid, const char *so_path, uint64_t flags);
int sg_orchestrator_exit_entry(pid_t pid, const char *so_path);

/* Layer 1 — CPU / Arch */
int l1_cpu_init(void);
void l1_cpu_exit(void);
void l1_cpu_on_inject(struct sg_entry *e);
void l1_cpu_on_exit(struct sg_entry *e);

/* Layer 2 — Hardware Attestation */
int l2_attestation_init(void);
void l2_attestation_exit(void);
void l2_attestation_on_inject(struct sg_entry *e);
void l2_attestation_on_exit(struct sg_entry *e);

/* Layer 3 — Kernel Modification Hiding */
int l3_kernel_init(void);
void l3_kernel_exit(void);
void l3_kernel_on_inject(struct sg_entry *e);
void l3_kernel_on_exit(struct sg_entry *e);

/* Layer 4 — Root Hiding */
int l4_root_init(void);
void l4_root_exit(void);
void l4_root_on_inject(struct sg_entry *e);
void l4_root_on_exit(struct sg_entry *e);

/* Layer 5 — Injection Hiding */
int l5_injection_init(void);
void l5_injection_exit(void);
void l5_injection_on_inject(struct sg_entry *e);
void l5_injection_on_exit(struct sg_entry *e);

/* Layer 6 — .SO Hiding */
int l6_so_init(void);
void l6_so_exit(void);
void l6_so_on_inject(struct sg_entry *e);
void l6_so_on_exit(struct sg_entry *e);
int l6_syscall_install(void);
void l6_syscall_uninstall(void);
int l6_net_init(void);
void l6_net_exit(void);

#endif /* _SINGULARITY_CORE_H */
