// SPDX-License-Identifier: GPL-2.0
/*
 * Symbol resolver for the Singularity kernel module.
 *
 * Every name below was checked against a v6.6 source tree.  The procfs
 * "single_open" surfaces (status, stat, statm, limits, ...) are deliberately
 * absent: those files have no globally reachable file_operations, so they are
 * intercepted through the single_open() kretprobe in core/proc_single.c.
 *
 * A missing symbol is not fatal.  Each layer checks its own pointers before
 * installing a hook, so a partial KALLSYMS build degrades that one vector
 * instead of failing the whole module.
 */

#include <linux/kernel.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/errno.h>
#include <linux/string.h>
#include "singularity_core.h"

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);

struct sg_symbol_table g_syms;

/* Symbols the module cannot operate without. */
static const char *const sg_required_syms[] = {
	"sys_call_table",
};

static int acquire_kallsyms(void)
{
#if SG_USE_KPROBE_KALLSYMS
	struct kprobe kp = {
		.symbol_name = "kallsyms_lookup_name",
	};
	int ret;

	ret = register_kprobe(&kp);
	if (ret < 0)
		return ret;

	g_syms.kallsyms_lookup = (void *)kp.addr;
	unregister_kprobe(&kp);
	return g_syms.kallsyms_lookup ? 0 : -ENOENT;
#else
	g_syms.kallsyms_lookup = (void *)kallsyms_lookup_name;
	return g_syms.kallsyms_lookup ? 0 : -ENOENT;
#endif
}

void *sg_ksym(const char *name)
{
	kallsyms_lookup_name_t fn = (kallsyms_lookup_name_t)g_syms.kallsyms_lookup;

	if (!fn || !name)
		return NULL;
	return (void *)fn(name);
}

/* Resolve a symbol, logging the miss once at probe level. */
static void *sg_resolve(const char *name)
{
	void *addr = sg_ksym(name);

	if (!addr)
		pr_debug(SG_LOG_TAG ": symbol not found: %s\n", name);
	return addr;
}

static void *sg_resolve_first(const char *const *names, int count)
{
	void *addr;
	int i;

	for (i = 0; i < count; i++) {
		addr = sg_resolve(names[i]);
		if (addr)
			return addr;
	}
	return NULL;
}

static void sg_report_missing(const char *name, void *addr)
{
	if (!addr)
		pr_warn(SG_LOG_TAG ": %s unavailable; dependent vector disabled\n",
			name);
}

int sg_symbol_resolver_init(void)
{
	int i;

	memset(&g_syms, 0, sizeof(g_syms));
	if (acquire_kallsyms() < 0) {
		pr_err(SG_LOG_TAG ": kallsyms acquisition failed\n");
		return -EINVAL;
	}

	/* --- VMA / memory surfaces --------------------------------------- */
	g_syms.maps_ops = sg_resolve("proc_pid_maps_op");
	g_syms.smaps_ops = sg_resolve("proc_pid_smaps_op");
	g_syms.mem_fops = sg_resolve("proc_mem_operations");
	g_syms.pagemap_fops = sg_resolve("proc_pagemap_operations");
	g_syms.auxv_fops = sg_resolve("proc_auxv_operations");
	g_syms.numa_maps_fops = sg_resolve("proc_pid_numa_maps_operations");
	g_syms.numa_maps_ops = sg_resolve("proc_pid_numa_maps_op");
	g_syms.kpageflags_proc_ops = sg_resolve("kpageflags_proc_ops");
	g_syms.kpagecount_proc_ops = sg_resolve("kpagecount_proc_ops");

	/* --- Per-pid text surfaces --------------------------------------- */
	g_syms.environ_fops = sg_resolve("proc_environ_operations");
	g_syms.cmdline_fops = sg_resolve("proc_pid_cmdline_ops");
	g_syms.sessionid_fops = sg_resolve("proc_sessionid_operations");
	g_syms.loginuid_fops = sg_resolve("proc_loginuid_operations");
	g_syms.coredump_filter_fops =
		sg_resolve("proc_coredump_filter_operations");
	g_syms.oom_adj_fops = sg_resolve("proc_oom_adj_operations");
	g_syms.oom_score_adj_fops = sg_resolve("proc_oom_score_adj_operations");
	g_syms.attr_fops = sg_resolve("proc_pid_attr_operations");

	/* --- Directory surfaces ------------------------------------------ */
	g_syms.root_fops = sg_resolve("proc_root_operations");
	g_syms.fd_dir_fops = sg_resolve("proc_fd_operations");
	g_syms.fdinfo_dir_fops = sg_resolve("proc_fdinfo_operations");
	g_syms.task_fops = sg_resolve("proc_task_operations");
	g_syms.ns_fops = sg_resolve("proc_ns_dir_operations");
	g_syms.fstab_fops = sg_resolve("proc_fstab_operations");
	g_syms.task_lookup_fd_rcu_fn =
		(struct file *(*)(struct task_struct *, unsigned int))
		sg_resolve("task_lookup_fd_rcu");

	/* --- Mount surfaces ---------------------------------------------- */
	g_syms.mounts_fops = sg_resolve("proc_mounts_operations");
	g_syms.mountinfo_fops = sg_resolve("proc_mountinfo_operations");
	g_syms.mounts_ops = sg_resolve("mounts_op");
	/* v6.6 has no separate mountinfo_op; mountinfo shares mounts_op. */
	g_syms.mountinfo_ops = NULL;

	/* --- Kernel / audit surfaces ------------------------------------- */
	g_syms.modules_ops = sg_resolve("modules_op");
	g_syms.cpuinfo_ops = sg_resolve("cpuinfo_op");
	g_syms.unix_seq_ops = sg_resolve("unix_seq_ops");
	g_syms.tcp4_seq_ops = sg_resolve("tcp4_seq_ops");
	g_syms.udp_seq_ops = sg_resolve("udp_seq_ops");

	/* --- SELinux selinuxfs ------------------------------------------- */
	g_syms.selinux_enforce_fops = sg_resolve("sel_enforce_ops");
	g_syms.selinux_checkreqprot_fops = sg_resolve("sel_checkreqprot_ops");

	/* --- Core kernel entry points ------------------------------------ */
	g_syms.sys_call_table = (void **)sg_resolve("sys_call_table");
	g_syms.tgid_base_stuff = sg_resolve("tgid_base_stuff");
	g_syms.do_exit_fn = sg_resolve("do_exit");
	g_syms.audit_log_start_fn = sg_resolve("audit_log_start");
	g_syms.do_syslog_fn = sg_resolve("do_syslog");
	g_syms.security_compute_av_fn = sg_resolve("security_compute_av");

	for (i = 0; i < ARRAY_SIZE(sg_required_syms); i++)
		sg_report_missing(sg_required_syms[i],
				  sg_ksym(sg_required_syms[i]));

	if (!g_syms.sys_call_table)
		return -ENOENT;

	pr_info(SG_LOG_TAG ": symbols resolved (maps=%d smaps=%d modules=%d "
		"fd=%d fdinfo=%d task=%d ns=%d)\n",
		!!g_syms.maps_ops, !!g_syms.smaps_ops, !!g_syms.modules_ops,
		!!g_syms.fd_dir_fops, !!g_syms.fdinfo_dir_fops,
		!!g_syms.task_fops, !!g_syms.ns_fops);
	return 0;
}
