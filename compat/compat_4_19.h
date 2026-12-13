/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _COMPAT_4_19_H
#define _COMPAT_4_19_H

#include <linux/version.h>

/*
 * proc_ops arrived in v5.6.  Older trees pass a file_operations to
 * proc_create(), so map the field names and the type tag onto the legacy
 * layout.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 6, 0)
#define proc_ops      file_operations
#define proc_open     open
#define proc_read     read
#define proc_write    write
#define proc_lseek    llseek
#define proc_release  release
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 7, 0)
#define SG_USE_KPROBE_KALLSYMS 0
#else
#define SG_USE_KPROBE_KALLSYMS 1
#endif

/* arm64 HWCAP bits added after v4.14. */
#ifndef HWCAP_PACA
#define HWCAP_PACA		(1 << 30)
#endif
#ifndef HWCAP_PACG
#define HWCAP_PACG		(1UL << 31)
#endif
#ifndef HWCAP2_DCPODP
#define HWCAP2_DCPODP		(1 << 0)
#endif
#ifndef HWCAP2_SVE2
#define HWCAP2_SVE2		(1 << 1)
#endif
#ifndef HWCAP2_SVEAES
#define HWCAP2_SVEAES		(1 << 2)
#endif
#ifndef HWCAP2_SVEPMULL
#define HWCAP2_SVEPMULL		(1 << 3)
#endif
#ifndef HWCAP2_SVEBITPERM
#define HWCAP2_SVEBITPERM	(1 << 4)
#endif
#ifndef HWCAP2_SVESHA3
#define HWCAP2_SVESHA3		(1 << 5)
#endif
#ifndef HWCAP2_SVESM4
#define HWCAP2_SVESM4		(1 << 6)
#endif
#ifndef HWCAP2_SVE2P1
#define HWCAP2_SVE2P1		(1UL << 36)
#endif

#ifndef ARM_SMCCC_RET_NOT_SUPPORTED
#define ARM_SMCCC_RET_NOT_SUPPORTED	((unsigned long)-1)
#endif

#ifndef SYSLOG_ACTION_READ_ALL
#define SYSLOG_ACTION_READ_ALL		3
#endif

/*
 * kprobe post handlers returned void through 5.x and gained a return value
 * later.  One macro so each handler reads the same on every tree.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
#define SG_POST_HANDLER(_name) \
	static int _name(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
#define SG_POST_DONE	return 0
#else
#define SG_POST_HANDLER(_name) \
	static void _name(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
#define SG_POST_DONE	return
#endif

/* get_task_mm() is exported on 4.14 but not declared in any installed header. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
struct task_struct;
struct mm_struct;
extern struct mm_struct *get_task_mm(struct task_struct *task);
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#define sg_mmap_read_lock(mm)   down_read(&(mm)->mmap_sem)
#define sg_mmap_read_unlock(mm) up_read(&(mm)->mmap_sem)
#else
#define sg_mmap_read_lock(mm)   mmap_read_lock(mm)
#define sg_mmap_read_unlock(mm) mmap_read_unlock(mm)
#endif

#define SG_MAPS_OPS_PRIMARY   "proc_pid_maps_operations"
#define SG_MAPS_OPS_FALLBACK  "proc_map_operations"
#define SG_SMAPS_OPS_NAME     "proc_pid_smaps_operations"
#define SG_MOUNTS_OPS_NAME    "mounts_op"
#define SG_MOUNTINFO_OPS_NAME "mountinfo_op"
#define SG_MODULES_OPS_NAME   "modules_op"
#define SG_CPUINFO_OPS_NAME   "cpuinfo_op"
#define SG_FD_OPS_NAME        "proc_fd_seq_operations"
#define SG_FDINFO_OPS_NAME    "proc_fdinfo_seq_operations"
#define SG_UNIX_SEQ_OPS       "unix_seq_ops"
#define SG_STATM_FOPS_NAME    "proc_pid_statm_operations"
#define SG_CGROUP_FOPS_NAME   "proc_cgroup_operations"
#define SG_NS_FOPS_NAME       "proc_ns_operations"
#define SG_ENVIRON_FOPS_NAME  "proc_environ_operations"
#define SG_CMDLINE_FOPS_NAME  "proc_pid_cmdline_operations"
#define SG_STAT_FOPS_NAME     "proc_pid_stat_operations"
#define SG_WCHAN_FOPS_NAME    "proc_pid_wchan_operations"
#define SG_OOM_SCORE_FOPS_NAME "proc_oom_score_operations"
#define SG_OOM_SCORE_ADJ_FOPS_NAME "proc_oom_score_adj_operations"
#define SG_LIMITS_FOPS_NAME   "proc_limits_operations"
#define SG_IO_FOPS_NAME       "proc_io_operations"
#define SG_FSTAB_FOPS_NAME    "proc_fstab_operations"
#define SG_SMAPS_ROLLUP_FOPS_NAME "proc_smaps_rollup_operations"
#define SG_KPAGEFLAGS_FOPS_NAME "proc_kpageflags_operations"
#define SG_KPAGECOUNT_FOPS_NAME "proc_kpagecount_operations"
#define SG_NUMA_MAPS_FOPS_NAME "proc_numa_maps_operations"
#define SG_VERSION_OPS_NAME   "proc_version_operations"
#define SG_MOUNTINFO_FOPS_NAME "proc_mountinfo_operations"
#define SG_CWD_FOPS_NAME      "proc_cwd_operations"
#define SG_ROOT_FOPS_NAME     "proc_root_operations"
#define SG_SESSIONID_FOPS_NAME "proc_sessionid_operations"
#define SG_LOGINUID_FOPS_NAME "proc_loginuid_operations"
#define SG_COMM_FOPS_NAME     "proc_comm_operations"
#define SG_COREDUMP_FILTER_FOPS_NAME "proc_coredump_filter_operations"
#define SG_OOM_ADJ_FOPS_NAME  "proc_oom_adj_operations"
#define SG_PERSONALITY_FOPS_NAME "proc_personality_operations"
#define SG_SCHED_FOPS_NAME    "proc_sched_operations"
#define SG_CPUSET_FOPS_NAME   "proc_cpuset_operations"

#define SG_NETFILTER_IPV4_H   <linux/netfilter_ipv4.h>
#define SG_NETFILTER_IPV6_H   <linux/netfilter_ipv6.h>

#endif /* _COMPAT_4_19_H */
