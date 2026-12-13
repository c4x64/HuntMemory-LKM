// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <uapi/asm/unistd.h>
#include <uapi/linux/prctl.h>
#include "singularity_core.h"

static sg_syscall_fn_t orig_ptrace;
static sg_syscall_fn_t orig_prctl;

static asmlinkage long hooked_ptrace(const struct pt_regs *regs)
{
	long request = PT_REGS_ARG0(regs);
	pid_t pid = PT_REGS_ARG1(regs);

	if (sg_entry_find_pid_any(pid) &&
	    (request == PTRACE_ATTACH || request == PTRACE_SEIZE ||
	     request == PTRACE_TRACEME || request == PTRACE_SYSCALL ||
	     request == PTRACE_PEEKTEXT || request == PTRACE_PEEKDATA ||
	     request == PTRACE_POKETEXT || request == PTRACE_POKEDATA)) {
		sg_forensic_log(current->pid, "ptrace", "blocked_request", (int)request);
		return -EPERM;
	}

	return orig_ptrace ? orig_ptrace(regs) : -ENOSYS;
}

static asmlinkage long hooked_prctl(const struct pt_regs *regs)
{
	int option = PT_REGS_ARG0(regs);
	unsigned long arg2 = PT_REGS_ARG1(regs);

	if (sg_entry_find_pid_any(current->tgid)) {
		if (option == PR_SET_PTRACER) {
			sg_forensic_log(current->pid, "prctl", "set_ptracer_blocked", (int)arg2);
			return 0;
		}
		if (option == PR_GET_DUMPABLE) {
			sg_forensic_log(current->pid, "prctl", "get_dumpable_spoofed", 0);
			return 1;
		}
		if (option == PR_SET_DUMPABLE) {
			sg_forensic_log(current->pid, "prctl", "set_dumpable_blocked", (int)arg2);
			return 0;
		}
	}

	return orig_prctl ? orig_prctl(regs) : -ENOSYS;
}

static int ptrace_access_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	struct task_struct *target = (struct task_struct *)PT_REGS_ARG0(regs);
	unsigned int mode = PT_REGS_ARG1(regs);

	if (sg_entry_find_pid_any(target->pid) && (mode & PTRACE_MODE_READ)) {
		sg_forensic_log(current->pid, "ptrace_access", "read_blocked", target->pid);
		return 1;
	}
	return 0;
}

static int ptrace_may_access_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	struct task_struct *target = (struct task_struct *)PT_REGS_ARG0(regs);
	unsigned int mode = PT_REGS_ARG1(regs);

	if (sg_entry_find_pid_any(target->pid) && (mode & PTRACE_MODE_READ)) {
		sg_forensic_log(current->pid, "ptrace_may_access", "blocked", target->pid);
		return 1;
	}
	return 0;
}

static struct kprobe ptrace_access_kp = {
	.symbol_name = "ptrace_access_vm",
	.pre_handler = ptrace_access_pre_handler,
};

static struct kprobe ptrace_may_access_kp = {
	.symbol_name = "ptrace_may_access",
	.pre_handler = ptrace_may_access_pre_handler,
};

int l3_ptrace_filter_init(void)
{
	if (g_syms.sys_call_table) {
#ifdef __NR_ptrace
		sg_install_hook("l3_ptrace", SG_HOOK_SYSCALL,
				(void *)(long)__NR_ptrace, hooked_ptrace,
				(void **)&orig_ptrace);
#endif
#ifdef __NR_prctl
		sg_install_hook("l3_prctl", SG_HOOK_SYSCALL,
				(void *)(long)__NR_prctl, hooked_prctl,
				(void **)&orig_prctl);
#endif
		sg_install_hook("l3_ptrace_access", SG_HOOK_KPROBE,
				"ptrace_access_vm", ptrace_access_pre_handler, NULL);
		sg_install_hook("l3_ptrace_may_access", SG_HOOK_KPROBE,
				"ptrace_may_access", ptrace_may_access_pre_handler, NULL);
	}
	return 0;
}

void l3_ptrace_filter_exit(void)
{
	sg_uninstall_hook("l3_ptrace_may_access");
	sg_uninstall_hook("l3_ptrace_access");
	sg_uninstall_hook("l3_prctl");
	sg_uninstall_hook("l3_ptrace");
}