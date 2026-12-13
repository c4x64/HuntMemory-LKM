// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/signal.h>
#include <linux/ptrace.h>
#include <linux/uaccess.h>
#include <uapi/asm/unistd.h>
#include <uapi/linux/prctl.h>
#include "singularity_core.h"

static sg_syscall_fn_t orig_ptrace;
static sg_syscall_fn_t orig_prctl;
static sg_syscall_fn_t orig_kill;
static sg_syscall_fn_t orig_tgkill;

static int ptrace_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	long request = PT_REGS_ARG0(regs);
	pid_t pid = PT_REGS_ARG1(regs);

	if (sg_entry_find_pid_any(pid) &&
	    (request == PTRACE_ATTACH || request == PTRACE_SEIZE ||
	     request == PTRACE_TRACEME || request == PTRACE_SYSCALL)) {
		sg_forensic_log(current->pid, "ptrace", "attach_blocked", (int)request);
		return 1;
	}
	return 0;
}

static asmlinkage long hooked_ptrace(const struct pt_regs *regs)
{
	long request = PT_REGS_ARG0(regs);
	pid_t pid = PT_REGS_ARG1(regs);

	if (sg_entry_find_pid_any(pid) &&
	    (request == PTRACE_ATTACH || request == PTRACE_SEIZE ||
	     request == PTRACE_TRACEME || request == PTRACE_SYSCALL)) {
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
	}

	return orig_prctl ? orig_prctl(regs) : -ENOSYS;
}

static asmlinkage long hooked_kill(const struct pt_regs *regs)
{
	pid_t pid = PT_REGS_ARG0(regs);
	int sig = PT_REGS_ARG1(regs);

	if (sg_entry_find_pid_any(pid) && sig == SIGKILL) {
		sg_forensic_log(current->pid, "kill", "sigkill_to_protected", sig);
	}

	return orig_kill ? orig_kill(regs) : -ENOSYS;
}

static asmlinkage long hooked_tgkill(const struct pt_regs *regs)
{
	pid_t tgid = PT_REGS_ARG0(regs);
	pid_t tid = PT_REGS_ARG1(regs);
	int sig = PT_REGS_ARG2(regs);

	if (sg_entry_find_pid_any(tgid) && sig == SIGKILL) {
		sg_forensic_log(current->pid, "tgkill", "sigkill_to_protected", sig);
	}

	return orig_tgkill ? orig_tgkill(regs) : -ENOSYS;
}

static int signal_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	pid_t pid = PT_REGS_ARG0(regs);
	int sig = PT_REGS_ARG1(regs);

	if (sg_entry_find_pid_any(pid) && (sig == SIGKILL || sig == SIGSTOP)) {
		sg_forensic_log(current->pid, "signal", "blocked_signal", sig);
		return 1;
	}
	return 0;
}

static struct kprobe signal_kp = {
	.symbol_name = "send_signal",
	.pre_handler = signal_pre_handler,
};

int l5_antidebug_init(void)
{
	if (g_syms.sys_call_table) {
#ifdef __NR_ptrace
		sg_install_hook("l5_ptrace_antidbg", SG_HOOK_SYSCALL,
				(void *)(long)__NR_ptrace, hooked_ptrace,
				(void **)&orig_ptrace);
#endif
#ifdef __NR_prctl
		sg_install_hook("l5_prctl_antidbg", SG_HOOK_SYSCALL,
				(void *)(long)__NR_prctl, hooked_prctl,
				(void **)&orig_prctl);
#endif
#ifdef __NR_kill
		sg_install_hook("l5_kill_antidbg", SG_HOOK_SYSCALL,
				(void *)(long)__NR_kill, hooked_kill,
				(void **)&orig_kill);
#endif
#ifdef __NR_tgkill
		sg_install_hook("l5_tgkill_antidbg", SG_HOOK_SYSCALL,
				(void *)(long)__NR_tgkill, hooked_tgkill,
				(void **)&orig_tgkill);
#endif
	}

	sg_install_hook("l5_signal_antidbg", SG_HOOK_KPROBE,
			"send_signal", signal_pre_handler, NULL);

	return 0;
}

void l5_antidebug_exit(void)
{
	sg_uninstall_hook("l5_signal_antidbg");
	sg_uninstall_hook("l5_tgkill_antidbg");
	sg_uninstall_hook("l5_kill_antidbg");
	sg_uninstall_hook("l5_prctl_antidbg");
	sg_uninstall_hook("l5_ptrace_antidbg");
}