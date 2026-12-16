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

	/*
	 * Only untrusted callers are stopped, and PTRACE_TRACEME is always
	 * allowed: it is the protected process asking its parent to trace it
	 * (debuggerd/crash_dump rely on the normal path).
	 */
	if (sg_untrusted_caller() && sg_entry_find_pid_any(pid) &&
	    (request == PTRACE_ATTACH || request == PTRACE_SEIZE ||
	     request == PTRACE_SYSCALL)) {
		sg_forensic_log(current->pid, "ptrace", "attach_blocked", (int)request);
		return 1;
	}
	return 0;
}

static asmlinkage long hooked_ptrace(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	long request = a0;
	/*
	 * PTRACE_TRACEME ignores the pid argument and attaches the caller to
	 * its parent, so the protected task is current, not a1.
	 */
	pid_t pid = (request == PTRACE_TRACEME) ? current->tgid : (pid_t)a1;

	if (sg_entry_find_pid_any(pid) &&
	    (request == PTRACE_ATTACH || request == PTRACE_SEIZE ||
	     request == PTRACE_TRACEME || request == PTRACE_SYSCALL)) {
		return -EPERM;
	}
	return orig_ptrace ? orig_ptrace(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_prctl(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	int option = a0;

	/*
	 * PR_SET_PTRACER and PR_SET_DUMPABLE used to return 0 without ever
	 * reaching the kernel.  The caller believes the state changed, the
	 * kernel never applied it, and debuggerd/crash_dump handshakes break.
	 * Only the read side is spoofed.
	 */
	if (sg_entry_find_pid_any(current->tgid) && option == PR_GET_DUMPABLE) {
		sg_forensic_log(current->pid, "prctl", "get_dumpable_spoofed", 0);
		return 1;
	}

	return orig_prctl ? orig_prctl(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_kill(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	pid_t pid = a0;
	int sig = a1;

	if (sg_entry_find_pid_any(pid) && sig == SIGKILL) {
		sg_forensic_log(current->pid, "kill", "sigkill_to_protected", sig);
	}

	return orig_kill ? orig_kill(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_tgkill(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	pid_t tgid = a0;
	int sig = a2;

	if (sg_entry_find_pid_any(tgid) && sig == SIGKILL) {
		sg_forensic_log(current->pid, "tgkill", "sigkill_to_protected", sig);
	}

	return orig_tgkill ? orig_tgkill(a0, a1, a2, a3, a4, a5) : -ENOSYS;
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