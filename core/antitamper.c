// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <uapi/asm/unistd.h>
#include "singularity_core.h"

static sg_syscall_fn_t orig_delete_module;
static sg_syscall_fn_t orig_finit_module;
static sg_syscall_fn_t orig_init_module;

static asmlinkage long hooked_delete_module(const struct pt_regs *regs)
{
	const char __user *name_user = (const char __user *)PT_REGS_ARG0(regs);
	int flags = (int)PT_REGS_ARG1(regs);
	char name[64];

	if (name_user && strncpy_from_user(name, name_user, sizeof(name)) > 0) {
		if (strcmp(name, "singularity") == 0) {
			sg_forensic_log(current->pid, "antitamper", "delete_module_blocked", -EPERM);
			return -EPERM;
		}
	}

	return orig_delete_module ? orig_delete_module(regs) : -ENOSYS;
}

static asmlinkage long hooked_finit_module(const struct pt_regs *regs)
{
	int fd = (int)PT_REGS_ARG0(regs);
	const char __user *uargs = (const char __user *)PT_REGS_ARG1(regs);
	int flags = (int)PT_REGS_ARG2(regs);

	sg_forensic_log(current->pid, "antitamper", "finit_module_probed", fd);
	return orig_finit_module ? orig_finit_module(regs) : -ENOSYS;
}

static asmlinkage long hooked_init_module(const struct pt_regs *regs)
{
	void __user *umod = (void __user *)PT_REGS_ARG0(regs);
	unsigned long len = (unsigned long)PT_REGS_ARG1(regs);
	const char __user *uargs = (const char __user *)PT_REGS_ARG2(regs);

	sg_forensic_log(current->pid, "antitamper", "init_module_probed", (int)len);
	return orig_init_module ? orig_init_module(regs) : -ENOSYS;
}

static int kprobe_module_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "antitamper", "module_kprobe_probed", 0);
	}
	return 0;
}

static struct kprobe module_kp = {
	.symbol_name = "load_module",
	.pre_handler = kprobe_module_pre_handler,
};

static int security_module_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "antitamper", "security_module_probed", 0);
	}
	return 0;
}

static struct kprobe security_module_kp = {
	.symbol_name = "security_kernel_module_request",
	.pre_handler = security_module_pre_handler,
};

int sg_antitamper_init(void)
{
	if (g_syms.sys_call_table) {
#ifdef __NR_delete_module
		sg_install_hook("antitamper_delete", SG_HOOK_SYSCALL,
				(void *)(long)__NR_delete_module,
				hooked_delete_module, (void **)&orig_delete_module);
#endif
#ifdef __NR_finit_module
		sg_install_hook("antitamper_finit", SG_HOOK_SYSCALL,
				(void *)(long)__NR_finit_module,
				hooked_finit_module, (void **)&orig_finit_module);
#endif
#ifdef __NR_init_module
		sg_install_hook("antitamper_init", SG_HOOK_SYSCALL,
				(void *)(long)__NR_init_module,
				hooked_init_module, (void **)&orig_init_module);
#endif
	}

	sg_install_hook("antitamper_load", SG_HOOK_KPROBE,
			"load_module", kprobe_module_pre_handler, NULL);
	sg_install_hook("antitamper_security", SG_HOOK_KPROBE,
			"security_kernel_module_request", security_module_pre_handler, NULL);

	return 0;
}

void sg_antitamper_exit(void)
{
	sg_uninstall_hook("antitamper_security");
	sg_uninstall_hook("antitamper_load");
	sg_uninstall_hook("antitamper_init");
	sg_uninstall_hook("antitamper_finit");
	sg_uninstall_hook("antitamper_delete");
}