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

static asmlinkage long hooked_delete_module(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	const char __user *name_user = (const char __user *)a0;
	char name[64];

	if (name_user && strncpy_from_user(name, name_user, sizeof(name) - 1) > 0) {
		/* strncpy_from_user() does not terminate on truncation. */
		name[sizeof(name) - 1] = '\0';
		if (strcmp(name, "singularity") == 0 && !sg_allow_unload()) {
			sg_forensic_log(current->pid, "antitamper", "delete_module_blocked", -EPERM);
			return -EPERM;
		}
	}

	return orig_delete_module ? orig_delete_module(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_finit_module(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	int fd = (int)a0;
	const char __user *uargs = (const char __user *)a1;

	sg_forensic_log(current->pid, "antitamper", "finit_module_probed", fd);
	return orig_finit_module ? orig_finit_module(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_init_module(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	unsigned long len = (unsigned long)a1;
	const char __user *uargs = (const char __user *)a2;

	sg_forensic_log(current->pid, "antitamper", "init_module_probed", (int)len);
	return orig_init_module ? orig_init_module(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static int kprobe_module_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "antitamper", "module_kprobe_probed", 0);
	}
	return 0;
}

static int security_module_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "antitamper", "security_module_probed", 0);
	}
	return 0;
}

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