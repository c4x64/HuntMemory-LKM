// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/utsname.h>
#include "singularity_core.h"

static int uname_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	struct new_utsname __user *name = (struct new_utsname __user *)PT_REGS_ARG0(regs);
	struct new_utsname kname;

	if (sg_forensic_is_ac_pid(current->tgid)) {
		if (copy_from_user(&kname, name, sizeof(kname)) == 0) {
			// Spoof kernel name/release/version to appear stock
			if (strstr(kname.release, "singularity") ||
			    strstr(kname.version, "singularity") ||
			    strstr(kname.release, "magisk") ||
			    strstr(kname.version, "magisk")) {
				memset(&kname, 0, sizeof(kname));
				strcpy(kname.sysname, "Linux");
				strcpy(kname.nodename, "localhost");
				strcpy(kname.release, "5.15.0");
				strcpy(kname.version, "#1 SMP PREEMPT");
				strcpy(kname.machine, "aarch64");
				copy_to_user(name, &kname, sizeof(kname));
				sg_forensic_log(current->pid, "uname", "spoofed_utsname", 0);
			}
		}
	}
	return 0;
}

static int sysinfo_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "sysinfo", "probed", 0);
	}
	return 0;
}

static struct kprobe uname_kp = {
	.symbol_name = "sys_uname",
	.pre_handler = uname_pre_handler,
};

static struct kprobe sysinfo_kp = {
	.symbol_name = "sys_sysinfo",
	.pre_handler = sysinfo_pre_handler,
};

int l3_utsname_init(void)
{
	if (g_syms.sys_call_table) {
		sg_install_hook("l3_uname", SG_HOOK_KPROBE,
				"sys_uname", uname_pre_handler, NULL);
		sg_install_hook("l3_sysinfo", SG_HOOK_KPROBE,
				"sys_sysinfo", sysinfo_pre_handler, NULL);
	}
	return 0;
}

void l3_utsname_exit(void)
{
	sg_uninstall_hook("l3_sysinfo");
	sg_uninstall_hook("l3_uname");
}