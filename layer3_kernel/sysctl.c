// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/sysctl.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include "singularity_core.h"

static struct ctl_table_header *g_sysctl_header;
static struct ctl_table g_sysctl_table[];

static int proc_do_singularity_version(struct ctl_table *table, int write,
				       void *buffer, size_t *lenp, loff_t *ppos)
{
	char *version = "Singularity Ultimate Form v1.0";
	return proc_dostring(table, write, buffer, lenp, ppos);
}

static struct ctl_table g_sysctl_table[] = {
	{
		.procname = "version",
		.data = "Singularity Ultimate Form v1.0",
		.maxlen = 64,
		.mode = 0444,
		.proc_handler = proc_do_singularity_version,
	},
	{
		.procname = "layers_active",
		.data = "6",
		.maxlen = 2,
		.mode = 0444,
		.proc_handler = proc_dointvec,
	},
	{
		.procname = "injections_active",
		.data = "0",
		.maxlen = 4,
		.mode = 0444,
		.proc_handler = proc_dointvec,
	},
	{}
};

static struct ctl_table g_sysctl_dir[] = {
	{
		.procname = "singularity",
		.mode = 0555,
		.child = g_sysctl_table,
	},
	{}
};

static struct ctl_table g_sysctl_root[] = {
	{
		.procname = "kernel",
		.mode = 0555,
		.child = g_sysctl_dir,
	},
	{}
};

static int sysctl_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "sysctl", "probed", 0);
	}
	return 0;
}

static struct kprobe sysctl_kp = {
	.symbol_name = "sysctl_check_table",
	.pre_handler = sysctl_pre_handler,
};

int l3_sysctl_init(void)
{
	if (g_syms.sys_call_table) {
		g_sysctl_header = register_sysctl_table(g_sysctl_root);
		if (!g_sysctl_header)
			return -ENOMEM;

		sg_install_hook("l3_sysctl", SG_HOOK_KPROBE,
				"sysctl_check_table", sysctl_pre_handler, NULL);
	}
	return 0;
}

void l3_sysctl_exit(void)
{
	if (g_sysctl_header) {
		unregister_sysctl_table(g_sysctl_header);
		g_sysctl_header = NULL;
	}
	sg_uninstall_hook("l3_sysctl");
}