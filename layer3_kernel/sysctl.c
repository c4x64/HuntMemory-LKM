// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/sysctl.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include "singularity_core.h"

static struct ctl_table_header *g_sysctl_header;
static struct ctl_table g_sysctl_table[];
static int g_sys_layers_active = 6;
static int g_sys_injections_active;
/* proc_dostring() writes into .data; a string literal lives in .rodata. */
static char g_sys_version[64] = "Singularity Ultimate Form v1.0";

static int proc_do_singularity_version(struct ctl_table *table, int write,
				       void *buffer, size_t *lenp, loff_t *ppos)
{
	return proc_dostring(table, write, buffer, lenp, ppos);
}

static struct ctl_table g_sysctl_table[] = {
	{
		.procname = "version",
		.data = g_sys_version,
		.maxlen = sizeof(g_sys_version),
		.mode = 0444,
		.proc_handler = proc_do_singularity_version,
	},
	{
		.procname = "layers_active",
		.data = &g_sys_layers_active,
		.maxlen = sizeof(int),
		.mode = 0444,
		.proc_handler = proc_dointvec,
	},
	{
		.procname = "injections_active",
		.data = &g_sys_injections_active,
		.maxlen = sizeof(int),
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