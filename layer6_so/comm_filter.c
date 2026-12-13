// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/<pid>/comm.  Process names such as "magisk", "ksud" or "apatchd"
 * identify the root manager even when its files are hidden.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include "singularity_core.h"

static void sg_comm_filter(struct seq_file *m)
{
	if (sg_seq_has(m, "magisk") || sg_seq_has(m, "ksud") ||
	    sg_seq_has(m, "apatch") || sg_seq_has(m, "zygisk") ||
	    sg_seq_has(m, "lsposed") || sg_seq_has(m, "riru")) {
		sg_seq_set(m, "system_server\n");
		sg_forensic_log(current->pid, "proc_comm", "spoofed_comm", 0);
	}
}

int l6_comm_install(void)
{
	return sg_proc_single_register_flags(SG_SINGLE_COMM, HK_FLAG_COMM,
					     "comm", sg_comm_filter);
}

void l6_comm_uninstall(void)
{
	sg_proc_single_unregister(SG_SINGLE_COMM, sg_comm_filter);
}
