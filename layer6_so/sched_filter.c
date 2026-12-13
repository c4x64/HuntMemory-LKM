// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/<pid>/sched.  Scheduler statistics can reveal hook-induced latency
 * and foreign threads.  Record access from an identified adversary.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include "singularity_core.h"

static void sg_sched_filter(struct seq_file *m)
{
	sg_forensic_log(current->pid, "proc_sched", "probed", 0);
}

int l6_sched_install(void)
{
	return sg_proc_single_register_flags(SG_SINGLE_SCHED, HK_FLAG_SCHED,
					     "sched", sg_sched_filter);
}

void l6_sched_uninstall(void)
{
	sg_proc_single_unregister(SG_SINGLE_SCHED, sg_sched_filter);
}
