// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/<pid>/timerslack_ns.  A modified runtime often changes timer slack;
 * record access from an identified adversary.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include "singularity_core.h"

static void sg_timerslack_filter(struct seq_file *m)
{
	sg_forensic_log(current->pid, "proc_timerslack", "probed", 0);
}

int l6_timerslack_install(void)
{
	return sg_proc_single_register_flags(SG_SINGLE_TIMERSLACK,
					     HK_FLAG_TIMERSLACK,
					     "timerslack", sg_timerslack_filter);
}

void l6_timerslack_uninstall(void)
{
	sg_proc_single_unregister(SG_SINGLE_TIMERSLACK,
				  sg_timerslack_filter);
}
