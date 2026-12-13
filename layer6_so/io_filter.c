// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/<pid>/io.  I/O accounting is a behavioral side channel, not a path
 * leak.  Record access from an identified adversary.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include "singularity_core.h"

static void sg_io_filter(struct seq_file *m)
{
	sg_forensic_log(current->pid, "proc_io", "probed", 0);
}

int l6_io_install(void)
{
	return sg_proc_single_register_flags(SG_SINGLE_IO, HK_FLAG_IO,
					     "io", sg_io_filter);
}

void l6_io_uninstall(void)
{
	sg_proc_single_unregister(SG_SINGLE_IO, sg_io_filter);
}
