// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/<pid>/cpuset.  The cpuset name can identify a root daemon's cgroup.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include "singularity_core.h"

static void sg_cpuset_filter(struct seq_file *m)
{
	sg_forensic_log(current->pid, "proc_cpuset", "probed", 0);
}

int l6_cpuset_install(void)
{
	return sg_proc_single_register_flags(SG_SINGLE_CPUSET, HK_FLAG_CPUSET,
					     "cpuset", sg_cpuset_filter);
}

void l6_cpuset_uninstall(void)
{
	sg_proc_single_unregister(SG_SINGLE_CPUSET, sg_cpuset_filter);
}
