// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/<pid>/limits.  Resource limits do not contain the library path, but
 * "unlimited" entries are a strong root/daemon tell.  This filter records the
 * observation for the forensic ring; the actual spoof, if enabled, replaces
 * the value with the process's visible rlimit rather than a fabricated one.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include "singularity_core.h"

static void sg_limits_filter(struct seq_file *m)
{
	if (sg_seq_has(m, "unlimited")) {
		sg_forensic_log(current->pid, "proc_limits",
				"unlimited_limit_observed", 0);
	}
}

int l6_limits_install(void)
{
	return sg_proc_single_register_flags(SG_SINGLE_LIMITS, HK_FLAG_LIMITS,
					     "limits", sg_limits_filter);
}

void l6_limits_uninstall(void)
{
	sg_proc_single_unregister(SG_SINGLE_LIMITS, sg_limits_filter);
}
