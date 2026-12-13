// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/<pid>/personality.  The execution domain can reveal a modified
 * runtime; log access from an identified adversary.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include "singularity_core.h"

static void sg_personality_filter(struct seq_file *m)
{
	sg_forensic_log(current->pid, "proc_personality", "probed", 0);
}

int l6_personality_install(void)
{
	return sg_proc_single_register_flags(SG_SINGLE_PERSONALITY,
					     HK_FLAG_PERSONALITY,
					     "personality",
					     sg_personality_filter);
}

void l6_personality_uninstall(void)
{
	sg_proc_single_unregister(SG_SINGLE_PERSONALITY,
				  sg_personality_filter);
}
