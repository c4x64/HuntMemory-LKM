// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/<pid>/wchan.  A blocked process sitting in a kprobe/ftrace/hook path
 * exposes the kernel modification by name.  Replace the whole record with
 * "0" (the value used by an unobtainable wchan).
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include "singularity_core.h"

static bool sg_wchan_is_suspicious(struct seq_file *m)
{
	return sg_seq_has(m, "kprobe") || sg_seq_has(m, "ftrace") ||
	       sg_seq_has(m, "singularity") || sg_seq_has(m, "hook") ||
	       sg_seq_has(m, "sg_");
}

static void sg_wchan_filter(struct seq_file *m)
{
	if (sg_wchan_is_suspicious(m)) {
		sg_seq_set(m, "0\n");
		sg_forensic_log(current->pid, "proc_wchan",
				"spoofed_wchan", 0);
	}
}

int l6_wchan_install(void)
{
	return sg_proc_single_register_flags(SG_SINGLE_WCHAN, HK_FLAG_WCHAN,
					     "wchan", sg_wchan_filter);
}

void l6_wchan_uninstall(void)
{
	sg_proc_single_unregister(SG_SINGLE_WCHAN, sg_wchan_filter);
}
