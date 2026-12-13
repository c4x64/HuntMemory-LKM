// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/<pid>/oom_score is a single_open() surface.  A hidden daemon pinned
 * with oom_score_adj = -1000 is an obvious anomaly, so report a normal score.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include "singularity_core.h"

static void sg_oom_score_filter(struct seq_file *m)
{
	char tmp[32];
	size_t len;
	long score;

	len = min(m->count, sizeof(tmp) - 1);
	memcpy(tmp, m->buf, len);
	tmp[len] = '\0';

	if (kstrtol(tmp, 10, &score) == 0 && score > 100) {
		sg_seq_set(m, "0\n");
		sg_forensic_log(current->pid, "proc_oom_score",
				"spoofed_score", 0);
	}
}

int l6_oom_install(void)
{
	return sg_proc_single_register_flags(SG_SINGLE_OOM_SCORE,
					     HK_FLAG_OOM_SCORE, "oom_score",
					     sg_oom_score_filter);
}

void l6_oom_uninstall(void)
{
	sg_proc_single_unregister(SG_SINGLE_OOM_SCORE,
				  sg_oom_score_filter);
}
