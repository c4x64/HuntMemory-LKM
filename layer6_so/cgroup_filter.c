// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/<pid>/cgroup.  Cgroup paths name the root manager (magisk, kernelsu,
 * apatch, zygisk) and its /data/adb storage.  Drop matching records.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include "singularity_core.h"

static bool sg_cgroup_record_suspicious(const char *rec, size_t len, void *arg)
{
	static const char *const tokens[] = {
		"magisk", "kernelsu", "apatch", "zygisk", "lsposed",
		"riru", "/data/adb", "su_binary",
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(tokens); i++) {
		if (strnstr(rec, tokens[i], len))
			return true;
	}
	return false;
}

static void sg_cgroup_filter(struct seq_file *m)
{
	sg_seq_filter_records(m, '\n', sg_cgroup_record_suspicious, NULL);
	sg_forensic_log(current->pid, "proc_cgroup", "filtered_cgroup", 0);
}

int l6_cgroup_install(void)
{
	return sg_proc_single_register_flags(SG_SINGLE_CGROUP, HK_FLAG_CGROUP,
					     "cgroup", sg_cgroup_filter);
}

void l6_cgroup_uninstall(void)
{
	sg_proc_single_unregister(SG_SINGLE_CGROUP, sg_cgroup_filter);
}
