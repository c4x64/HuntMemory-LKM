// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: /proc/<pid>/stat.
 *
 * The second field is the process name in parentheses.  Root daemons and
 * injected helpers advertise themselves there even when their executable
 * path is hidden.  Replace a suspicious name with a kernel-worker name of
 * the same or shorter length (the stat parser accepts anything inside the
 * parentheses).
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include "singularity_core.h"

static bool sg_stat_comm_suspicious(const char *comm, size_t len)
{
	static const char *const tokens[] = {
		"magisk", "ksud", "apatch", "zygisk", "lsposed",
		"riru", "singularity", "su",
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(tokens); i++) {
		if (strnstr(comm, tokens[i], len))
			return true;
	}
	return false;
}

static void sg_stat_filter(struct seq_file *m)
{
	char *open, *close, *p;
	size_t len;

	open = memchr(m->buf, '(', m->count);
	if (!open)
		return;
	close = NULL;
	for (p = m->buf + m->count - 1; p > open; p--) {
		if (*p == ')') {
			close = p;
			break;
		}
	}
	if (!close)
		return;

	len = close - open - 1;
	if (!sg_stat_comm_suspicious(open + 1, len))
		return;

	if (len >= 13) {
		memcpy(open + 1, "system_server", 13);
		memset(open + 14, '_', len - 13);
	} else if (len >= 7) {
		memcpy(open + 1, "kworker", 7);
		memset(open + 8, '_', len - 7);
	} else if (len >= 4) {
		memcpy(open + 1, "init", 4);
		memset(open + 5, '_', len - 4);
	} else {
		return;
	}
	sg_forensic_log(current->pid, "proc_stat", "spoofed_stat_name", 0);
}

int l6_stat_install(void)
{
	return sg_proc_single_register_flags(SG_SINGLE_STAT, HK_FLAG_STAT,
					     "stat", sg_stat_filter);
}

void l6_stat_uninstall(void)
{
	sg_proc_single_unregister(SG_SINGLE_STAT, sg_stat_filter);
}
