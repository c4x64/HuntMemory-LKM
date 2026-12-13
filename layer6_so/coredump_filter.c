// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: /proc/<pid>/coredump_filter.  The dump mask itself is not a path
 * leak, but a daemon that excludes file-backed pages is trying to keep its
 * injected mappings out of a core file.  Record adversary access.
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include "singularity_core.h"

static ssize_t (*orig_coredump_filter_read)(struct file *file,
					    char __user *buf,
					    size_t count, loff_t *ppos);

static ssize_t sg_coredump_filter_read(struct file *file, char __user *buf,
				       size_t count, loff_t *ppos)
{
	ssize_t rc;
	pid_t tgid;

	if (!orig_coredump_filter_read)
		return -EINVAL;

	rc = orig_coredump_filter_read(file, buf, count, ppos);
	if (rc <= 0)
		return rc;

	tgid = sg_pid_from_proc_file(file);
	if (sg_gate_entry(tgid, current->tgid, HK_FLAG_COREDUMP_FILTER))
		sg_forensic_log(current->pid, "proc_coredump_filter",
				"probed", 0);
	return rc;
}

int l6_coredump_filter_install(void)
{
	if (!g_syms.coredump_filter_fops ||
	    !g_syms.coredump_filter_fops->read)
		return -ENOENT;

	return sg_install_hook("l6_coredump_filter", SG_HOOK_FNPTR,
			       &g_syms.coredump_filter_fops->read,
			       sg_coredump_filter_read,
			       (void **)&orig_coredump_filter_read);
}

void l6_coredump_filter_uninstall(void)
{
	sg_uninstall_hook("l6_coredump_filter");
}
