// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: /proc/kpagecount.  v6.6 registers this with a static struct
 * proc_ops whose .proc_read reads page counts.  Record adversary access;
 * zeroing counts would corrupt legitimate memory-inspection tools, so no
 * mutation.  Hook the real proc_read field.
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include "singularity_core.h"

static ssize_t (*orig_kpagecount_read)(struct file *file, char __user *buf,
		size_t count, loff_t *ppos);

static ssize_t sg_kpagecount_read(struct file *file, char __user *buf,
		size_t count, loff_t *ppos)
{
	ssize_t rc;

	if (!orig_kpagecount_read)
		return -EINVAL;

	rc = orig_kpagecount_read(file, buf, count, ppos);
	if (rc <= 0)
		return rc;

	if (sg_gate_global(current->tgid, HK_FLAG_KPAGECOUNT))
		sg_forensic_log(current->pid, "proc_kpagecount", "probed", 0);

	return rc;
}

int l6_kpagecount_install(void)
{
	struct proc_ops *ops = g_syms.kpagecount_proc_ops;

	if (!ops || !ops->proc_read)
		return -ENOENT;

	return sg_install_hook("l6_kpagecount", SG_HOOK_FNPTR,
		&ops->proc_read, sg_kpagecount_read,
		(void **)&orig_kpagecount_read);
}

void l6_kpagecount_uninstall(void)
{
	sg_uninstall_hook("l6_kpagecount");
}
