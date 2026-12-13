// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: /proc/kpageflags.  v6.6 registers this with a static struct
 * proc_ops whose .proc_read reads page flags.  Filtering exact page flags is
 * not meaningful without the PFN the caller already knows; record adversary
 * access.  Hook the real proc_read field.
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include "singularity_core.h"

static ssize_t (*orig_kpageflags_read)(struct file *file, char __user *buf,
		size_t count, loff_t *ppos);

static ssize_t sg_kpageflags_read(struct file *file, char __user *buf,
		size_t count, loff_t *ppos)
{
	ssize_t rc;

	if (!orig_kpageflags_read)
		return -EINVAL;

	rc = orig_kpageflags_read(file, buf, count, ppos);
	if (rc <= 0)
		return rc;

	if (sg_gate_global(current->tgid, HK_FLAG_KPAGEFLAGS))
		sg_forensic_log(current->pid, "proc_kpageflags", "probed", 0);

	return rc;
}

int l6_kpageflags_install(void)
{
	struct proc_ops *ops = g_syms.kpageflags_proc_ops;

	if (!ops || !ops->proc_read)
		return -ENOENT;

	return sg_install_hook("l6_kpageflags", SG_HOOK_FNPTR,
		&ops->proc_read, sg_kpageflags_read,
		(void **)&orig_kpageflags_read);
}

void l6_kpageflags_uninstall(void)
{
	sg_uninstall_hook("l6_kpageflags");
}
