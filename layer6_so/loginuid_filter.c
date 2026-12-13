// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: /proc/<pid>/loginuid.  A daemon started from an adb/root session
 * carries a real audit loginuid.  Report the "unset" value instead.
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/string.h>
#include "singularity_core.h"

static ssize_t (*orig_loginuid_read)(struct file *file, char __user *buf,
				     size_t count, loff_t *ppos);

static ssize_t sg_loginuid_read(struct file *file, char __user *buf,
				size_t count, loff_t *ppos)
{
	ssize_t rc;
	pid_t tgid;

	if (!orig_loginuid_read)
		return -EINVAL;

	rc = orig_loginuid_read(file, buf, count, ppos);
	if (rc <= 0)
		return rc;

	tgid = sg_pid_from_proc_file(file);
	if (!sg_gate_entry(tgid, current->tgid, HK_FLAG_LOGINUID))
		return rc;

	rc = sg_user_set(buf, rc, "4294967295\n");
	sg_forensic_log(current->pid, "proc_loginuid", "spoofed_loginuid", 0);
	return rc;
}

int l6_loginuid_install(void)
{
	if (!g_syms.loginuid_fops || !g_syms.loginuid_fops->read)
		return -ENOENT;

	return sg_install_hook("l6_loginuid", SG_HOOK_FNPTR,
			       &g_syms.loginuid_fops->read, sg_loginuid_read,
			       (void **)&orig_loginuid_read);
}

void l6_loginuid_uninstall(void)
{
	sg_uninstall_hook("l6_loginuid");
}
