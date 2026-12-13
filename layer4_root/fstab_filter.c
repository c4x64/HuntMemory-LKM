// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include "singularity_core.h"

static ssize_t (*orig_fstab_read)(struct file *file, char __user *buf,
				 size_t count, loff_t *ppos);

static ssize_t hooked_fstab_read(struct file *file, char __user *buf,
				  size_t count, loff_t *ppos)
{
	ssize_t rc;
	char *kbuf;
	bool modified = false;

	if (!orig_fstab_read)
		return -EINVAL;

	rc = orig_fstab_read(file, buf, count, ppos);
	if (rc <= 0)
		return rc;

	kbuf = kmalloc(rc + 1, GFP_KERNEL);
	if (!kbuf)
		return rc;

	if (copy_from_user(kbuf, buf, rc)) {
		kfree(kbuf);
		return rc;
	}
	kbuf[rc] = '\0';

	if (strstr(kbuf, "magisk") ||
	    strstr(kbuf, "kernelsu") ||
	    strstr(kbuf, "apatch") ||
	    strstr(kbuf, "zygisk") ||
	    strstr(kbuf, "su_binary")) {
		modified = true;
		sg_forensic_log(current->pid, "proc_fstab", "hidden_fstab_entry", 0);
	}

	if (modified) {
		size_t len = strlen(kbuf);
		if (copy_to_user(buf, kbuf, len))
			len = rc;
		rc = len;
	}

	kfree(kbuf);
	return rc;
}

int l4_fstab_install(void)
{
	if (!g_syms.fstab_fops || !g_syms.fstab_fops->read)
		return -ENOENT;	/* /proc/fstab not present on mainline */
	return sg_install_hook("l4_fstab", SG_HOOK_FNPTR,
			       &g_syms.fstab_fops->read, hooked_fstab_read,
			       (void **)&orig_fstab_read);
}

void l4_fstab_uninstall(void)
{
	sg_uninstall_hook("l4_fstab");
}