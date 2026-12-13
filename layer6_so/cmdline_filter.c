// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: /proc/<pid>/cmdline.  Command lines reveal root tools and injected
 * libraries.  For adversary readers, replace suspicious contents with a
 * neutral "system_server" name.
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include "singularity_core.h"

static ssize_t (*orig_cmdline_read)(struct file *file, char __user *buf,
		size_t count, loff_t *ppos);

static bool sg_cmdline_suspicious(const char *kbuf, size_t len)
{
	static const char *const tokens[] = {
		"magisk", "kernelsu", "apatch", "zygisk", "lsposed",
		"riru", "singularity",
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(tokens); i++) {
		if (strnstr(kbuf, tokens[i], len))
			return true;
	}
	return false;
}

static ssize_t sg_cmdline_read(struct file *file, char __user *buf,
		size_t count, loff_t *ppos)
{
	static const char replacement[] = "system_server";
	ssize_t rc;
	pid_t tgid;
	char *kbuf;

	if (!orig_cmdline_read)
		return -EINVAL;

	rc = orig_cmdline_read(file, buf, count, ppos);
	if (rc <= 0)
		return rc;

	tgid = sg_pid_from_proc_file(file);
	if (!sg_gate_entry(tgid, current->tgid, HK_FLAG_CMDLINE))
		return rc;

	kbuf = kmalloc(rc + 1, GFP_KERNEL);
	if (!kbuf)
		return rc;
	if (copy_from_user(kbuf, buf, rc)) {
		kfree(kbuf);
		return rc;
	}
	kbuf[rc] = '\0';

	if (sg_cmdline_suspicious(kbuf, rc)) {
		size_t len = sizeof(replacement) - 1;

		if (len > count)
			len = count;
		if (copy_to_user(buf, replacement, len) == 0) {
			rc = len;
			sg_forensic_log(current->pid, "proc_cmdline",
					"spoofed_cmdline", 0);
		}
	}

	kfree(kbuf);
	return rc;
}

int l6_cmdline_install(void)
{
	if (!g_syms.cmdline_fops || !g_syms.cmdline_fops->read)
		return -ENOENT;

	return sg_install_hook("l6_cmdline", SG_HOOK_FNPTR,
		&g_syms.cmdline_fops->read, sg_cmdline_read,
		(void **)&orig_cmdline_read);
}

void l6_cmdline_uninstall(void)
{
	sg_uninstall_hook("l6_cmdline");
}
