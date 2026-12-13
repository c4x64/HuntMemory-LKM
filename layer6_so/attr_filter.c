// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: /proc/<pid>/attr/{current,exec,fs,keycreate,prev,sockcreate}.
 *
 * These files expose the SELinux/AppArmor label of a process.  A root daemon
 * carries a label such as u:r:magisk:s0, which is as identifying as a path.
 * Replace suspicious labels with an untrusted-app label for adversary readers.
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include "singularity_core.h"

static ssize_t (*orig_attr_read)(struct file *file, char __user *buf,
				 size_t count, loff_t *ppos);

static pid_t sg_attr_pid(struct file *file)
{
	struct dentry *parent, *grandparent;
	int pid = 0;

	if (!file || !file->f_path.dentry)
		return 0;
	parent = file->f_path.dentry->d_parent;
	if (!parent || !parent->d_name.name)
		return 0;
	grandparent = parent->d_parent;
	if (!grandparent || !grandparent->d_name.name)
		return 0;
	if (kstrtoint(grandparent->d_name.name, 10, &pid) < 0)
		return 0;
	return sg_tgid_of_pid((pid_t)pid);
}

static ssize_t sg_attr_read(struct file *file, char __user *buf, size_t count,
			    loff_t *ppos)
{
	ssize_t rc;
	pid_t tgid;
	char *kbuf;

	if (!orig_attr_read)
		return -EINVAL;

	rc = orig_attr_read(file, buf, count, ppos);
	if (rc <= 0)
		return rc;

	tgid = sg_attr_pid(file);
	if (!sg_gate_entry(tgid, current->tgid, HK_FLAG_ATTR))
		return rc;

	kbuf = kmalloc(rc + 1, GFP_KERNEL);
	if (!kbuf)
		return rc;
	if (copy_from_user(kbuf, buf, rc)) {
		kfree(kbuf);
		return rc;
	}
	kbuf[rc] = '\0';

	if (strstr(kbuf, "magisk") || strstr(kbuf, "kernelsu") ||
	    strstr(kbuf, "apatch") || strstr(kbuf, "su") ||
	    strstr(kbuf, "zygisk")) {
		static const char label[] = "u:r:untrusted_app:s0";
		size_t len = sizeof(label) - 1;

		if (len <= (size_t)rc) {
			if (copy_to_user(buf, label, len) == 0)
				rc = len;
			sg_forensic_log(current->pid, "proc_attr",
					"spoofed_label", 0);
		}
	}

	kfree(kbuf);
	return rc;
}

int l6_attr_install(void)
{
	if (!g_syms.attr_fops || !g_syms.attr_fops->read)
		return -ENOENT;

	return sg_install_hook("l6_attr", SG_HOOK_FNPTR,
			       &g_syms.attr_fops->read, sg_attr_read,
			       (void **)&orig_attr_read);
}

void l6_attr_uninstall(void)
{
	sg_uninstall_hook("l6_attr");
}
