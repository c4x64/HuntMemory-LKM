// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: /proc/<pid>/{cwd,root,exe} symlink filtering.
 *
 * On v6.6 these symlinks share `proc_pid_link_inode_operations`; the concrete
 * target is selected per-inode.  The readlink operation is
 * `int proc_pid_readlink(struct dentry *, char __user *, int)`.  We wrap it,
 * call the original, and rewrite suspicious targets for adversary readers.
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/dcache.h>
#include "singularity_core.h"

static int (*orig_proc_readlink)(struct dentry *dentry, char __user *buf,
		int bufsiz);

static pid_t sg_link_pid(struct dentry *dentry)
{
	struct dentry *parent = dentry ? dentry->d_parent : NULL;
	int pid = 0;

	if (!parent || !parent->d_name.name)
		return 0;
	if (kstrtoint(parent->d_name.name, 10, &pid) < 0)
		return 0;
	return sg_tgid_of_pid((pid_t)pid);
}

static bool sg_path_suspicious(const char *path)
{
	return strstr(path, "magisk") || strstr(path, "kernelsu") ||
	       strstr(path, "apatch") || strstr(path, "zygisk") ||
	       strstr(path, "lsposed") || strstr(path, "riru") ||
	       strstr(path, "/data/adb") || strstr(path, "su");
}

static int sg_proc_readlink(struct dentry *dentry, char __user *buf, int bufsiz)
{
	int rc;
	pid_t tgid;
	const char *name;
	uint64_t flag;
	char *kbuf;

	if (!orig_proc_readlink)
		return -EINVAL;

	rc = orig_proc_readlink(dentry, buf, bufsiz);
	if (rc <= 0 || !dentry)
		return rc;

	name = dentry->d_name.name;
	/* Only rewrite cwd / root / exe links, not fd links. */
	if (strcmp(name, "cwd") != 0 && strcmp(name, "root") != 0 &&
	    strcmp(name, "exe") != 0)
		return rc;

	tgid = sg_link_pid(dentry);
	if (strcmp(name, "exe") == 0)
		flag = HK_FLAG_EXE;
	else if (strcmp(name, "root") == 0)
		flag = HK_FLAG_ROOT;
	else
		flag = HK_FLAG_CWD;

	if (!sg_gate_entry(tgid, current->tgid, flag))
		return rc;

	kbuf = kmalloc(rc + 1, GFP_KERNEL);
	if (!kbuf)
		return rc;
	if (copy_from_user(kbuf, buf, rc)) {
		kfree(kbuf);
		return rc;
	}
	kbuf[rc] = '\0';

	if (sg_path_suspicious(kbuf)) {
		if (copy_to_user(buf, "/", 1) == 0)
			rc = 1;
		sg_forensic_log(current->pid, "proc_link", "spoofed_link", 0);
	}

	kfree(kbuf);
	return rc;
}

int l6_cwd_install(void)
{
	struct inode_operations *iops;

	iops = (struct inode_operations *)sg_ksym("proc_pid_link_inode_operations");
	if (!iops || !iops->readlink)
		return -ENOENT;

	return sg_install_hook("l6_cwd", SG_HOOK_FNPTR,
		(void **)&iops->readlink, sg_proc_readlink,
		(void **)&orig_proc_readlink);
}

void l6_cwd_uninstall(void)
{
	sg_uninstall_hook("l6_cwd");
}
