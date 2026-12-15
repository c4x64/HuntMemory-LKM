// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include "singularity_core.h"

/*
 * Match su by basename.  A substring test for "su" would claim any path that
 * merely contains those two letters.
 */
static bool sg_path_is_su(const char *path)
{
	const char *base = strrchr(path, '/');

	base = base ? base + 1 : path;
	return strcmp(base, "su") == 0;
}

static ssize_t (*orig_exe_readlink)(struct dentry *dentry, char __user *buf, int bufsiz);

static ssize_t hooked_exe_readlink(struct dentry *dentry, char __user *buf, int bufsiz)
{
	ssize_t rc;
	char *kbuf;

	if (!orig_exe_readlink)
		return -EINVAL;

	rc = orig_exe_readlink(dentry, buf, bufsiz);
	if (rc <= 0)
		return rc;

	if (sg_forensic_is_ac_pid(current->tgid)) {
		kbuf = kmalloc(rc + 1, GFP_KERNEL);
		if (kbuf) {
			if (copy_from_user(kbuf, buf, rc) == 0) {
				kbuf[rc] = '\0';
				if (strstr(kbuf, "magisk") ||
				    strstr(kbuf, "kernelsu") ||
				    strstr(kbuf, "apatch") ||
				    strstr(kbuf, "zygisk") ||
				    sg_path_is_su(kbuf)) {
					static const char fake[] =
						"/system/bin/app_process";
					size_t n = sizeof(fake) - 1;

					/*
					 * kbuf is rc+1 bytes: only replace when
					 * the real link is at least as long,
					 * otherwise the copy would overrun.
					 */
					if ((size_t)rc >= n) {
						memcpy(kbuf, fake, n);
						kbuf[n] = '\0';
						sg_forensic_log(current->pid,
								"proc_exe",
								"spoofed_exe", 0);
						copy_to_user(buf, kbuf, n);
						rc = n;
					}
				}
			}
			kfree(kbuf);
		}
	}

	return rc;
}

int l4_exe_install(void)
{
	if (g_syms.sys_call_table) {
		orig_exe_readlink = (ssize_t (*)(struct dentry *, char __user *, int))sg_ksym("proc_pid_exe_link");
		if (orig_exe_readlink)
			sg_install_hook("l4_exe", SG_HOOK_FNPTR,
					&orig_exe_readlink, hooked_exe_readlink,
					(void **)&orig_exe_readlink);
	}
	return 0;
}

void l4_exe_uninstall(void)
{
	sg_uninstall_hook("l4_exe");
}