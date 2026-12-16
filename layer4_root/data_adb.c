// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/file.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/kprobes.h>
#include <linux/dirent.h>
#include <uapi/asm/unistd.h>
#include "singularity_core.h"

static sg_syscall_fn_t orig_openat;
static sg_syscall_fn_t orig_getdents64;

static asmlinkage long hooked_openat(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	char kpath[SG_PATH_MAX];
	const char __user *upath = (const char __user *)a1;

	if (upath && strncpy_from_user(kpath, upath, sizeof(kpath)) > 0) {
		kpath[sizeof(kpath) - 1] = '\0';
		if (strncmp(kpath, "/data/adb", 9) == 0 &&
		    (kpath[9] == '\0' || kpath[9] == '/') &&
		    sg_untrusted_caller()) {
			sg_forensic_log(current->pid, "openat", "/data/adb", -ENOENT);
			return -ENOENT;
		}
	}
	return orig_openat ? orig_openat(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static bool is_adb_dentry(const char *name)
{
	return strcmp(name, "adb") == 0;
}

static asmlinkage long hooked_getdents64(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	long rc, pos = 0, total;
	void __user *dirent_user;
	char *kbuf;
	bool modified = false;
	struct file *file;
	int fd = (int)a0;

	if (!orig_getdents64)
		return -ENOSYS;

	file = fget(fd);
	if (!file)
		return orig_getdents64(a0, a1, a2, a3, a4, a5);

	if (file->f_path.dentry) {
		/*
		 * Listing /data: the opened dentry is "data" and its parent is
		 * "/".  Comparing the parent never matched, so /data/adb was
		 * never hidden.
		 */
		const char *dname = file->f_path.dentry->d_name.name;

		if (dname && strcmp(dname, "data") == 0 &&
		    sg_untrusted_caller()) {
			fput(file);
			rc = orig_getdents64(a0, a1, a2, a3, a4, a5);
			if (rc <= 0)
				return rc;

			dirent_user = (void __user *)a1;
			kbuf = kvmalloc(rc, GFP_KERNEL);
			if (!kbuf)
				return rc;

			if (copy_from_user(kbuf, dirent_user, rc)) {
				kvfree(kbuf);
				return rc;
			}

			total = rc;
			while (pos < total) {
				struct linux_dirent64 *d = (struct linux_dirent64 *)(kbuf + pos);
				unsigned short reclen = d->d_reclen;

				if (reclen == 0 || pos + reclen > total)
					break;

				if (is_adb_dentry(d->d_name)) {
					long remaining = total - (pos + reclen);

					if (remaining > 0)
						memmove(kbuf + pos, kbuf + pos + reclen, remaining);
					total -= reclen;
					modified = true;
					sg_forensic_log(current->pid, "getdents64", "hidden_data_adb", 0);
					continue;
				}
				pos += reclen;
			}

			if (modified && total > 0) {
				if (copy_to_user(dirent_user, kbuf, total))
					total = rc;
			}

			kvfree(kbuf);

			/*
			 * Every record in this chunk was hidden: returning 0
			 * would tell readdir() the directory ended.  Ask for the
			 * next chunk instead.
			 */
			if (total == 0)
				return orig_getdents64(a0, a1, a2, a3, a4, a5);
			/* fput() already ran before orig_getdents64(). */
			return total;
		}
	}

	fput(file);
	return orig_getdents64(a0, a1, a2, a3, a4, a5);
}

int l4_data_adb_init(void)
{
	if (g_syms.sys_call_table) {
#ifdef __NR_openat
		sg_install_hook("l4_data_adb_openat", SG_HOOK_SYSCALL,
				(void *)(long)__NR_openat, hooked_openat,
				(void **)&orig_openat);
#endif
#ifdef __NR_getdents64
		sg_install_hook("l4_data_adb_getdents", SG_HOOK_SYSCALL,
				(void *)(long)__NR_getdents64, hooked_getdents64,
				(void **)&orig_getdents64);
#endif
	}
	return 0;
}

void l4_data_adb_exit(void)
{
	sg_uninstall_hook("l4_data_adb_getdents");
	sg_uninstall_hook("l4_data_adb_openat");
}