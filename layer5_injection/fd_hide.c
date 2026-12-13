// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 5: File Descriptor Hiding
 *
 * CRITICAL LAYER - File descriptor operations reveal injected libraries
 * through /proc/pid/fd/ and fd-related syscalls. Complete hiding required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/path.h>
#include <linux/seq_file.h>
#include "singularity_core.h"

/* ============================================================================
 * Helpers
 * ========================================================================= */

static bool sg_fd_path_is_suspicious(const char *path)
{
	return strstr(path, "magisk") || strstr(path, "kernelsu") ||
	       strstr(path, "apatch") || strstr(path, "zygisk") ||
	       strstr(path, "singularity") || strstr(path, "lsposed") ||
	       strstr(path, "riru");
}

/*
 * Resolve an fd to its path using the current task's fd table.  d_path()
 * returns a pointer into the caller's buffer, so move it back to the
 * start of the buffer before returning.
 */
static int sg_fd_target_path(unsigned int fd, char *buf, int size)
{
	struct fd f = fdget(fd);
	char *p;
	int len;

	if (!f.file)
		return -EBADF;

	p = d_path(&f.file->f_path, buf, size);
	fdput(f);
	if (IS_ERR(p))
		return PTR_ERR(p);

	len = strlen(p);
	memmove(buf, p, len + 1);
	return len;
}

/* ============================================================================
 * File Descriptor Syscall Hooks
 * ========================================================================= */

static sg_syscall_fn_t orig_dup;
static sg_syscall_fn_t orig_dup2;
static sg_syscall_fn_t orig_dup3;
static sg_syscall_fn_t orig_fcntl;

static asmlinkage long hooked_dup(const struct pt_regs *regs)
{
	unsigned int fd = PT_REGS_ARG0(regs);
	char path[256];
	int len;

	if (sg_entry_find_pid_any(current->tgid)) {
		len = sg_fd_target_path(fd, path, sizeof(path));
		if (len > 0 && sg_fd_path_is_suspicious(path)) {
			sg_forensic_log(current->pid, "fd_dup",
					"blocked_suspicious_fd", fd);
			return -EBADF;
		}
	}
	return orig_dup ? orig_dup(regs) : -ENOSYS;
}

static asmlinkage long hooked_dup2(const struct pt_regs *regs)
{
	unsigned int oldfd = PT_REGS_ARG0(regs);
	char path[256];
	int len;

	if (sg_entry_find_pid_any(current->tgid)) {
		len = sg_fd_target_path(oldfd, path, sizeof(path));
		if (len > 0 && sg_fd_path_is_suspicious(path)) {
			sg_forensic_log(current->pid, "fd_dup2",
					"blocked_suspicious_fd", oldfd);
			return -EBADF;
		}
	}
	return orig_dup2 ? orig_dup2(regs) : -ENOSYS;
}

static asmlinkage long hooked_dup3(const struct pt_regs *regs)
{
	unsigned int oldfd = PT_REGS_ARG0(regs);
	char path[256];
	int len;

	if (sg_entry_find_pid_any(current->tgid)) {
		len = sg_fd_target_path(oldfd, path, sizeof(path));
		if (len > 0 && sg_fd_path_is_suspicious(path)) {
			sg_forensic_log(current->pid, "fd_dup3",
					"blocked_suspicious_fd", oldfd);
			return -EBADF;
		}
	}
	return orig_dup3 ? orig_dup3(regs) : -ENOSYS;
}

static asmlinkage long hooked_fcntl(const struct pt_regs *regs)
{
	unsigned int fd = PT_REGS_ARG0(regs);
	unsigned int cmd = PT_REGS_ARG1(regs);
	char path[256];
	int len;

	if (cmd == F_GETFD && sg_entry_find_pid_any(current->tgid)) {
		len = sg_fd_target_path(fd, path, sizeof(path));
		if (len > 0 && sg_fd_path_is_suspicious(path)) {
			sg_forensic_log(current->pid, "fd_fcntl",
					"blocked_suspicious_fd", fd);
			return -EBADF;
		}
	}
	return orig_fcntl ? orig_fcntl(regs) : -ENOSYS;
}

/* ============================================================================
 * Initialization
 * ========================================================================= */

int l5_fd_hide_init(void)
{
	if (g_syms.sys_call_table) {
#ifdef __NR_dup
		sg_install_hook("l5_dup", SG_HOOK_SYSCALL,
				(void *)(long)__NR_dup, hooked_dup,
				(void **)&orig_dup);
#endif
#ifdef __NR_dup2
		sg_install_hook("l5_dup2", SG_HOOK_SYSCALL,
				(void *)(long)__NR_dup2, hooked_dup2,
				(void **)&orig_dup2);
#endif
#ifdef __NR_dup3
		sg_install_hook("l5_dup3", SG_HOOK_SYSCALL,
				(void *)(long)__NR_dup3, hooked_dup3,
				(void **)&orig_dup3);
#endif
#ifdef __NR_fcntl
		sg_install_hook("l5_fcntl", SG_HOOK_SYSCALL,
				(void *)(long)__NR_fcntl, hooked_fcntl,
				(void **)&orig_fcntl);
#endif
	}

	/* /proc/pid/fdinfo directory filtering is provided by layer6 fdinfo. */

	return 0;
}

void l5_fd_hide_exit(void)
{
	sg_uninstall_hook("l5_fcntl");
	sg_uninstall_hook("l5_dup3");
	sg_uninstall_hook("l5_dup2");
	sg_uninstall_hook("l5_dup");
}
