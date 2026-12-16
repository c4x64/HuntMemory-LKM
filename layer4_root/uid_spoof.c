// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 4: UID/GID Spoofing
 * 
 * CRITICAL LAYER - Root detection via UID/GID checks is fundamental.
 * Complete spoofing of all UID/GID related syscalls and procfs required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/seq_file.h>
#include <uapi/asm/unistd.h>
#include "singularity_core.h"

// ============================================================================
// Syscall Hooks
// ============================================================================

static sg_syscall_fn_t orig_getuid;
static sg_syscall_fn_t orig_geteuid;
static sg_syscall_fn_t orig_getgid;
static sg_syscall_fn_t orig_getegid;
static sg_syscall_fn_t orig_getresuid;
static sg_syscall_fn_t orig_getresgid;
static sg_syscall_fn_t orig_setuid;
static sg_syscall_fn_t orig_seteuid;
static sg_syscall_fn_t orig_setgid;
static sg_syscall_fn_t orig_setegid;
static sg_syscall_fn_t orig_setreuid;
static sg_syscall_fn_t orig_setregid;
static sg_syscall_fn_t orig_setresuid;
static sg_syscall_fn_t orig_setresgid;
static sg_syscall_fn_t orig_setfsuid;
static sg_syscall_fn_t orig_setfsgid;

#define SPOOFED_UID 10000
#define SPOOFED_GID 10000

static asmlinkage long hooked_getuid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	if (sg_entry_find_pid_any(current->tgid))
		return SPOOFED_UID;
	return orig_getuid ? orig_getuid(a0, a1, a2, a3, a4, a5) : 0;
}

static asmlinkage long hooked_geteuid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	if (sg_entry_find_pid_any(current->tgid))
		return SPOOFED_UID;
	return orig_geteuid ? orig_geteuid(a0, a1, a2, a3, a4, a5) : 0;
}

static asmlinkage long hooked_getgid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	if (sg_entry_find_pid_any(current->tgid))
		return SPOOFED_GID;
	return orig_getgid ? orig_getgid(a0, a1, a2, a3, a4, a5) : 0;
}

static asmlinkage long hooked_getegid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	if (sg_entry_find_pid_any(current->tgid))
		return SPOOFED_GID;
	return orig_getegid ? orig_getegid(a0, a1, a2, a3, a4, a5) : 0;
}

static asmlinkage long hooked_getresuid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	uid_t __user *ruid = (uid_t __user *)a0;
	uid_t __user *euid = (uid_t __user *)a1;
	uid_t __user *suid = (uid_t __user *)a2;
	uid_t val = SPOOFED_UID;

	if (sg_entry_find_pid_any(current->tgid)) {
		if (put_user(val, ruid) || put_user(val, euid) ||
		    put_user(val, suid))
			return -EFAULT;
		sg_forensic_log(current->pid, "getresuid", "spoofed", 0);
		return 0;
	}
	return orig_getresuid ? orig_getresuid(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_getresgid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	gid_t __user *rgid = (gid_t __user *)a0;
	gid_t __user *egid = (gid_t __user *)a1;
	gid_t __user *sgid = (gid_t __user *)a2;
	gid_t val = SPOOFED_GID;

	if (sg_entry_find_pid_any(current->tgid)) {
		if (put_user(val, rgid) || put_user(val, egid) ||
		    put_user(val, sgid))
			return -EFAULT;
		sg_forensic_log(current->pid, "getresgid", "spoofed", 0);
		return 0;
	}
	return orig_getresgid ? orig_getresgid(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_setuid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	uid_t uid = (uid_t)a0;
	
	if (sg_entry_find_pid_any(current->tgid) && uid == 0) {
		sg_forensic_log(current->pid, "setuid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setuid ? orig_setuid(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_seteuid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	uid_t euid = (uid_t)a0;
	
	if (sg_entry_find_pid_any(current->tgid) && euid == 0) {
		sg_forensic_log(current->pid, "seteuid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_seteuid ? orig_seteuid(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_setgid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	gid_t gid = (gid_t)a0;
	
	if (sg_entry_find_pid_any(current->tgid) && gid == 0) {
		sg_forensic_log(current->pid, "setgid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setgid ? orig_setgid(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_setegid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	gid_t egid = (gid_t)a0;
	
	if (sg_entry_find_pid_any(current->tgid) && egid == 0) {
		sg_forensic_log(current->pid, "setegid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setegid ? orig_setegid(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_setreuid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	uid_t ruid = (uid_t)a0;
	uid_t euid = (uid_t)a1;
	
	if (sg_entry_find_pid_any(current->tgid) && (ruid == 0 || euid == 0)) {
		sg_forensic_log(current->pid, "setreuid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setreuid ? orig_setreuid(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_setregid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	gid_t rgid = (gid_t)a0;
	gid_t egid = (gid_t)a1;
	
	if (sg_entry_find_pid_any(current->tgid) && (rgid == 0 || egid == 0)) {
		sg_forensic_log(current->pid, "setregid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setregid ? orig_setregid(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_setresuid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	uid_t ruid = (uid_t)a0;
	uid_t euid = (uid_t)a1;
	uid_t suid = (uid_t)a2;
	
	if (sg_entry_find_pid_any(current->tgid) && (ruid == 0 || euid == 0 || suid == 0)) {
		sg_forensic_log(current->pid, "setresuid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setresuid ? orig_setresuid(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_setresgid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	gid_t rgid = (gid_t)a0;
	gid_t egid = (gid_t)a1;
	gid_t sgid = (gid_t)a2;
	
	if (sg_entry_find_pid_any(current->tgid) && (rgid == 0 || egid == 0 || sgid == 0)) {
		sg_forensic_log(current->pid, "setresgid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setresgid ? orig_setresgid(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_setfsuid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	uid_t fsuid = (uid_t)a0;
	
	if (sg_entry_find_pid_any(current->tgid) && fsuid == 0) {
		sg_forensic_log(current->pid, "setfsuid", "root_attempt_blocked", 0);
		/*
		 * setfsuid() never returns an errno: it always returns the
		 * previous filesystem uid.  Suppress the change and report the
		 * caller's current value, exactly as a refused assignment does.
		 */
		return from_kuid_munged(current_user_ns(),
					current_cred()->fsuid);
	}
	return orig_setfsuid ? orig_setfsuid(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_setfsgid(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	gid_t fsgid = (gid_t)a0;
	
	if (sg_entry_find_pid_any(current->tgid) && fsgid == 0) {
		sg_forensic_log(current->pid, "setfsgid", "root_attempt_blocked", 0);
		return from_kgid_munged(current_user_ns(),
					current_cred()->fsgid);
	}
	return orig_setfsgid ? orig_setfsgid(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

// ============================================================================
// /proc/pid/status UID/GID Spoofing
// ============================================================================

/*
 * /proc/<pid>/status is a single_open() surface.  Registered filters run
 * after proc_pid_status has produced output but before seq_read copies it to
 * userspace, so in-place rewriting is safe.  We spoof the UID/GID quads and
 * the namespace pid views; replacements are padded with spaces to preserve
 * field alignment.
 */
static void sg_status_spoof_field(char *buf, size_t count, const char *field,
		const char *replacement)
{
	size_t flen = strlen(field);
	char *tp = strnstr(buf, field, count);
	char *val, *end;
	size_t avail, rlen;

	if (!tp)
		return;
	val = tp + flen;
	if (val >= buf + count)
		return;

	/* Value spans up to the next newline. */
	end = val;
	while (end < buf + count && *end != '\n')
		end++;
	avail = end - val;
	rlen = strlen(replacement);
	if (rlen > avail)
		return;
	memcpy(val, replacement, rlen);
	memset(val + rlen, ' ', avail - rlen);
}

static void sg_status_uid_filter(struct seq_file *m)
{
	char uid_str[32];
	char gid_str[32];

	if (!m->buf || !m->count)
		return;

	snprintf(uid_str, sizeof(uid_str), "%d\t%d\t%d\t%d",
		SPOOFED_UID, SPOOFED_UID, SPOOFED_UID, SPOOFED_UID);
	snprintf(gid_str, sizeof(gid_str), "%d\t%d\t%d\t%d",
		SPOOFED_GID, SPOOFED_GID, SPOOFED_GID, SPOOFED_GID);

	sg_status_spoof_field(m->buf, m->count, "Uid:\t", uid_str);
	sg_status_spoof_field(m->buf, m->count, "Gid:\t", gid_str);

	{
		char nbuf[16];

		snprintf(nbuf, sizeof(nbuf), "%d", SPOOFED_UID);
		sg_status_spoof_field(m->buf, m->count, "NStgid:\t", nbuf);
		snprintf(nbuf, sizeof(nbuf), "%d", current->pid);
		sg_status_spoof_field(m->buf, m->count, "NSpid:\t", nbuf);
	}

	sg_forensic_log(current->pid, "proc_status", "spoofed_uid", 0);
}

// ============================================================================
// /proc/pid/cred UID/GID Spoofing (if accessible)
// ============================================================================

static int cred_seq_show_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_entry_find_pid_any(current->tgid)) {
		sg_forensic_log(current->pid, "proc_cred", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Capability Spoofing
// ============================================================================

static int cap_capable_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_entry_find_pid_any(current->tgid)) {
		sg_forensic_log(current->pid, "capable", "probed", 0);
	}
	return 0;
}

static int cap_get_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_entry_find_pid_any(current->tgid)) {
		sg_forensic_log(current->pid, "cap_get", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Kprobe Definitions
// ============================================================================

static int proc_status_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_entry_find_pid_any(current->tgid)) {
		sg_forensic_log(current->pid, "proc_status", "probed", 0);
	}
	return 0;
}

static int proc_pid_stat_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_entry_find_pid_any(current->tgid)) {
		sg_forensic_log(current->pid, "proc_stat", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Initialization
// ============================================================================

int l4_uid_spoof_init(void)
{
	if (g_syms.sys_call_table) {
#ifdef __NR_getuid
		sg_install_hook("l4_getuid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_getuid, hooked_getuid,
				(void **)&orig_getuid);
#endif
#ifdef __NR_geteuid
		sg_install_hook("l4_geteuid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_geteuid, hooked_geteuid,
				(void **)&orig_geteuid);
#endif
#ifdef __NR_getgid
		sg_install_hook("l4_getgid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_getgid, hooked_getgid,
				(void **)&orig_getgid);
#endif
#ifdef __NR_getegid
		sg_install_hook("l4_getegid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_getegid, hooked_getegid,
				(void **)&orig_getegid);
#endif
#ifdef __NR_getresuid
		sg_install_hook("l4_getresuid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_getresuid, hooked_getresuid,
				(void **)&orig_getresuid);
#endif
#ifdef __NR_getresgid
		sg_install_hook("l4_getresgid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_getresgid, hooked_getresgid,
				(void **)&orig_getresgid);
#endif
#ifdef __NR_setuid
		sg_install_hook("l4_setuid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_setuid, hooked_setuid,
				(void **)&orig_setuid);
#endif
#ifdef __NR_seteuid
		sg_install_hook("l4_seteuid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_seteuid, hooked_seteuid,
				(void **)&orig_seteuid);
#endif
#ifdef __NR_setgid
		sg_install_hook("l4_setgid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_setgid, hooked_setgid,
				(void **)&orig_setgid);
#endif
#ifdef __NR_setegid
		sg_install_hook("l4_setegid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_setegid, hooked_setegid,
				(void **)&orig_setegid);
#endif
#ifdef __NR_setreuid
		sg_install_hook("l4_setreuid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_setreuid, hooked_setreuid,
				(void **)&orig_setreuid);
#endif
#ifdef __NR_setregid
		sg_install_hook("l4_setregid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_setregid, hooked_setregid,
				(void **)&orig_setregid);
#endif
#ifdef __NR_setresuid
		sg_install_hook("l4_setresuid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_setresuid, hooked_setresuid,
				(void **)&orig_setresuid);
#endif
#ifdef __NR_setresgid
		sg_install_hook("l4_setresgid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_setresgid, hooked_setresgid,
				(void **)&orig_setresgid);
#endif
#ifdef __NR_setfsuid
		sg_install_hook("l4_setfsuid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_setfsuid, hooked_setfsuid,
				(void **)&orig_setfsuid);
#endif
#ifdef __NR_setfsgid
		sg_install_hook("l4_setfsgid", SG_HOOK_SYSCALL,
				(void *)(long)__NR_setfsgid, hooked_setfsgid,
				(void **)&orig_setfsgid);
#endif
	}

	// Hook proc status for UID/GID spoofing via single_open filter
	sg_proc_single_register_layer(SG_SINGLE_STATUS, HK_FLAG_STATUS,
				      "status_uid", 4, sg_status_uid_filter);

	// Install kprobes
	sg_install_hook("l4_cred", SG_HOOK_KPROBE,
			"proc_cred_show", cred_seq_show_pre_handler, NULL);
	sg_install_hook("l4_cap_capable", SG_HOOK_KPROBE,
			"cap_capable", cap_capable_pre_handler, NULL);
	sg_install_hook("l4_cap_get", SG_HOOK_KPROBE,
			"cap_get", cap_get_pre_handler, NULL);
	sg_install_hook("l4_uid_status", SG_HOOK_KPROBE,
			"proc_pid_status", proc_status_pre_handler, NULL);
	sg_install_hook("l4_uid_stat", SG_HOOK_KPROBE,
			"proc_pid_stat", proc_pid_stat_pre_handler, NULL);

	return 0;
}

void l4_uid_spoof_exit(void)
{
	sg_uninstall_hook("l4_uid_stat");
	sg_uninstall_hook("l4_uid_status");
	sg_uninstall_hook("l4_cap_get");
	sg_uninstall_hook("l4_cap_capable");
	sg_uninstall_hook("l4_cred");
	sg_proc_single_unregister(SG_SINGLE_STATUS, sg_status_uid_filter);
	sg_uninstall_hook("l4_setfsgid");
	sg_uninstall_hook("l4_setfsuid");
	sg_uninstall_hook("l4_setresgid");
	sg_uninstall_hook("l4_setresuid");
	sg_uninstall_hook("l4_setregid");
	sg_uninstall_hook("l4_setreuid");
	sg_uninstall_hook("l4_setegid");
	sg_uninstall_hook("l4_setgid");
	sg_uninstall_hook("l4_seteuid");
	sg_uninstall_hook("l4_setuid");
	sg_uninstall_hook("l4_getresgid");
	sg_uninstall_hook("l4_getresuid");
	sg_uninstall_hook("l4_getegid");
	sg_uninstall_hook("l4_getgid");
	sg_uninstall_hook("l4_geteuid");
	sg_uninstall_hook("l4_getuid");
}