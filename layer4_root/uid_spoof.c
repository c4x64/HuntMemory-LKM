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

static asmlinkage long hooked_getuid(const struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid))
		return SPOOFED_UID;
	return orig_getuid ? orig_getuid(regs) : 0;
}

static asmlinkage long hooked_geteuid(const struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid))
		return SPOOFED_UID;
	return orig_geteuid ? orig_geteuid(regs) : 0;
}

static asmlinkage long hooked_getgid(const struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid))
		return SPOOFED_GID;
	return orig_getgid ? orig_getgid(regs) : 0;
}

static asmlinkage long hooked_getegid(const struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid))
		return SPOOFED_GID;
	return orig_getegid ? orig_getegid(regs) : 0;
}

static asmlinkage long hooked_getresuid(const struct pt_regs *regs)
{
	uid_t __user *ruid = (uid_t __user *)PT_REGS_ARG0(regs);
	uid_t __user *euid = (uid_t __user *)PT_REGS_ARG1(regs);
	uid_t __user *suid = (uid_t __user *)PT_REGS_ARG2(regs);

	if (sg_forensic_is_ac_pid(current->tgid)) {
		if (ruid && copy_to_user(ruid, &(uid_t){SPOOFED_UID}, sizeof(uid_t)))
			;
		if (euid && copy_to_user(euid, &(uid_t){SPOOFED_UID}, sizeof(uid_t)))
			;
		if (suid && copy_to_user(suid, &(uid_t){SPOOFED_UID}, sizeof(uid_t)))
			;
		sg_forensic_log(current->pid, "getresuid", "spoofed", 0);
		return 0;
	}
	return orig_getresuid ? orig_getresuid(regs) : -ENOSYS;
}

static asmlinkage long hooked_getresgid(const struct pt_regs *regs)
{
	gid_t __user *rgid = (gid_t __user *)PT_REGS_ARG0(regs);
	gid_t __user *egid = (gid_t __user *)PT_REGS_ARG1(regs);
	gid_t __user *sgid = (gid_t __user *)PT_REGS_ARG2(regs);

	if (sg_forensic_is_ac_pid(current->tgid)) {
		if (rgid && copy_to_user(rgid, &(gid_t){SPOOFED_GID}, sizeof(gid_t)))
			;
		if (egid && copy_to_user(egid, &(gid_t){SPOOFED_GID}, sizeof(gid_t)))
			;
		if (sgid && copy_to_user(sgid, &(gid_t){SPOOFED_GID}, sizeof(gid_t)))
			;
		sg_forensic_log(current->pid, "getresgid", "spoofed", 0);
		return 0;
	}
	return orig_getresgid ? orig_getresgid(regs) : -ENOSYS;
}

static asmlinkage long hooked_setuid(const struct pt_regs *regs)
{
	uid_t uid = (uid_t)PT_REGS_ARG0(regs);
	
	if (sg_forensic_is_ac_pid(current->tgid) && uid == 0) {
		sg_forensic_log(current->pid, "setuid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setuid ? orig_setuid(regs) : -ENOSYS;
}

static asmlinkage long hooked_seteuid(const struct pt_regs *regs)
{
	uid_t euid = (uid_t)PT_REGS_ARG0(regs);
	
	if (sg_forensic_is_ac_pid(current->tgid) && euid == 0) {
		sg_forensic_log(current->pid, "seteuid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_seteuid ? orig_seteuid(regs) : -ENOSYS;
}

static asmlinkage long hooked_setgid(const struct pt_regs *regs)
{
	gid_t gid = (gid_t)PT_REGS_ARG0(regs);
	
	if (sg_forensic_is_ac_pid(current->tgid) && gid == 0) {
		sg_forensic_log(current->pid, "setgid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setgid ? orig_setgid(regs) : -ENOSYS;
}

static asmlinkage long hooked_setegid(const struct pt_regs *regs)
{
	gid_t egid = (gid_t)PT_REGS_ARG0(regs);
	
	if (sg_forensic_is_ac_pid(current->tgid) && egid == 0) {
		sg_forensic_log(current->pid, "setegid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setegid ? orig_setegid(regs) : -ENOSYS;
}

static asmlinkage long hooked_setreuid(const struct pt_regs *regs)
{
	uid_t ruid = (uid_t)PT_REGS_ARG0(regs);
	uid_t euid = (uid_t)PT_REGS_ARG1(regs);
	
	if (sg_forensic_is_ac_pid(current->tgid) && (ruid == 0 || euid == 0)) {
		sg_forensic_log(current->pid, "setreuid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setreuid ? orig_setreuid(regs) : -ENOSYS;
}

static asmlinkage long hooked_setregid(const struct pt_regs *regs)
{
	gid_t rgid = (gid_t)PT_REGS_ARG0(regs);
	gid_t egid = (gid_t)PT_REGS_ARG1(regs);
	
	if (sg_forensic_is_ac_pid(current->tgid) && (rgid == 0 || egid == 0)) {
		sg_forensic_log(current->pid, "setregid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setregid ? orig_setregid(regs) : -ENOSYS;
}

static asmlinkage long hooked_setresuid(const struct pt_regs *regs)
{
	uid_t ruid = (uid_t)PT_REGS_ARG0(regs);
	uid_t euid = (uid_t)PT_REGS_ARG1(regs);
	uid_t suid = (uid_t)PT_REGS_ARG2(regs);
	
	if (sg_forensic_is_ac_pid(current->tgid) && (ruid == 0 || euid == 0 || suid == 0)) {
		sg_forensic_log(current->pid, "setresuid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setresuid ? orig_setresuid(regs) : -ENOSYS;
}

static asmlinkage long hooked_setresgid(const struct pt_regs *regs)
{
	gid_t rgid = (gid_t)PT_REGS_ARG0(regs);
	gid_t egid = (gid_t)PT_REGS_ARG1(regs);
	gid_t sgid = (gid_t)PT_REGS_ARG2(regs);
	
	if (sg_forensic_is_ac_pid(current->tgid) && (rgid == 0 || egid == 0 || sgid == 0)) {
		sg_forensic_log(current->pid, "setresgid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setresgid ? orig_setresgid(regs) : -ENOSYS;
}

static asmlinkage long hooked_setfsuid(const struct pt_regs *regs)
{
	uid_t fsuid = (uid_t)PT_REGS_ARG0(regs);
	
	if (sg_forensic_is_ac_pid(current->tgid) && fsuid == 0) {
		sg_forensic_log(current->pid, "setfsuid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setfsuid ? orig_setfsuid(regs) : -ENOSYS;
}

static asmlinkage long hooked_setfsgid(const struct pt_regs *regs)
{
	gid_t fsgid = (gid_t)PT_REGS_ARG0(regs);
	
	if (sg_forensic_is_ac_pid(current->tgid) && fsgid == 0) {
		sg_forensic_log(current->pid, "setfsgid", "root_attempt_blocked", 0);
		return -EPERM;
	}
	return orig_setfsgid ? orig_setfsgid(regs) : -ENOSYS;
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
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "proc_cred", "probed", 0);
	}
	return 0;
}

static struct kprobe cred_seq_show_kp = {
	.symbol_name = "proc_cred_show",
	.pre_handler = cred_seq_show_pre_handler,
};

// ============================================================================
// Capability Spoofing
// ============================================================================

static int cap_capable_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "capable", "probed", 0);
	}
	return 0;
}

static int cap_get_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "cap_get", "probed", 0);
	}
	return 0;
}

static struct kprobe cap_capable_kp = {
	.symbol_name = "cap_capable",
	.pre_handler = cap_capable_pre_handler,
};

static struct kprobe cap_get_kp = {
	.symbol_name = "cap_get",
	.pre_handler = cap_get_pre_handler,
};

// ============================================================================
// Kprobe Definitions
// ============================================================================

static int proc_status_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "proc_status", "probed", 0);
	}
	return 0;
}

static int proc_pid_stat_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "proc_stat", "probed", 0);
	}
	return 0;
}

static struct kprobe proc_status_kp = {
	.symbol_name = "proc_pid_status",
	.pre_handler = proc_status_pre_handler,
};

static struct kprobe proc_stat_kp = {
	.symbol_name = "proc_pid_stat",
	.pre_handler = proc_pid_stat_pre_handler,
};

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