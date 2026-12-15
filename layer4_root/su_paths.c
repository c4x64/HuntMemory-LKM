// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/cred.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <uapi/asm/unistd.h>
#include "singularity_core.h"

int l4_mounts_init(void);
void l4_mounts_exit(void);
int l4_data_adb_init(void);
void l4_data_adb_exit(void);
int l4_uid_spoof_init(void);
void l4_uid_spoof_exit(void);
int l4_build_props_init(void);
void l4_build_props_exit(void);
int l4_root_procs_init(void);
void l4_root_procs_exit(void);
int l4_fstab_install(void);
void l4_fstab_uninstall(void);
int l4_exe_install(void);
void l4_exe_uninstall(void);
int l4_property_filter_init(void);
void l4_property_filter_exit(void);
int l4_package_filter_init(void);
void l4_package_filter_exit(void);

static const char * const g_su_paths[] = {
	"/system/bin/su",
	"/system/xbin/su",
	"/sbin/su",
	"/vendor/bin/su",
	"/su/bin/su",
	"/data/local/xbin/su",
	"/data/local/bin/su",
	"/data/local/su",
	"/system/bin/.ext/.su",
	"/system/usr/we-need-root/su",
};

static sg_syscall_fn_t orig_faccessat;

/*
 * Android application uids start at 10000; the adb shell is 2000 and the root
 * manager is 0.  Hiding su from every caller makes the device unrootable the
 * moment the module loads, because an unprivileged shell has to exec
 * /system/bin/su to become root.  Restrict the lie to app processes, which is
 * where existence probes run, and leave the root path intact.
 */
#define SG_AID_APP_START 10000

static bool hide_from_caller(void)
{
	return __kuid_val(current_cred()->uid) >= SG_AID_APP_START;
}

static bool is_su_path(const char *path)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(g_su_paths); i++) {
		if (strcmp(path, g_su_paths[i]) == 0)
			return true;
	}
	return false;
}

static asmlinkage long hooked_faccessat(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	char kpath[SG_PATH_MAX];
	const char __user *upath = (const char __user *)a1;

	if (upath && hide_from_caller() &&
	    strncpy_from_user(kpath, upath, sizeof(kpath)) > 0) {
		kpath[sizeof(kpath) - 1] = '\0';
		if (is_su_path(kpath)) {
			sg_forensic_log(current->pid, "faccessat", kpath, -ENOENT);
			return -ENOENT;
		}
	}
	return orig_faccessat ? orig_faccessat(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

int l4_root_init(void)
{
	if (g_syms.sys_call_table) {
#ifdef __NR_faccessat
		sg_install_hook("l4_su_faccessat", SG_HOOK_SYSCALL,
				(void *)(long)__NR_faccessat, hooked_faccessat,
				(void **)&orig_faccessat);
#endif
	}
	l4_mounts_init();
	l4_data_adb_init();
	l4_uid_spoof_init();
	l4_build_props_init();
	l4_root_procs_init();
	l4_fstab_install();
	l4_exe_install();
	l4_property_filter_init();
	l4_package_filter_init();
	return 0;
}

void l4_root_exit(void)
{
	l4_package_filter_exit();
	l4_property_filter_exit();
	l4_exe_uninstall();
	l4_fstab_uninstall();
	l4_root_procs_exit();
	l4_build_props_exit();
	l4_uid_spoof_exit();
	l4_data_adb_exit();
	l4_mounts_exit();
	sg_uninstall_hook("l4_su_faccessat");
}

void l4_root_on_inject(struct sg_entry *e)
{
	if (e)
		e->layer_state |= (1U << 4);
}

void l4_root_on_exit(struct sg_entry *e)
{
	if (e)
		e->layer_state &= ~(1U << 4);
}
