// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 4: Build Property Spoofing
 * 
 * CRITICAL LAYER - Build properties are the primary way apps detect
 * root, unlock status, and modifications. Complete spoofing of all
 * security-relevant properties required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "singularity_core.h"

// ============================================================================
// Build Property Overrides (Stock Pixel/Google Device Profile)
// ============================================================================

struct sg_prop_override {
	const char *key;
	const char *val;
};

static const struct sg_prop_override g_prop_overrides[] = {
	// Build identity
	{ "ro.build.tags", "release-keys" },
	{ "ro.build.type", "user" },
	{ "ro.build.selinux", "1" },
	
	// Security state
	{ "ro.secure", "1" },
	{ "ro.debuggable", "0" },
	{ "ro.adb.secure", "1" },
	
	// Verified boot
	{ "ro.boot.verifiedbootstate", "green" },
	{ "ro.boot.flash.locked", "1" },
	{ "ro.boot.veritymode", "enforcing" },
	{ "ro.boot.warranty_bit", "0" },
	{ "ro.warranty_bit", "0" },
	{ "ro.secureboot.devicelock", "1" },
	{ "ro.secureboot.lockstate", "locked" },
	{ "ro.oem_unlock_supported", "0" },
	
	// Build fingerprint (stock Pixel 7 Pro)
	{ "ro.build.fingerprint", "google/cheetah/cheetah:14/UQ1A.240105.004/11203972:user/release-keys" },
	{ "ro.bootimage.build.fingerprint", "google/cheetah/cheetah:14/UQ1A.240105.004/11203972:user/release-keys" },
	{ "ro.builtin_fingerprint", "google/cheetah/cheetah:14/UQ1A.240105.004/11203972:user/release-keys" },
	
	// Build info
	{ "ro.build.version.sdk", "34" },
	{ "ro.build.version.release", "14" },
	{ "ro.build.version.codename", "REL" },
	{ "ro.build.version.incremental", "11203972" },
	{ "ro.build.date", "Fri Jan 5 00:00:00 UTC 2024" },
	{ "ro.build.date.utc", "1704412800" },
	{ "ro.build.host", "android-build.google.com" },
	{ "ro.build.user", "android-build" },
	
	// Device info
	{ "ro.product.brand", "google" },
	{ "ro.product.name", "cheetah" },
	{ "ro.product.device", "cheetah" },
	{ "ro.product.model", "Pixel 7 Pro" },
	{ "ro.product.manufacturer", "Google" },
	
	// Security patch
	{ "ro.build.version.security_patch", "2024-01-05" },
	{ "ro.build.version.base_os", "" },
	
	// OEM unlock
	{ "ro.oem_unlock_supported", "0" },
	{ "ro.frp.pst", "/dev/block/bootdevice/by-name/frp" },
	
	// Vendor properties
	{ "ro.vendor.build.fingerprint", "google/cheetah/cheetah:14/UQ1A.240105.004/11203972:user/release-keys" },
	{ "ro.vendor.build.security_patch", "2024-01-05" },
};

static int prop_get_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const char *key = (const char *)PT_REGS_ARG0(regs);
	char *value = (char *)PT_REGS_ARG1(regs);
	int i;

	if (sg_forensic_is_ac_pid(current->tgid) && key && value) {
		for (i = 0; i < ARRAY_SIZE(g_prop_overrides); i++) {
			if (strcmp(key, g_prop_overrides[i].key) == 0) {
				strcpy(value, g_prop_overrides[i].val);
				sg_forensic_log(current->pid, "prop_get", g_prop_overrides[i].key, 0);
				return 1;
			}
		}
	}

	return 0;
}

static int prop_get_bool_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const char *key = (const char *)PT_REGS_ARG0(regs);
	bool *value = (bool *)PT_REGS_ARG1(regs);
	bool default_val = (bool)PT_REGS_ARG2(regs);
	int i;

	if (sg_forensic_is_ac_pid(current->tgid) && key && value) {
		for (i = 0; i < ARRAY_SIZE(g_prop_overrides); i++) {
			if (strcmp(key, g_prop_overrides[i].key) == 0) {
				*value = (strcmp(g_prop_overrides[i].val, "1") == 0 ||
					  strcmp(g_prop_overrides[i].val, "true") == 0);
				sg_forensic_log(current->pid, "prop_get_bool", g_prop_overrides[i].key, 0);
				return 1;
			}
		}
	}

	return 0;
}

static int prop_get_int_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const char *key = (const char *)PT_REGS_ARG0(regs);
	int *value = (int *)PT_REGS_ARG1(regs);
	int default_val = (int)PT_REGS_ARG2(regs);
	int i;

	if (sg_forensic_is_ac_pid(current->tgid) && key && value) {
		for (i = 0; i < ARRAY_SIZE(g_prop_overrides); i++) {
			if (strcmp(key, g_prop_overrides[i].key) == 0) {
				*value = kstrtoint(g_prop_overrides[i].val, 10, value) ? default_val : *value;
				sg_forensic_log(current->pid, "prop_get_int", g_prop_overrides[i].key, 0);
				return 1;
			}
		}
	}

	return 0;
}

// ============================================================================
// Property Area Interception
// ============================================================================

static int prop_area_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "prop_area", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Property Enumeration Interception
// ============================================================================

static int prop_enum_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "prop_enum", "probed", 0);
	}
	return 0;
}

static int prop_info_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "prop_info", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Property Service (binder) Interception
// ============================================================================

static int prop_service_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "prop_service", "binder_probed", 0);
	}
	return 0;
}

// ============================================================================
// Kprobe Definitions
// ============================================================================

static struct kprobe prop_get_kp = {
	.symbol_name = "__system_property_get",
	.pre_handler = prop_get_pre_handler,
};

static struct kprobe prop_get_bool_kp = {
	.symbol_name = "__system_property_get_bool",
	.pre_handler = prop_get_bool_pre_handler,
};

static struct kprobe prop_get_int_kp = {
	.symbol_name = "__system_property_get_int",
	.pre_handler = prop_get_int_pre_handler,
};

static struct kprobe prop_area_kp = {
	.symbol_name = "property_area_init",
	.pre_handler = prop_area_pre_handler,
};

static struct kprobe prop_enum_kp = {
	.symbol_name = "property_list",
	.pre_handler = prop_enum_pre_handler,
};

static struct kprobe prop_info_kp = {
	.symbol_name = "property_info",
	.pre_handler = prop_info_pre_handler,
};

static struct kprobe prop_service_kp = {
	.symbol_name = "property_service",
	.pre_handler = prop_service_pre_handler,
};

// ============================================================================
// Property Set Interception (prevent modifications)
 // ============================================================================

static int prop_set_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const char *key = (const char *)PT_REGS_ARG0(regs);
	const char *value = (const char *)PT_REGS_ARG1(regs);

	if (sg_forensic_is_ac_pid(current->tgid) && key) {
		// Log but allow
		sg_forensic_log(current->pid, "prop_set", key, 0);
		
		// Block attempts to modify critical properties
		{
		int i;

		for (i = 0; i < ARRAY_SIZE(g_prop_overrides); i++) {
			if (strcmp(key, g_prop_overrides[i].key) == 0) {
				sg_forensic_log(current->pid, "prop_set", "blocked_critical_prop", 0);
				return 1;
			}
		}
		}
	}

	return 0;
}

static struct kprobe prop_set_kp = {
	.symbol_name = "__system_property_set",
	.pre_handler = prop_set_pre_handler,
};

static struct kprobe prop_add_kp = {
	.symbol_name = "property_add",
	.pre_handler = prop_set_pre_handler,
};

// ============================================================================
// Property Find/Exact Interception
// ============================================================================

static int prop_find_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "prop_find", "probed", 0);
	}
	return 0;
}

static struct kprobe prop_find_kp = {
	.symbol_name = "__system_property_find",
	.pre_handler = prop_find_pre_handler,
};

static struct kprobe prop_get_exact_kp = {
	.symbol_name = "__system_property_get_exact",
	.pre_handler = prop_get_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l4_build_props_init(void)
{
	if (g_syms.sys_call_table) {
		sg_install_hook("l4_prop_get", SG_HOOK_KPROBE,
				"__system_property_get", prop_get_pre_handler, NULL);
		sg_install_hook("l4_prop_get_bool", SG_HOOK_KPROBE,
				"__system_property_get_bool", prop_get_bool_pre_handler, NULL);
		sg_install_hook("l4_prop_get_int", SG_HOOK_KPROBE,
				"__system_property_get_int", prop_get_int_pre_handler, NULL);
		sg_install_hook("l4_prop_set", SG_HOOK_KPROBE,
				"__system_property_set", prop_set_pre_handler, NULL);
		sg_install_hook("l4_prop_add", SG_HOOK_KPROBE,
				"property_add", prop_set_pre_handler, NULL);
		sg_install_hook("l4_prop_find", SG_HOOK_KPROBE,
				"__system_property_find", prop_find_pre_handler, NULL);
		sg_install_hook("l4_prop_get_exact", SG_HOOK_KPROBE,
				"__system_property_get_exact", prop_get_pre_handler, NULL);
		sg_install_hook("l4_prop_area", SG_HOOK_KPROBE,
				"property_area_init", prop_area_pre_handler, NULL);
		sg_install_hook("l4_prop_enum", SG_HOOK_KPROBE,
				"property_list", prop_enum_pre_handler, NULL);
		sg_install_hook("l4_prop_info", SG_HOOK_KPROBE,
				"property_info", prop_info_pre_handler, NULL);
		sg_install_hook("l4_prop_service", SG_HOOK_KPROBE,
				"property_service", prop_service_pre_handler, NULL);
	}

	return ARRAY_SIZE(g_prop_overrides) > 0 ? 0 : -EINVAL;
}

void l4_build_props_exit(void)
{
	sg_uninstall_hook("l4_prop_service");
	sg_uninstall_hook("l4_prop_info");
	sg_uninstall_hook("l4_prop_enum");
	sg_uninstall_hook("l4_prop_area");
	sg_uninstall_hook("l4_prop_get_exact");
	sg_uninstall_hook("l4_prop_find");
	sg_uninstall_hook("l4_prop_add");
	sg_uninstall_hook("l4_prop_set");
	sg_uninstall_hook("l4_prop_get_int");
	sg_uninstall_hook("l4_prop_get_bool");
	sg_uninstall_hook("l4_prop_get");
}