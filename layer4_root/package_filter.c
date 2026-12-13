// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 4: Package Manager Hiding
 * 
 * CRITICAL LAYER - Package manager queries reveal root management apps.
 * Complete hiding of all root management packages required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "singularity_core.h"

// ============================================================================
// Hidden Package Patterns
// ============================================================================

static const char * const g_hidden_packages[] = {
	// Magisk
	"com.topjohnwu.magisk",
	"com.topjohnwu.magiskhide",
	"com.topjohnwu.magiskmanager",
	
	// KernelSU
	"me.weishu.kernelsu",
	"me.weishu.kernelsu.manager",
	
	// APatch
	"com.apatch.app",
	"com.zhilis.apatch",
	"com.zhulis.apatch",
	
	// Zygisk
	"com.zygisk",
	"com.zygisk.manager",
	
	// Riru
	"com.riru",
	"com.riru.modules",
	
	// LSPosed
	"org.lsposed.lspatch",
	"org.lsposed.manager",
	
	// EdXposed
	"io.edxposed.manager",
	"io.edxposed.module",
	
	// SafetyNet/Play Integrity bypass
	"com.google.android.gms.safetynet",
	"com.google.android.play.integrity",
	
	// SuperSU
	"eu.chainfire.supersu",
	"com.koushikdutta.superuser",
	
	// Other root tools
	"com.koushikdutta.rommanager",
	"com.koushikdutta.superuser",
	"com.noshufou.android.su",
	"com.thirdparty.superuser",
};

static bool is_hidden_package(const char *name)
{
	if (!name)
		return false;
	{
	int i;

	for (i = 0; i < ARRAY_SIZE(g_hidden_packages); i++) {
		if (strcmp(name, g_hidden_packages[i]) == 0)
			return true;
		// Also check prefixes
		if (strncmp(name, g_hidden_packages[i], strlen(g_hidden_packages[i])) == 0)
			return true;
	}
	}
	return false;
}

// ============================================================================
// Package Manager Service Interception
// ============================================================================

static int package_manager_get_info_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const char __user *pkg_name = (const char __user *)PT_REGS_ARG0(regs);
	char name[256];

	if (!sg_forensic_is_ac_pid(current->tgid) || !pkg_name)
		return 0;

	if (strncpy_from_user(name, pkg_name, sizeof(name)) > 0) {
		if (is_hidden_package(name)) {
			sg_forensic_log(current->pid, "package_manager", "hidden_package_info", 0);
			return 1; // Block
		}
	}
	return 0;
}

static int package_manager_get_installed_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const char __user *pkg_name = (const char __user *)PT_REGS_ARG0(regs);
	char name[256];

	if (!sg_forensic_is_ac_pid(current->tgid) || !pkg_name)
		return 0;

	if (strncpy_from_user(name, pkg_name, sizeof(name)) > 0) {
		if (is_hidden_package(name)) {
			sg_forensic_log(current->pid, "package_manager", "hidden_package_installed", 0);
			return 1; // Block
		}
	}
	return 0;
}

static int package_manager_query_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "package_manager", "query_probed", 0);
	}
	return 0;
}

// ============================================================================
// Package Installation/Uninstallation Interception
// ============================================================================

static int package_install_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "package_install", "probed", 0);
	}
	return 0;
}

static int package_delete_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const char __user *pkg_name = (const char __user *)PT_REGS_ARG0(regs);
	char name[256];

	if (!sg_forensic_is_ac_pid(current->tgid) || !pkg_name)
		return 0;

	if (strncpy_from_user(name, pkg_name, sizeof(name)) > 0) {
		if (is_hidden_package(name)) {
			sg_forensic_log(current->pid, "package_delete", "hidden_package_delete", 0);
			return 1; // Block
		}
	}
	return 0;
}

// ============================================================================
// Application Info Interception
// ============================================================================

static int app_info_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const char __user *pkg_name = (const char __user *)PT_REGS_ARG0(regs);
	char name[256];

	if (!sg_forensic_is_ac_pid(current->tgid) || !pkg_name)
		return 0;

	if (strncpy_from_user(name, pkg_name, sizeof(name)) > 0) {
		if (is_hidden_package(name)) {
			sg_forensic_log(current->pid, "app_info", "hidden_package", 0);
			return 1; // Block
		}
	}
	return 0;
}

// ============================================================================
// Package Signature Verification Interception
// ============================================================================

static int package_signature_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "package_signature", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Binder Transaction Interception for PackageManager
// ============================================================================

static int binder_pm_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Parse binder transaction to identify PackageManager calls
	// The transaction data contains the interface descriptor
	sg_forensic_log(current->pid, "packagemanager_binder", "tx_intercepted", 0);
	return 0;
}

// ============================================================================
// Kprobe Definitions
// ============================================================================

static struct kprobe pkg_mgr_get_info_kp = {
	.symbol_name = "package_manager_get_package_info",
	.pre_handler = package_manager_get_info_pre_handler,
};

static struct kprobe pkg_mgr_get_installed_kp = {
	.symbol_name = "package_manager_is_package_installed",
	.pre_handler = package_manager_get_installed_pre_handler,
};

static struct kprobe pkg_mgr_query_kp = {
	.symbol_name = "package_manager_query",
	.pre_handler = package_manager_query_pre_handler,
};

static struct kprobe pkg_install_kp = {
	.symbol_name = "package_manager_install_package",
	.pre_handler = package_install_pre_handler,
};

static struct kprobe pkg_delete_kp = {
	.symbol_name = "package_manager_delete_package",
	.pre_handler = package_delete_pre_handler,
};

static struct kprobe app_info_kp = {
	.symbol_name = "get_application_info",
	.pre_handler = app_info_pre_handler,
};

static struct kprobe pkg_signature_kp = {
	.symbol_name = "package_manager_get_package_signatures",
	.pre_handler = package_signature_pre_handler,
};

static struct kprobe binder_pm_kp = {
	.symbol_name = "binder_transaction",
	.pre_handler = binder_pm_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l4_package_filter_init(void)
{
	if (g_syms.sys_call_table) {
		sg_install_hook("l4_package_mgr_info", SG_HOOK_KPROBE,
				"package_manager_get_package_info", package_manager_get_info_pre_handler, NULL);
		sg_install_hook("l4_package_mgr_installed", SG_HOOK_KPROBE,
				"package_manager_is_package_installed", package_manager_get_installed_pre_handler, NULL);
		sg_install_hook("l4_package_mgr_query", SG_HOOK_KPROBE,
				"package_manager_query", package_manager_query_pre_handler, NULL);
		sg_install_hook("l4_package_install", SG_HOOK_KPROBE,
				"package_manager_install_package", package_install_pre_handler, NULL);
		sg_install_hook("l4_package_delete", SG_HOOK_KPROBE,
				"package_manager_delete_package", package_delete_pre_handler, NULL);
		sg_install_hook("l4_app_info", SG_HOOK_KPROBE,
				"get_application_info", app_info_pre_handler, NULL);
		sg_install_hook("l4_pkg_signature", SG_HOOK_KPROBE,
				"package_manager_get_package_signatures", package_signature_pre_handler, NULL);
		sg_install_hook("l4_binder_pm", SG_HOOK_KPROBE,
				"binder_transaction", binder_pm_pre_handler, NULL);
	}
	return 0;
}

void l4_package_filter_exit(void)
{
	sg_uninstall_hook("l4_binder_pm");
	sg_uninstall_hook("l4_pkg_signature");
	sg_uninstall_hook("l4_app_info");
	sg_uninstall_hook("l4_package_delete");
	sg_uninstall_hook("l4_package_install");
	sg_uninstall_hook("l4_package_mgr_query");
	sg_uninstall_hook("l4_package_mgr_installed");
	sg_uninstall_hook("l4_package_mgr_info");
}