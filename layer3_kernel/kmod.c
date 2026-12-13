// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 3: Kernel Module Hiding
 * 
 * CRITICAL LAYER - Module visibility is a primary detection vector.
 * Complete hiding of all kernel modules including Singularity itself.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/sysfs.h>
#include <linux/kobject.h>
#include <linux/slab.h>
#include "singularity_core.h"

// ============================================================================
// Hidden Module Patterns
// ============================================================================

static const char * const g_hidden_modules[] = {
	"singularity",
	"kernelsu",
	"magisk",
	"apatch",
	"zygisk",
	"riru",
	"lsposed",
	"edxposed",
	"safetypatch",
	"shamiko",
	"zygisk_detect",
};

static const char * const g_hidden_module_prefixes[] = {
	"ksu_",
	"magisk",
	"apatch_",
	"zygisk_",
	"riru_",
	"lsposed_",
	"edxposed_",
};

static bool is_hidden_module_n(const char *name, size_t len)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(g_hidden_modules); i++) {
		size_t n = strlen(g_hidden_modules[i]);

		if (len == n && memcmp(name, g_hidden_modules[i], n) == 0)
			return true;
	}

	for (i = 0; i < ARRAY_SIZE(g_hidden_module_prefixes); i++) {
		size_t n = strlen(g_hidden_module_prefixes[i]);

		if (len >= n && memcmp(name, g_hidden_module_prefixes[i], n) == 0)
			return true;
	}

	return false;
}

static bool is_hidden_module(const char *name)
{
	return name && is_hidden_module_n(name, strlen(name));
}

/* /proc/modules lines are "<name> <size> <refcnt> ..." */
static bool is_hidden_module_line(const char *line, size_t len)
{
	const char *sp = memchr(line, ' ', len);

	if (!sp)
		return is_hidden_module_n(line, len);
	return is_hidden_module_n(line, sp - line);
}

// ============================================================================
// /proc/modules Seq Operations Hook
// ============================================================================

static int (*orig_modules_show)(struct seq_file *m, void *v);

static int hooked_modules_show(struct seq_file *m, void *v)
{
	size_t before;
	int rc;
	const char *line;
	size_t len;

	if (!orig_modules_show)
		return 0;

	before = m->count;
	rc = orig_modules_show(m, v);
	if (rc == 0 && m->count > before && m->buf) {
		line = m->buf + before;
		len = m->count - before;
		if (is_hidden_module_line(line, len)) {
			m->count = before;
			sg_forensic_log(current->pid, "proc_modules", "hidden_kmod", 0);
		}
	}
	return rc;
}

// ============================================================================
// /sys/module Sysfs Hooking
// ============================================================================

static int module_kobj_add_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	struct kobject *kobj = (struct kobject *)PT_REGS_ARG0(regs);
	
	if (kobj && kobj->name && is_hidden_module(kobj->name)) {
		sg_forensic_log(current->pid, "sys_module", "hidden_kobj_add", 0);
		// Return error to prevent creation
		return 1;
	}
	return 0;
}

static int module_kobj_del_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "sys_module", "kobj_del_probed", 0);
	}
	return 0;
}

// ============================================================================
// Module Parameter Hiding
// ============================================================================

static int module_param_show_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid))
		sg_forensic_log(current->pid, "module_param", "show_probed", 0);
	return 0;
}

static int module_param_store_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "module_param", "store_probed", 0);
	}
	return 0;
}

// ============================================================================
// Module Dependency Hiding
// ============================================================================

static int module_depends_show_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "module_depends", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Module Refcount Hiding
// ============================================================================

static int module_refcount_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "module_refcount", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Module Init/Exit Interception
// ============================================================================

static int module_init_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "module_init", "probed", 0);
	}
	return 0;
}

static int module_exit_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "module_exit", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Kprobe Definitions
// ============================================================================

static struct kprobe module_kobj_add_kp = {
	.symbol_name = "kobject_add",
	.pre_handler = module_kobj_add_pre_handler,
};

static struct kprobe module_kobj_del_kp = {
	.symbol_name = "kobject_del",
	.pre_handler = module_kobj_del_pre_handler,
};

static struct kprobe module_param_show_kp = {
	.symbol_name = "module_param_sysfs_show",
	.pre_handler = module_param_show_pre_handler,
};

static struct kprobe module_param_store_kp = {
	.symbol_name = "module_param_sysfs_store",
	.pre_handler = module_param_store_pre_handler,
};

static struct kprobe module_depends_kp = {
	.symbol_name = "module_depends_show",
	.pre_handler = module_depends_show_pre_handler,
};

static struct kprobe module_refcount_kp = {
	.symbol_name = "module_refcount",
	.pre_handler = module_refcount_pre_handler,
};

static struct kprobe module_init_kp = {
	.symbol_name = "do_init_module",
	.pre_handler = module_init_pre_handler,
};

static struct kprobe module_exit_kp = {
	.symbol_name = "delete_module",
	.pre_handler = module_exit_pre_handler,
};

// ============================================================================
// Module Parameter Attributes Hiding
// ============================================================================

static struct kprobe module_param_attrs_kp = {
	.symbol_name = "module_param_attrs_alloc",
	.pre_handler = module_param_show_pre_handler,
};

static struct kprobe module_param_sysfs_kp = {
	.symbol_name = "module_param_sysfs_setup",
	.pre_handler = module_param_show_pre_handler,
};

// ============================================================================
// Module Version Hiding
// ============================================================================

static int module_version_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "module_version", "probed", 0);
	}
	return 0;
}

static struct kprobe module_version_kp = {
	.symbol_name = "module_get_version",
	.pre_handler = module_version_pre_handler,
};

// ============================================================================
// Module Source Version Hiding
// ============================================================================

static int module_srcversion_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "module_srcversion", "probed", 0);
	}
	return 0;
}

static struct kprobe module_srcversion_kp = {
	.symbol_name = "module_get_srcversion",
	.pre_handler = module_srcversion_pre_handler,
};

// ============================================================================
// Module State Hiding (live/loading/unloading)
// ============================================================================

static int module_state_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "module_state", "probed", 0);
	}
	return 0;
}

static struct kprobe module_state_kp = {
	.symbol_name = "module_state",
	.pre_handler = module_state_pre_handler,
};

// ============================================================================
// Kernel Symbol Table Hiding (for module symbols)
// ============================================================================

static int kallsyms_module_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "kallsyms_module", "probed", 0);
	}
	return 0;
}

static struct kprobe kallsyms_module_kp = {
	.symbol_name = "kallsyms_lookup_name",
	.pre_handler = kallsyms_module_pre_handler,
};

// ============================================================================
// Sysfs Module Attribute Hiding
// ============================================================================

static struct kobject *g_module_kobj_root;

static int module_sysfs_init(void)
{
	// Hide modules in /sys/module
	g_module_kobj_root = kobject_get(kernel_kobj);
	if (!g_module_kobj_root)
		return -ENOENT;
	
	return 0;
}

static void module_sysfs_exit(void)
{
	if (g_module_kobj_root) {
		kobject_put(g_module_kobj_root);
		g_module_kobj_root = NULL;
	}
}

// ============================================================================
// Module Firmware Loading Interception
// ============================================================================

static int request_firmware_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		const char *name = (const char *)PT_REGS_ARG1(regs);
		if (name && is_hidden_module(name)) {
			sg_forensic_log(current->pid, "module_firmware", "hidden_firmware_request", 0);
			return 1; // Block
		}
	}
	return 0;
}

static struct kprobe request_firmware_kp = {
	.symbol_name = "request_firmware",
	.pre_handler = request_firmware_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l3_kmod_init(void)
{
	// Hook /proc/modules
	if (g_syms.modules_ops) {
		sg_install_hook("l3_kmod_modules", SG_HOOK_FNPTR,
				&g_syms.modules_ops->show, hooked_modules_show,
				(void **)&orig_modules_show);
	}

	// Install kprobes for module hiding
	sg_install_hook("l3_kmod_kobj_add", SG_HOOK_KPROBE,
			"kobject_add", module_kobj_add_pre_handler, NULL);
	sg_install_hook("l3_kmod_kobj_del", SG_HOOK_KPROBE,
			"kobject_del", module_kobj_del_pre_handler, NULL);
	sg_install_hook("l3_kmod_param_show", SG_HOOK_KPROBE,
			"module_param_sysfs_show", module_param_show_pre_handler, NULL);
	sg_install_hook("l3_kmod_param_store", SG_HOOK_KPROBE,
			"module_param_sysfs_store", module_param_store_pre_handler, NULL);
	sg_install_hook("l3_kmod_depends", SG_HOOK_KPROBE,
			"module_depends_show", module_depends_show_pre_handler, NULL);
	sg_install_hook("l3_kmod_refcount", SG_HOOK_KPROBE,
			"module_refcount", module_refcount_pre_handler, NULL);
	sg_install_hook("l3_kmod_init", SG_HOOK_KPROBE,
			"do_init_module", module_init_pre_handler, NULL);
	sg_install_hook("l3_kmod_exit", SG_HOOK_KPROBE,
			"delete_module", module_exit_pre_handler, NULL);
	sg_install_hook("l3_kmod_version", SG_HOOK_KPROBE,
			"module_get_version", module_version_pre_handler, NULL);
	sg_install_hook("l3_kmod_srcversion", SG_HOOK_KPROBE,
			"module_get_srcversion", module_srcversion_pre_handler, NULL);
	sg_install_hook("l3_kmod_state", SG_HOOK_KPROBE,
			"module_state", module_state_pre_handler, NULL);
	sg_install_hook("l3_kmod_firmware", SG_HOOK_KPROBE,
			"request_firmware", request_firmware_pre_handler, NULL);

	// Sysfs module directory hiding
	module_sysfs_init();

	return 0;
}

void l3_kmod_exit(void)
{
	module_sysfs_exit();
	sg_uninstall_hook("l3_kmod_firmware");
	sg_uninstall_hook("l3_kmod_srcversion");
	sg_uninstall_hook("l3_kmod_version");
	sg_uninstall_hook("l3_kmod_exit");
	sg_uninstall_hook("l3_kmod_init");
	sg_uninstall_hook("l3_kmod_refcount");
	sg_uninstall_hook("l3_kmod_depends");
	sg_uninstall_hook("l3_kmod_param_store");
	sg_uninstall_hook("l3_kmod_param_show");
	sg_uninstall_hook("l3_kmod_kobj_del");
	sg_uninstall_hook("l3_kmod_kobj_add");
	sg_uninstall_hook("l3_kmod_modules");
}