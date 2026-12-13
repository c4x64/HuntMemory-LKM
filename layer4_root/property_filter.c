// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "singularity_core.h"

static const struct {
	const char *key;
	const char *val;
} g_root_props[] = {
	{ "ro.debuggable", "0" },
	{ "ro.secure", "1" },
	{ "ro.build.type", "user" },
	{ "ro.build.tags", "release-keys" },
	{ "ro.build.selinux", "1" },
	{ "ro.boot.verifiedbootstate", "green" },
	{ "ro.boot.flash.locked", "1" },
	{ "ro.boot.veritymode", "enforcing" },
	{ "ro.warranty_bit", "0" },
	{ "ro.secureboot.devicelock", "1" },
	{ "ro.secureboot.lockstate", "locked" },
	{ "ro.oem_unlock_supported", "0" },
	{ "ro.adb.secure", "1" },
	{ "ro.adb.debuggable", "0" },
};

static int property_get_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const char *key = (const char *)PT_REGS_ARG0(regs);
	char *value = (char *)PT_REGS_ARG1(regs);
	int i;

	if (sg_forensic_is_ac_pid(current->tgid) && key && value) {
		for (i = 0; i < ARRAY_SIZE(g_root_props); i++) {
			if (strcmp(key, g_root_props[i].key) == 0) {
				strcpy(value, g_root_props[i].val);
				sg_forensic_log(current->pid, "property_get", g_root_props[i].key, 0);
				return 1;
			}
		}
	}

	return 0;
}

static int property_get_bool_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const char *key = (const char *)PT_REGS_ARG0(regs);
	bool *value = (bool *)PT_REGS_ARG1(regs);
	bool default_val = (bool)PT_REGS_ARG2(regs);
	int i;

	if (sg_forensic_is_ac_pid(current->tgid) && key && value) {
		for (i = 0; i < ARRAY_SIZE(g_root_props); i++) {
			if (strcmp(key, g_root_props[i].key) == 0) {
				*value = (strcmp(g_root_props[i].val, "1") == 0 ||
					  strcmp(g_root_props[i].val, "true") == 0);
				sg_forensic_log(current->pid, "property_get_bool", g_root_props[i].key, 0);
				return 1;
			}
		}
	}

	return 0;
}

static int property_get_int_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const char *key = (const char *)PT_REGS_ARG0(regs);
	int *value = (int *)PT_REGS_ARG1(regs);
	int default_val = (int)PT_REGS_ARG2(regs);
	int i;

	if (sg_forensic_is_ac_pid(current->tgid) && key && value) {
		for (i = 0; i < ARRAY_SIZE(g_root_props); i++) {
			if (strcmp(key, g_root_props[i].key) == 0) {
				*value = kstrtoint(g_root_props[i].val, 10, value) ? default_val : *value;
				sg_forensic_log(current->pid, "property_get_int", g_root_props[i].key, 0);
				return 1;
			}
		}
	}

	return 0;
}

static struct kprobe prop_get_kp = {
	.symbol_name = "__system_property_get",
	.pre_handler = property_get_pre_handler,
};

static struct kprobe prop_get_bool_kp = {
	.symbol_name = "__system_property_get_bool",
	.pre_handler = property_get_bool_pre_handler,
};

static struct kprobe prop_get_int_kp = {
	.symbol_name = "__system_property_get_int",
	.pre_handler = property_get_int_pre_handler,
};

int l4_property_filter_init(void)
{
	if (g_syms.sys_call_table) {
		sg_install_hook("l4_property_get", SG_HOOK_KPROBE,
				"__system_property_get", property_get_pre_handler, NULL);
		sg_install_hook("l4_property_get_bool", SG_HOOK_KPROBE,
				"__system_property_get_bool", property_get_bool_pre_handler, NULL);
		sg_install_hook("l4_property_get_int", SG_HOOK_KPROBE,
				"__system_property_get_int", property_get_int_pre_handler, NULL);
	}
	return ARRAY_SIZE(g_root_props) > 0 ? 0 : -EINVAL;
}

void l4_property_filter_exit(void)
{
	sg_uninstall_hook("l4_property_get_int");
	sg_uninstall_hook("l4_property_get_bool");
	sg_uninstall_hook("l4_property_get");
}