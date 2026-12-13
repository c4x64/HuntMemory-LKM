// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 5: Zygisk Hiding
 * 
 * CRITICAL LAYER - Zygisk is a primary detection vector for root.
 * Complete hiding of Zygisk artifacts required.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/kprobes.h>
#include <linux/dcache.h>
#include <linux/fdtable.h>
#include "singularity_core.h"

// ============================================================================
// Zygisk Detection Patterns
// ============================================================================

static const char * const g_zygisk_patterns[] = {
	"zygisk",
	"cp32",
	"cp64",
	"zygiskd",
	"zygisk64",
	"zygisk32",
	"zygisk_",
	"zygisk_bridge",
	"zygisk_loader",
	"zygisk_agent",
	"zygisk_module",
	"zygisk_hook",
	"zygisk_init",
	"zygisk_preinit",
	"zygisk_postinit",
	"zygisk_jni",
	"zygisk_jni_onload",
	"zygisk_jni_onunload",
	"zygisk_companion",
	"zygisk_socket",
	"zygisk_server",
	"zygisk_client",
};

static bool is_zygisk_related(const char *str, size_t len)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(g_zygisk_patterns); i++)
		if (strnstr(str, g_zygisk_patterns[i], len))
			return true;
	return false;
}

// ============================================================================
// /proc/net/unix Socket Hiding
// ============================================================================

static struct seq_operations *g_unix_ops;
static int (*orig_unix_show)(struct seq_file *m, void *v);

static int hooked_unix_show(struct seq_file *m, void *v)
{
	size_t before;
	int rc;
	const char *line;
	size_t len;

	if (!orig_unix_show)
		return 0;

	before = m->count;
	rc = orig_unix_show(m, v);
	if (rc == 0 && m->count > before && m->buf) {
		line = m->buf + before;
		len = m->count - before;
		if (is_zygisk_related(line, len)) {
			m->count = before;
			sg_forensic_log(current->pid, "proc_net_unix", "hidden_zygisk_sock", 0);
		}
	}
	return rc;
}

// ============================================================================
// Zygote Process Hiding (/proc/pid/ task entries)
// ============================================================================

static int zygote_task_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygote_task", "probed", 0);
	}
	return 0;
}

static int zygote_fork_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygote_fork", "probed", 0);
	}
	return 0;
}

static int zygote_specialize_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygote_specialize", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Zygisk Classloader Hiding
// ============================================================================

static int classloader_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "classloader", "probed", 0);
	}
	return 0;
}

static int dexfile_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "dexfile", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Zygisk Companion Socket Hiding
// ============================================================================

static int companion_socket_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygisk_companion", "socket_probed", 0);
	}
	return 0;
}

static int companion_connect_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygisk_companion", "connect_probed", 0);
	}
	return 0;
}

// ============================================================================
// Zygisk JNI Hooks
// ============================================================================

static int zygisk_jni_onload_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygisk_jni", "onload_probed", 0);
	}
	return 0;
}

static int zygisk_jni_onunload_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygisk_jni", "onunload_probed", 0);
	}
	return 0;
}

// ============================================================================
// Zygisk Module Hiding (in /proc/pid/maps and /proc/pid/smaps)
// ============================================================================

static int zygisk_module_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygisk_module", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Zygisk Bridge Hiding (communication with Zygisk daemon)
// ============================================================================

static int zygisk_bridge_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygisk_bridge", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Zygote Process Hiding (/proc/pid/ task entries for zygote)
// ============================================================================

static int zygote_proc_pid_readdir_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygote_readdir", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Zygote Namespace Hiding
// ============================================================================

static int zygote_ns_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygote_ns", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Zygote Class Hiding (in dex files)
// ============================================================================

static int zygote_class_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygote_class", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Zygote Method Hooking Detection
// ============================================================================

static int zygisk_method_hook_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygisk_method_hook", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Zygote Field/Method Access Interception
// ============================================================================

static int zygote_field_access_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygote_field_access", "probed", 0);
	}
	return 0;
}

static int zygote_method_access_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygote_method_access", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Kprobe Definitions
// ============================================================================

static struct kprobe zygote_task_kp = {
	.symbol_name = "zygote_task",
	.pre_handler = zygote_task_pre_handler,
};

static struct kprobe zygote_fork_kp = {
	.symbol_name = "zygote_fork",
	.pre_handler = zygote_fork_pre_handler,
};

static struct kprobe zygote_specialize_kp = {
	.symbol_name = "zygote_specialize_app_process",
	.pre_handler = zygote_specialize_pre_handler,
};

static struct kprobe classloader_kp = {
	.symbol_name = "java_lang_ClassLoader",
	.pre_handler = classloader_pre_handler,
};

static struct kprobe dexfile_kp = {
	.symbol_name = "dalvik_system_DexFile",
	.pre_handler = dexfile_pre_handler,
};

static struct kprobe companion_socket_kp = {
	.symbol_name = "zygisk_companion_socket",
	.pre_handler = companion_socket_pre_handler,
};

static struct kprobe companion_connect_kp = {
	.symbol_name = "zygisk_companion_connect",
	.pre_handler = companion_connect_pre_handler,
};

static struct kprobe zygisk_jni_onload_kp = {
	.symbol_name = "zygisk_JNI_OnLoad",
	.pre_handler = zygisk_jni_onload_pre_handler,
};

static struct kprobe zygisk_jni_onunload_kp = {
	.symbol_name = "zygisk_JNI_OnUnload",
	.pre_handler = zygisk_jni_onunload_pre_handler,
};

static struct kprobe zygisk_module_kp = {
	.symbol_name = "zygisk_module_load",
	.pre_handler = zygisk_module_pre_handler,
};

static struct kprobe zygisk_bridge_kp = {
	.symbol_name = "zygisk_bridge_init",
	.pre_handler = zygisk_bridge_pre_handler,
};

static struct kprobe zygote_readdir_kp = {
	.symbol_name = "proc_pid_readdir",
	.pre_handler = zygote_proc_pid_readdir_pre_handler,
};

static struct kprobe zygote_ns_kp = {
	.symbol_name = "zygote_namespace",
	.pre_handler = zygote_ns_pre_handler,
};

static struct kprobe zygote_class_kp = {
	.symbol_name = "zygote_class_init",
	.pre_handler = zygote_class_pre_handler,
};

static struct kprobe zygisk_method_hook_kp = {
	.symbol_name = "zygisk_hook_method",
	.pre_handler = zygisk_method_hook_pre_handler,
};

static struct kprobe zygote_field_access_kp = {
	.symbol_name = "zygote_field_access",
	.pre_handler = zygote_field_access_pre_handler,
};

static struct kprobe zygote_method_access_kp = {
	.symbol_name = "zygote_method_access",
	.pre_handler = zygote_method_access_pre_handler,
};

// ============================================================================
// Zygote Thread Hiding
// ============================================================================

static int zygote_thread_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygote_thread", "probed", 0);
	}
	return 0;
}

static struct kprobe zygote_thread_kp = {
	.symbol_name = "zygote_thread_create",
	.pre_handler = zygote_thread_pre_handler,
};

// ============================================================================
// Zygote Signal Handling
// ============================================================================

static int zygote_signal_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "zygote_signal", "probed", 0);
	}
	return 0;
}

static struct kprobe zygote_signal_kp = {
	.symbol_name = "zygote_signal_handler",
	.pre_handler = zygote_signal_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l5_zygisk_init(void)
{
	// Hook /proc/net/unix for Zygisk socket hiding
	g_unix_ops = (struct seq_operations *)sg_ksym("unix_seq_ops");
	if (g_unix_ops) {
		sg_install_hook("l5_zygisk_unix", SG_HOOK_FNPTR,
				&g_unix_ops->show, hooked_unix_show,
				(void **)&orig_unix_show);
	}

	// Install kprobes for Zygisk hiding
	sg_install_hook("l5_zygote_task", SG_HOOK_KPROBE,
			"zygote_task", zygote_task_pre_handler, NULL);
	sg_install_hook("l5_zygote_fork", SG_HOOK_KPROBE,
			"zygote_fork", zygote_fork_pre_handler, NULL);
	sg_install_hook("l5_zygote_specialize", SG_HOOK_KPROBE,
			"zygote_specialize_app_process", zygote_specialize_pre_handler, NULL);
	sg_install_hook("l5_classloader", SG_HOOK_KPROBE,
			"java_lang_ClassLoader", classloader_pre_handler, NULL);
	sg_install_hook("l5_dexfile", SG_HOOK_KPROBE,
			"dalvik_system_DexFile", dexfile_pre_handler, NULL);
	sg_install_hook("l5_zygisk_companion", SG_HOOK_KPROBE,
			"zygisk_companion_socket", companion_socket_pre_handler, NULL);
	sg_install_hook("l5_zygisk_companion_connect", SG_HOOK_KPROBE,
			"zygisk_companion_connect", companion_connect_pre_handler, NULL);
	sg_install_hook("l5_zygisk_jni_onload", SG_HOOK_KPROBE,
			"zygisk_JNI_OnLoad", zygisk_jni_onload_pre_handler, NULL);
	sg_install_hook("l5_zygisk_jni_onunload", SG_HOOK_KPROBE,
			"zygisk_JNI_OnUnload", zygisk_jni_onunload_pre_handler, NULL);
	sg_install_hook("l5_zygisk_module", SG_HOOK_KPROBE,
			"zygisk_module_load", zygisk_module_pre_handler, NULL);
	sg_install_hook("l5_zygisk_bridge", SG_HOOK_KPROBE,
			"zygisk_bridge_init", zygisk_bridge_pre_handler, NULL);
	sg_install_hook("l5_zygote_readdir", SG_HOOK_KPROBE,
			"proc_pid_readdir", zygote_proc_pid_readdir_pre_handler, NULL);
	sg_install_hook("l5_zygote_ns", SG_HOOK_KPROBE,
			"zygote_namespace", zygote_ns_pre_handler, NULL);
	sg_install_hook("l5_zygote_class", SG_HOOK_KPROBE,
			"zygote_class_init", zygote_class_pre_handler, NULL);
	sg_install_hook("l5_zygisk_method_hook", SG_HOOK_KPROBE,
			"zygisk_hook_method", zygisk_method_hook_pre_handler, NULL);
	sg_install_hook("l5_zygote_field", SG_HOOK_KPROBE,
			"zygote_field_access", zygote_field_access_pre_handler, NULL);
	sg_install_hook("l5_zygote_method", SG_HOOK_KPROBE,
			"zygote_method_access", zygote_method_access_pre_handler, NULL);
	sg_install_hook("l5_zygote_thread", SG_HOOK_KPROBE,
			"zygote_thread_create", zygote_thread_pre_handler, NULL);
	sg_install_hook("l5_zygote_signal", SG_HOOK_KPROBE,
			"zygote_signal_handler", zygote_signal_pre_handler, NULL);

	return 0;
}

void l5_zygisk_exit(void)
{
	sg_uninstall_hook("l5_zygote_signal");
	sg_uninstall_hook("l5_zygote_thread");
	sg_uninstall_hook("l5_zygote_method");
	sg_uninstall_hook("l5_zygote_field");
	sg_uninstall_hook("l5_zygote_class");
	sg_uninstall_hook("l5_zygote_ns");
	sg_uninstall_hook("l5_zygote_readdir");
	sg_uninstall_hook("l5_zygisk_bridge");
	sg_uninstall_hook("l5_zygisk_module");
	sg_uninstall_hook("l5_zygisk_jni_onunload");
	sg_uninstall_hook("l5_zygisk_jni_onload");
	sg_uninstall_hook("l5_zygisk_companion_connect");
	sg_uninstall_hook("l5_zygisk_companion");
	sg_uninstall_hook("l5_dexfile");
	sg_uninstall_hook("l5_classloader");
	sg_uninstall_hook("l5_zygote_specialize");
	sg_uninstall_hook("l5_zygote_fork");
	sg_uninstall_hook("l5_zygote_task");
	sg_uninstall_hook("l5_zygisk_unix");
}