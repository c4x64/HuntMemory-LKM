// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/errno.h>
#include "singularity_core.h"

static int g_init_stage;

int sg_orchestrator_init(void)
{
	int ret;

	sg_module_params_init();

	g_init_stage = 0;

	/* Stage 1: Shared infrastructure */
	ret = sg_symbol_resolver_init();
	if (ret < 0)
		return ret;
	sg_entry_registry_init();
	sg_forensic_init();

	/* Per-open seq_file filtering must be ready before any layer registers. */
	ret = sg_proc_single_init();
	if (ret < 0)
		pr_warn(SG_LOG_TAG ": single_open filtering degraded (%d)\n", ret);

	g_init_stage = 1;

	/* Layer 1 — CPU / Arch */
	if (!sg_is_layer_disabled(1)) {
		ret = l1_cpu_init();
		if (ret < 0) {
			pr_err(SG_LOG_TAG ": layer1_cpu init failed (%d), aborting\n", ret);
			goto err_out;
		}
	} else {
		pr_info(SG_LOG_TAG ": layer1_cpu disabled via module parameter\n");
	}
	g_init_stage = 2;

	/* Layer 2 — Hardware Attestation */
	if (!sg_is_layer_disabled(2)) {
		ret = l2_attestation_init();
		if (ret < 0) {
			pr_err(SG_LOG_TAG ": layer2_attestation init failed (%d), aborting\n", ret);
			goto err_out;
		}
	} else {
		pr_info(SG_LOG_TAG ": layer2_attestation disabled via module parameter\n");
	}
	g_init_stage = 3;

	/* Layer 3 — Kernel Modification Hiding */
	if (!sg_is_layer_disabled(3)) {
		ret = l3_kernel_init();
		if (ret < 0) {
			pr_err(SG_LOG_TAG ": layer3_kernel init failed (%d), aborting\n", ret);
			goto err_out;
		}
	} else {
		pr_info(SG_LOG_TAG ": layer3_kernel disabled via module parameter\n");
	}
	g_init_stage = 4;

	/* Layer 4 — Root Hiding (hard dependency for layers 5 & 6) */
	if (!sg_is_layer_disabled(4)) {
		ret = l4_root_init();
		if (ret < 0) {
			pr_err(SG_LOG_TAG ": layer4_root init failed (%d), aborting\n", ret);
			goto err_out;
		}
	} else {
		pr_info(SG_LOG_TAG ": layer4_root disabled via module parameter\n");
	}
	g_init_stage = 5;

	/* Layer 5 — Injection Hiding */
	if (!sg_is_layer_disabled(5)) {
		ret = l5_injection_init();
		if (ret < 0)
			pr_warn(SG_LOG_TAG ": layer5_injection init degraded (%d)\n", ret);
	} else {
		pr_info(SG_LOG_TAG ": layer5_injection disabled via module parameter\n");
	}
	g_init_stage = 6;

	/* Layer 6 — .SO Hiding */
	if (!sg_is_layer_disabled(6)) {
		ret = l6_so_init();
		if (ret < 0)
			pr_warn(SG_LOG_TAG ": layer6_so init degraded (%d)\n", ret);
	} else {
		pr_info(SG_LOG_TAG ": layer6_so disabled via module parameter\n");
	}
	g_init_stage = 7;

	ret = sg_watchdog_init();
	if (ret < 0)
		pr_warn(SG_LOG_TAG ": watchdog init failed (%d)\n", ret);

	ret = sg_antitamper_init();
	if (ret < 0)
		pr_warn(SG_LOG_TAG ": antitamper init failed (%d)\n", ret);

	ret = sg_procfs_init();
	if (ret < 0)
		pr_warn(SG_LOG_TAG ": procfs init failed (%d)\n", ret);

	return 0;

err_out:
	sg_orchestrator_exit();
	return ret;
}

void sg_orchestrator_exit(void)
{
	sg_procfs_exit();
	sg_antitamper_exit();
	sg_watchdog_exit();

	if (g_init_stage >= 7)
		l6_so_exit();
	if (g_init_stage >= 6)
		l5_injection_exit();
	if (g_init_stage >= 5)
		l4_root_exit();
	if (g_init_stage >= 4)
		l3_kernel_exit();
	if (g_init_stage >= 3)
		l2_attestation_exit();
	if (g_init_stage >= 2)
		l1_cpu_exit();
	if (g_init_stage >= 1) {
		sg_uninstall_all_hooks();
		sg_proc_single_exit();
		sg_forensic_exit();
		sg_entry_registry_cleanup();
	}
	sg_patch_window_free();
	g_init_stage = 0;
}

/*
 * Serialises inject against exit.  sg_entry_add() returns a pointer into the
 * list; without this lock a concurrent exit could remove and kfree the entry
 * while the layer callbacks below are still reading it.
 */
static DEFINE_MUTEX(g_orchestrator_lock);

int sg_orchestrator_inject(pid_t pid, const char *so_path, uint64_t flags)
{
	struct sg_entry *e = NULL;
	int ret;

	mutex_lock(&g_orchestrator_lock);
	ret = sg_entry_add(pid, so_path, flags, &e);
	if (ret < 0) {
		mutex_unlock(&g_orchestrator_lock);
		return ret;
	}

	/* Notify layers in strict dependency order 1 -> 6.  Runtime-disabled
	 * layers are skipped for new entries; layer 6 gates also consult the
	 * same parameter so its already-installed filters stop immediately.
	 */
	if (!sg_is_layer_disabled(1))
		l1_cpu_on_inject(e);
	if (!sg_is_layer_disabled(2))
		l2_attestation_on_inject(e);
	if (!sg_is_layer_disabled(3))
		l3_kernel_on_inject(e);
	if (!sg_is_layer_disabled(4))
		l4_root_on_inject(e);
	if (!sg_is_layer_disabled(5))
		l5_injection_on_inject(e);
	if (!sg_is_layer_disabled(6))
		l6_so_on_inject(e);

	sg_forensic_log(pid, "orchestrator", "inject", 0);
	mutex_unlock(&g_orchestrator_lock);
	return 0;
}

int sg_orchestrator_exit_entry(pid_t pid, const char *so_path)
{
	struct sg_entry snapshot;
	struct sg_entry *e;
	unsigned long irq_flags;
	bool found = false;
	int ret;

	spin_lock_irqsave(&g_entries_lock, irq_flags);
	list_for_each_entry(e, &g_entries, list) {
		if (e->pid == pid && strcmp(e->so_path, so_path) == 0) {
			snapshot = *e;
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&g_entries_lock, irq_flags);

	if (!found)
		return -ENOENT;

	mutex_lock(&g_orchestrator_lock);
	/* Notify layers in reverse order 6 -> 1 */
	l6_so_on_exit(&snapshot);
	l5_injection_on_exit(&snapshot);
	l4_root_on_exit(&snapshot);
	l3_kernel_on_exit(&snapshot);
	l2_attestation_on_exit(&snapshot);
	l1_cpu_on_exit(&snapshot);

	ret = sg_entry_remove(pid, so_path);
	sg_forensic_log(pid, "orchestrator", "exit", ret);
	mutex_unlock(&g_orchestrator_lock);
	return ret;
}
