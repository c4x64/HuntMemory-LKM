// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/stat.h>
#include "singularity_core.h"

static bool g_disable_l1;
static bool g_disable_l2;
static bool g_disable_l3;
static bool g_disable_l4;
static bool g_disable_l5;
static bool g_disable_l6;

static bool g_verbose_logging;
static bool g_allow_unload = true;	/* recovery knob: rmmod works by default */
static int g_watchdog_interval_ms = 500;
static int g_ac_threshold = 16;

module_param_named(disable_l1, g_disable_l1, bool, 0644);
MODULE_PARM_DESC(disable_l1, "Disable Layer 1 (CPU/Arch)");

module_param_named(disable_l2, g_disable_l2, bool, 0644);
MODULE_PARM_DESC(disable_l2, "Disable Layer 2 (Attestation)");

module_param_named(disable_l3, g_disable_l3, bool, 0644);
MODULE_PARM_DESC(disable_l3, "Disable Layer 3 (Kernel Hiding)");

module_param_named(disable_l4, g_disable_l4, bool, 0644);
MODULE_PARM_DESC(disable_l4, "Disable Layer 4 (Root Hiding)");

module_param_named(disable_l5, g_disable_l5, bool, 0644);
MODULE_PARM_DESC(disable_l5, "Disable Layer 5 (Injection Hiding)");

module_param_named(disable_l6, g_disable_l6, bool, 0644);
MODULE_PARM_DESC(disable_l6, "Disable Layer 6 (.SO Hiding)");

module_param_named(verbose_logging, g_verbose_logging, bool, 0644);
MODULE_PARM_DESC(verbose_logging, "Enable verbose forensic logging");

module_param_named(allow_unload, g_allow_unload, bool, 0644);
MODULE_PARM_DESC(allow_unload, "Permit rmmod of this module (recovery knob)");

module_param_named(watchdog_interval_ms, g_watchdog_interval_ms, int, 0644);
MODULE_PARM_DESC(watchdog_interval_ms, "Watchdog check interval in milliseconds");

module_param_named(ac_threshold, g_ac_threshold, int, 0644);
MODULE_PARM_DESC(ac_threshold, "AC probe threshold for auto-detection");

bool sg_is_layer_disabled(int layer)
{
	switch (layer) {
	case 1: return READ_ONCE(g_disable_l1);
	case 2: return READ_ONCE(g_disable_l2);
	case 3: return READ_ONCE(g_disable_l3);
	case 4: return READ_ONCE(g_disable_l4);
	case 5: return READ_ONCE(g_disable_l5);
	case 6: return READ_ONCE(g_disable_l6);
	default: return false;
	}
}

void sg_set_layer_disabled(int layer, bool disabled)
{
	switch (layer) {
	case 1: WRITE_ONCE(g_disable_l1, disabled); break;
	case 2: WRITE_ONCE(g_disable_l2, disabled); break;
	case 3: WRITE_ONCE(g_disable_l3, disabled); break;
	case 4: WRITE_ONCE(g_disable_l4, disabled); break;
	case 5: WRITE_ONCE(g_disable_l5, disabled); break;
	case 6: WRITE_ONCE(g_disable_l6, disabled); break;
	default: break;
	}
}

bool sg_allow_unload(void)
{
	return READ_ONCE(g_allow_unload);
}

bool sg_is_verbose_logging(void)
{
	return READ_ONCE(g_verbose_logging);
}

void sg_set_verbose_logging(bool enabled)
{
	WRITE_ONCE(g_verbose_logging, enabled);
}

int sg_get_watchdog_interval(void)
{
	int ms = READ_ONCE(g_watchdog_interval_ms);

	return clamp(ms, 50, 60000);
}

void sg_set_watchdog_interval(int ms)
{
	WRITE_ONCE(g_watchdog_interval_ms, clamp(ms, 50, 60000));
}

int sg_get_ac_threshold(void)
{
	int threshold = READ_ONCE(g_ac_threshold);

	return clamp(threshold, 1, 65536);
}

void sg_set_ac_threshold(int threshold)
{
	WRITE_ONCE(g_ac_threshold, clamp(threshold, 1, 65536));
}

void sg_module_params_init(void)
{
	if (g_watchdog_interval_ms <= 0)
		g_watchdog_interval_ms = 500;
	if (g_ac_threshold <= 0)
		g_ac_threshold = 16;
}
