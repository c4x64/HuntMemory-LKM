// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 2: Weave/Remote Attestation Interception
 * 
 * CRITICAL LAYER - Weave provides device attestation for IoT and
 * device-to-device authentication. Complete interception required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "singularity_core.h"

// ============================================================================
// Weave SMC Function IDs
// ============================================================================

#define WEAVE_FID_GET_CERT         0x82000500
#define WEAVE_FID_ATTEST           0x82000501
#define WEAVE_FID_GET_DEVICE_INFO  0x82000502
#define WEAVE_FID_GET_CERT_CHAIN   0x82000503
#define WEAVE_FID_VERIFY_CERT      0x82000504

// ============================================================================
// Weave Device Profile
// ============================================================================

struct weave_profile {
	const char *device_id;
	const char *device_name;
	const char *device_type;
	const char *fabric_id;
	const char *vendor_id;
	const char *product_id;
	const char *software_version;
	const char *hardware_version;
	const char *serial_number;
	const char *manufacturing_date;
	
	const char *attestation_cert_pem;
	const char *ca_cert_pem;
} g_weave_profile = {
	.device_id = "WEAVE-1A2B3C4D5E6F",
	.device_name = "Pixel 7 Pro",
	.device_type = "smartphone",
	.fabric_id = "FABRIC-1234567890",
	.vendor_id = "0x18D1",  // Google
	.product_id = "0x9301", // Pixel 7 Pro
	.software_version = "14.0.0",
	.hardware_version = "1.0",
	.serial_number = "1A2B3C4D5E6F",
	.manufacturing_date = "2023-10-01",
	.attestation_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...stock Weave cert...\n-----END CERTIFICATE-----",
	.ca_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...Google Weave CA...\n-----END CERTIFICATE-----",
};

// ============================================================================
// SMC Interception
// ============================================================================

static int weave_smc_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long fid = PT_REGS_ARG0(regs);
	unsigned long *ret_val = (unsigned long *)&regs->regs[0];

	if (sg_forensic_is_ac_pid(current->tgid)) {
		switch (fid) {
		case WEAVE_FID_GET_CERT:
		case WEAVE_FID_ATTEST:
		case WEAVE_FID_GET_DEVICE_INFO:
		case WEAVE_FID_GET_CERT_CHAIN:
			*ret_val = 0;
			sg_forensic_log(current->pid, "weave_smc", "forged", (int)fid);
			return 1;
		case WEAVE_FID_VERIFY_CERT:
			*ret_val = 0;
			regs->regs[1] = 1; // Valid
			sg_forensic_log(current->pid, "weave_smc", "verify_forged", (int)fid);
			return 1;
		}
	}
	return 0;
}

static int weave_binder_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "weave_binder", "probed", 0);
	}
	return 0;
}

static struct kprobe weave_smc_kp = {
	.symbol_name = "smc_call",
	.pre_handler = weave_smc_pre_handler,
};

static struct kprobe weave_binder_kp = {
	.symbol_name = "binder_transaction",
	.pre_handler = weave_binder_pre_handler,
};

// ============================================================================
// Weave JNI Interception
// ============================================================================

static int weave_jni_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "weave_jni", "probed", 0);
	}
	return 0;
}

static struct kprobe weave_jni_kp = {
	.symbol_name = "Java_com_google_weave_WeaveDevice_attest",
	.pre_handler = weave_jni_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l2_weave_init(void)
{
	if (g_syms.sys_call_table) {
		sg_install_hook("l2_weave_smc", SG_HOOK_KPROBE,
				"smc_call", weave_smc_pre_handler, NULL);
		sg_install_hook("l2_weave_binder", SG_HOOK_KPROBE,
				"binder_transaction", weave_binder_pre_handler, NULL);
		sg_install_hook("l2_weave_jni", SG_HOOK_KPROBE,
				"Java_com_google_weave_WeaveDevice_attest",
				weave_jni_pre_handler, NULL);
	}
	return 0;
}

void l2_weave_exit(void)
{
	sg_uninstall_hook("l2_weave_jni");
	sg_uninstall_hook("l2_weave_binder");
	sg_uninstall_hook("l2_weave_smc");
}