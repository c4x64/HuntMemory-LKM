// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 2: Keymaster/Keymint Interception
 * 
 * CRITICAL LAYER - Keymaster provides hardware-backed key operations
 * and attestation. Complete interception required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "singularity_core.h"

// ============================================================================
// Keymaster SMC Function IDs
// ============================================================================

#define KM_FID_GEN_KEYPAIR       0x82000000
#define KM_FID_GET_PUBKEY        0x82000001
#define KM_FID_ATTEST_KEY        0x82000002
#define KM_FID_DEL_KEY           0x82000003
#define KM_FID_DEL_ALL_KEYS      0x82000004
#define KM_FID_IMPORT_KEY        0x82000005
#define KM_FID_EXPORT_KEY        0x82000006
#define KM_FID_BEGIN_OP          0x82000007
#define KM_FID_UPDATE_OP         0x82000008
#define KM_FID_FINISH_OP         0x82000009
#define KM_FID_ABORT_OP          0x8200000A

// ============================================================================
// Keymaster Profile
// ============================================================================

struct keymaster_profile {
	const char *km_vendor;
	const char *km_version;
	const char *km_model;
	const char *km_serial;
	
	const char *attestation_cert_pem;
	const char *ca_cert_pem;
	
	int keymaster_version;
	int security_level;
	
	unsigned long supported_algorithms;
	unsigned long supported_purposes;
	unsigned long supported_block_modes;
	unsigned long supported_padding;
	unsigned long supported_digests;
	unsigned long supported_ec_curves;
} g_km_profile = {
	.km_vendor = "Google",
	.km_version = "4.0",
	.km_model = "Titan M2",
	.km_serial = "KM-1A2B3C4D5E6F",
	.attestation_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...stock Keymaster cert...\n-----END CERTIFICATE-----",
	.ca_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...Google Keymaster CA...\n-----END CERTIFICATE-----",
	.keymaster_version = 4,
	.security_level = 3, // StrongBox
	.supported_algorithms = 0xFFFFFFFF,
	.supported_purposes = 0xFFFFFFFF,
	.supported_block_modes = 0xFFFFFFFF,
	.supported_padding = 0xFFFFFFFF,
	.supported_digests = 0xFFFFFFFF,
	.supported_ec_curves = 0xFFFFFFFF,
};

// ============================================================================
// SMC Interception
// ============================================================================

static int keymaster_smc_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long fid = PT_REGS_ARG0(regs);
	unsigned long *ret_val = (unsigned long *)&regs->regs[0];

	if (sg_forensic_is_ac_pid(current->tgid)) {
		switch (fid) {
		case KM_FID_GEN_KEYPAIR:
		case KM_FID_GET_PUBKEY:
		case KM_FID_ATTEST_KEY:
		case KM_FID_IMPORT_KEY:
		case KM_FID_EXPORT_KEY:
			*ret_val = 0;
			regs->regs[1] = 0;
			regs->regs[2] = 0;
			sg_forensic_log(current->pid, "keymaster_smc", "forged", (int)fid);
			return 1;
		case KM_FID_DEL_KEY:
		case KM_FID_DEL_ALL_KEYS:
			*ret_val = 0;
			sg_forensic_log(current->pid, "keymaster_smc", "delete_forged", (int)fid);
			return 1;
		case KM_FID_BEGIN_OP:
		case KM_FID_UPDATE_OP:
		case KM_FID_FINISH_OP:
		case KM_FID_ABORT_OP:
			*ret_val = 0;
			sg_forensic_log(current->pid, "keymaster_smc", "op_forged", (int)fid);
			return 1;
		}
	}
	return 0;
}

static int keymaster_binder_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "keymaster_binder", "probed", 0);
	}
	return 0;
}

static struct kprobe keymaster_smc_kp = {
	.symbol_name = "smc_call",
	.pre_handler = keymaster_smc_pre_handler,
};

static struct kprobe keymaster_binder_kp = {
	.symbol_name = "binder_transaction",
	.pre_handler = keymaster_binder_pre_handler,
};

// ============================================================================
// Keymaster JNI Interception
// ============================================================================

static int keymaster_jni_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "keymaster_jni", "probed", 0);
	}
	return 0;
}

static struct kprobe keymaster_jni_kp = {
	.symbol_name = "Java_com_android_keystore_Keymaster_generateKey",
	.pre_handler = keymaster_jni_pre_handler,
};

// ============================================================================
// Keymaster Service Interception
// ============================================================================

static int keymaster_service_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "keymaster_service", "probed", 0);
	}
	return 0;
}

static struct kprobe keymaster_service_kp = {
	.symbol_name = "keymaster_service",
	.pre_handler = keymaster_service_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l2_keymaster_init(void)
{
	if (g_syms.sys_call_table) {
		sg_install_hook("l2_keymaster_smc", SG_HOOK_KPROBE,
				"smc_call", keymaster_smc_pre_handler, NULL);
		sg_install_hook("l2_keymaster_binder", SG_HOOK_KPROBE,
				"binder_transaction", keymaster_binder_pre_handler, NULL);
		sg_install_hook("l2_keymaster_jni", SG_HOOK_KPROBE,
				"Java_com_android_keystore_Keymaster_generateKey",
				keymaster_jni_pre_handler, NULL);
		sg_install_hook("l2_keymaster_service", SG_HOOK_KPROBE,
				"keymaster_service", keymaster_service_pre_handler, NULL);
	}
	return 0;
}

void l2_keymaster_exit(void)
{
	sg_uninstall_hook("l2_keymaster_service");
	sg_uninstall_hook("l2_keymaster_jni");
	sg_uninstall_hook("l2_keymaster_binder");
	sg_uninstall_hook("l2_keymaster_smc");
}