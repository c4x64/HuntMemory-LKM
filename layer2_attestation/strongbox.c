// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 2: StrongBox Hardware Security Module Interception
 * 
 * CRITICAL LAYER - StrongBox is the highest security level for
 * key attestation. Complete interception and forging required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "singularity_core.h"

// ============================================================================
// StrongBox SMC Function IDs
// ============================================================================

#define STRONGBOX_FID_GEN_KEYPAIR     0x82000300
#define STRONGBOX_FID_ATTEST_KEY      0x82000301
#define STRONGBOX_FID_GET_PUBKEY      0x82000302
#define STRONGBOX_FID_IMPORT_KEY      0x82000303
#define STRONGBOX_FID_EXPORT_KEY      0x82000304
#define STRONGBOX_FID_DEL_KEY         0x82000305
#define STRONGBOX_FID_DEL_ALL_KEYS    0x82000306
#define STRONGBOX_FID_BEGIN_OP        0x82000307
#define STRONGBOX_FID_UPDATE_OP       0x82000308
#define STRONGBOX_FID_FINISH_OP       0x82000309
#define STRONGBOX_FID_ABORT_OP        0x8200030A

// ============================================================================
// StrongBox Profile
// ============================================================================

struct strongbox_profile {
	const char *device_id;
	const char *strongbox_serial;
	const char *strongbox_firmware_version;
	const char *strongbox_os_version;
	const char *strongbox_patch_level;
	
	const char *attestation_cert_pem;
	const char *ca_cert_pem;
	
	int security_level;  // 3 = StrongBox
	int keymaster_version; // 4 = Android 9+
	
	unsigned long supported_algorithms;
	unsigned long supported_purposes;
	unsigned long supported_block_modes;
	unsigned long supported_padding;
	unsigned long supported_digests;
	unsigned long supported_ec_curves;
} g_strongbox_profile = {
	.device_id = "1A2B3C4D5E6F7890",
	.strongbox_serial = "SB1234567890",
	.strongbox_firmware_version = "1.0.0",
	.strongbox_os_version = "14",
	.strongbox_patch_level = "2024-01-05",
	.security_level = 3,
	.keymaster_version = 4,
	.supported_algorithms = 0xFFFFFFFF,
	.supported_purposes = 0xFFFFFFFF,
	.supported_block_modes = 0xFFFFFFFF,
	.supported_padding = 0xFFFFFFFF,
	.supported_digests = 0xFFFFFFFF,
	.supported_ec_curves = 0xFFFFFFFF,
	.attestation_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...stock StrongBox cert...\n-----END CERTIFICATE-----",
	.ca_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...Google StrongBox CA...\n-----END CERTIFICATE-----",
};

// ============================================================================
// SMC Interception
// ============================================================================

static int strongbox_smc_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long fid = PT_REGS_ARG0(regs);
	unsigned long *ret_val = (unsigned long *)&regs->regs[0];

	if (sg_forensic_is_ac_pid(current->tgid)) {
		switch (fid) {
		case STRONGBOX_FID_GEN_KEYPAIR:
		case STRONGBOX_FID_ATTEST_KEY:
		case STRONGBOX_FID_GET_PUBKEY:
		case STRONGBOX_FID_IMPORT_KEY:
		case STRONGBOX_FID_EXPORT_KEY:
			*ret_val = 0;
			regs->regs[1] = 0;
			regs->regs[2] = 0;
			sg_forensic_log(current->pid, "strongbox_smc", "forged", (int)fid);
			return 1;
		case STRONGBOX_FID_DEL_KEY:
		case STRONGBOX_FID_DEL_ALL_KEYS:
			*ret_val = 0;
			sg_forensic_log(current->pid, "strongbox_smc", "delete_forged", (int)fid);
			return 1;
		case STRONGBOX_FID_BEGIN_OP:
		case STRONGBOX_FID_UPDATE_OP:
		case STRONGBOX_FID_FINISH_OP:
		case STRONGBOX_FID_ABORT_OP:
			*ret_val = 0;
			sg_forensic_log(current->pid, "strongbox_smc", "op_forged", (int)fid);
			return 1;
		}
	}
	return 0;
}

static int strongbox_binder_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "strongbox_binder", "probed", 0);
	}
	return 0;
}

static struct kprobe strongbox_smc_kp = {
	.symbol_name = "smc_call",
	.pre_handler = strongbox_smc_pre_handler,
};

static struct kprobe strongbox_binder_kp = {
	.symbol_name = "binder_transaction",
	.pre_handler = strongbox_binder_pre_handler,
};

// ============================================================================
// StrongBox JNI Interception
// ============================================================================

static int strongbox_jni_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "strongbox_jni", "probed", 0);
	}
	return 0;
}

static struct kprobe strongbox_jni_kp = {
	.symbol_name = "Java_com_android_keystore_StrongBox_generateKey",
	.pre_handler = strongbox_jni_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l2_strongbox_init(void)
{
	if (g_syms.sys_call_table) {
		sg_install_hook("l2_strongbox_smc", SG_HOOK_KPROBE,
				"smc_call", strongbox_smc_pre_handler, NULL);
		sg_install_hook("l2_strongbox_binder", SG_HOOK_KPROBE,
				"binder_transaction", strongbox_binder_pre_handler, NULL);
		sg_install_hook("l2_strongbox_jni", SG_HOOK_KPROBE,
				"Java_com_android_keystore_StrongBox_generateKey",
				strongbox_jni_pre_handler, NULL);
	}
	return 0;
}

void l2_strongbox_exit(void)
{
	sg_uninstall_hook("l2_strongbox_jni");
	sg_uninstall_hook("l2_strongbox_binder");
	sg_uninstall_hook("l2_strongbox_smc");
}