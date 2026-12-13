// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 2: Root of Trust (RoT) Interception
 * 
 * CRITICAL LAYER - Root of Trust provides hardware-backed device
 * identity and key derivation. Complete interception required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "singularity_core.h"

// ============================================================================
// RoT SMC Function IDs
// ============================================================================

#define ROT_FID_GET_ROOT_KEY     0x82000800
#define ROT_FID_DERIVE_KEY       0x82000801
#define ROT_FID_ATTEST           0x82000802
#define ROT_FID_GET_CERT_CHAIN   0x82000803
#define ROT_FID_GET_DEVICE_ID    0x82000804
#define ROT_FID_GET_ROT_INFO     0x82000805

// ============================================================================
// RoT Profile
// ============================================================================

struct rot_profile {
	const char *rot_vendor;
	const char *rot_model;
	const char *rot_version;
	const char *rot_serial;
	const char *rot_firmware_version;
	
	const char *root_key_hash;
	const char *root_cert_pem;
	const char *ca_cert_pem;
	
	int rot_version;
	int security_level;
} g_rot_profile = {
	.rot_vendor = "Google",
	.rot_model = "Titan M2",
	.rot_version = "2.0",
	.rot_serial = "ROT-1A2B3C4D5E6F",
	.rot_firmware_version = "1.0.0",
	.root_key_hash = "SHA256:a1b2c3d4e5f6...",
	.root_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...stock RoT cert...\n-----END CERTIFICATE-----",
	.ca_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...Google RoT CA...\n-----END CERTIFICATE-----",
	.rot_version = 2,
	.security_level = 3,
};

// ============================================================================
// SMC Interception
// ============================================================================

static int rot_smc_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long fid = PT_REGS_ARG0(regs);
	unsigned long *ret_val = (unsigned long *)&regs->regs[0];

	if (sg_forensic_is_ac_pid(current->tgid)) {
		switch (fid) {
		case ROT_FID_GET_ROOT_KEY:
		case ROT_FID_DERIVE_KEY:
		case ROT_FID_ATTEST:
		case ROT_FID_GET_CERT_CHAIN:
		case ROT_FID_GET_DEVICE_ID:
		case ROT_FID_GET_ROT_INFO:
			*ret_val = 0;
			sg_forensic_log(current->pid, "rot_smc", "forged", (int)fid);
			return 1;
		}
	}
	return 0;
}

static int rot_binder_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "rot_binder", "probed", 0);
	}
	return 0;
}

static struct kprobe rot_smc_kp = {
	.symbol_name = "smc_call",
	.pre_handler = rot_smc_pre_handler,
};

static struct kprobe rot_binder_kp = {
	.symbol_name = "binder_transaction",
	.pre_handler = rot_binder_pre_handler,
};

// ============================================================================
// RoT JNI Interception
// ============================================================================

static int rot_jni_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "rot_jni", "probed", 0);
	}
	return 0;
}

static struct kprobe rot_jni_kp = {
	.symbol_name = "Java_com_android_security_rot_RootOfTrust_getRootKey",
	.pre_handler = rot_jni_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l2_rot_init(void)
{
	if (g_syms.sys_call_table) {
		sg_install_hook("l2_rot_smc", SG_HOOK_KPROBE,
				"smc_call", rot_smc_pre_handler, NULL);
		sg_install_hook("l2_rot_binder", SG_HOOK_KPROBE,
				"binder_transaction", rot_binder_pre_handler, NULL);
		sg_install_hook("l2_rot_jni", SG_HOOK_KPROBE,
				"Java_com_android_security_rot_RootOfTrust_getRootKey",
				rot_jni_pre_handler, NULL);
	}
	return 0;
}

void l2_rot_exit(void)
{
	sg_uninstall_hook("l2_rot_jni");
	sg_uninstall_hook("l2_rot_binder");
	sg_uninstall_hook("l2_rot_smc");
}