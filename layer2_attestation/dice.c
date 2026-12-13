// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 2: DICE (Device Identifier Composition Engine) Interception
 * 
 * CRITICAL LAYER - DICE provides device identity derivation for
 * attestation. Complete interception required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "singularity_core.h"

// ============================================================================
// DICE SMC Function IDs
// ============================================================================

#define DICE_FID_DERIVE_CDI      0x82000900
#define DICE_FID_GET_CERT        0x82000901
#define DICE_FID_ATTEST          0x82000902
#define DICE_FID_GET_CDI         0x82000903
#define DICE_FID_GET_CDI_ATTEST  0x82000904

// ============================================================================
// DICE Profile
// ============================================================================

struct dice_profile {
	const char *dice_vendor;
	const char *dice_version;
	const char *device_id;
	const char *device_model;
	const char *device_manufacturer;
	const char *device_fingerprint;
	
	const char *cdi_hash;
	const char *attestation_cert_pem;
	const char *ca_cert_pem;
	
	int dice_revision;
	int security_level;
} g_dice_profile = {
	.dice_vendor = "Google",
	.dice_version = "1.0",
	.device_id = "1A2B3C4D5E6F",
	.device_model = "Pixel 7 Pro",
	.device_manufacturer = "Google",
	.device_fingerprint = "google/cheetah/cheetah:14/UQ1A.240105.004/11203972:user/release-keys",
	.cdi_hash = "SHA256:a1b2c3d4e5f6...",
	.attestation_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...stock DICE cert...\n-----END CERTIFICATE-----",
	.ca_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...Google DICE CA...\n-----END CERTIFICATE-----",
	.dice_revision = 1,
	.security_level = 3,
};

// ============================================================================
// SMC Interception
// ============================================================================

static int dice_smc_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long fid = PT_REGS_ARG0(regs);
	unsigned long *ret_val = (unsigned long *)&regs->regs[0];

	if (sg_forensic_is_ac_pid(current->tgid)) {
		switch (fid) {
		case DICE_FID_DERIVE_CDI:
		case DICE_FID_GET_CERT:
		case DICE_FID_ATTEST:
		case DICE_FID_GET_CDI:
		case DICE_FID_GET_CDI_ATTEST:
			*ret_val = 0;
			sg_forensic_log(current->pid, "dice_smc", "forged", (int)fid);
			return 1;
		}
	}
	return 0;
}

static int dice_binder_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "dice_binder", "probed", 0);
	}
	return 0;
}

static struct kprobe dice_smc_kp = {
	.symbol_name = "smc_call",
	.pre_handler = dice_smc_pre_handler,
};

static struct kprobe dice_binder_kp = {
	.symbol_name = "binder_transaction",
	.pre_handler = dice_binder_pre_handler,
};

// ============================================================================
// DICE JNI Interception
// ============================================================================

static int dice_jni_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "dice_jni", "probed", 0);
	}
	return 0;
}

static struct kprobe dice_jni_kp = {
	.symbol_name = "Java_com_android_security_dice_Dice_deriveCdi",
	.pre_handler = dice_jni_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l2_dice_init(void)
{
	if (g_syms.sys_call_table) {
		sg_install_hook("l2_dice_smc", SG_HOOK_KPROBE,
				"smc_call", dice_smc_pre_handler, NULL);
		sg_install_hook("l2_dice_binder", SG_HOOK_KPROBE,
				"binder_transaction", dice_binder_pre_handler, NULL);
		sg_install_hook("l2_dice_jni", SG_HOOK_KPROBE,
				"Java_com_android_security_dice_Dice_deriveCdi",
				dice_jni_pre_handler, NULL);
	}
	return 0;
}

void l2_dice_exit(void)
{
	sg_uninstall_hook("l2_dice_jni");
	sg_uninstall_hook("l2_dice_binder");
	sg_uninstall_hook("l2_dice_smc");
}