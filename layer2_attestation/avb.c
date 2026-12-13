// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 2: Android Verified Boot (AVB) Interception
 * 
 * CRITICAL LAYER - AVB verifies boot integrity. Complete interception
 * and forging of verified boot state required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "singularity_core.h"

// ============================================================================
// AVB SMC Function IDs
// ============================================================================

#define AVB_FID_VERIFY_BOOT        0x82000700
#define AVB_FID_GET_ROLLBACK_INDEX 0x82000701
#define AVB_FID_SET_ROLLBACK_INDEX 0x82000702
#define AVB_FID_READ_VBMETA        0x82000703
#define AVB_FID_VERIFY_VBMETA      0x82000704
#define AVB_FID_GET_PUBKEY         0x82000705

// ============================================================================
// AVB Profile
// ============================================================================

struct avb_profile {
	const char *device_name;
	const char *device_brand;
	const char *device_model;
	const char *device_fingerprint;
	const char *vbmeta_digest;
	const char *vbmeta_signature;
	const char *rollback_index;
	const char *security_patch_level;
	
	const char *attestation_cert_pem;
	const char *ca_cert_pem;
} g_avb_profile = {
	.device_name = "cheetah",
	.device_brand = "google",
	.device_model = "Pixel 7 Pro",
	.device_fingerprint = "google/cheetah/cheetah:14/UQ1A.240105.004/11203972:user/release-keys",
	.vbmeta_digest = "SHA256:a1b2c3d4e5f6...",
	.vbmeta_signature = "RSA-PSS-SHA256:...",
	.rollback_index = "0",
	.security_patch_level = "2024-01-05",
	.attestation_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...stock AVB cert...\n-----END CERTIFICATE-----",
	.ca_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...Google AVB CA...\n-----END CERTIFICATE-----",
};

// ============================================================================
// SMC Interception
// ============================================================================

static int avb_smc_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long fid = PT_REGS_ARG0(regs);
	unsigned long *ret_val = (unsigned long *)&regs->regs[0];

	if (sg_forensic_is_ac_pid(current->tgid)) {
		switch (fid) {
		case AVB_FID_VERIFY_BOOT:
		case AVB_FID_GET_ROLLBACK_INDEX:
		case AVB_FID_READ_VBMETA:
		case AVB_FID_VERIFY_VBMETA:
		case AVB_FID_GET_PUBKEY:
			*ret_val = 0;
			sg_forensic_log(current->pid, "avb_smc", "forged", (int)fid);
			return 1;
		case AVB_FID_SET_ROLLBACK_INDEX:
			*ret_val = 0;
			sg_forensic_log(current->pid, "avb_smc", "set_rollback_forged", (int)fid);
			return 1;
		}
	}
	return 0;
}

static int avb_binder_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "avb_binder", "probed", 0);
	}
	return 0;
}

static struct kprobe avb_smc_kp = {
	.symbol_name = "smc_call",
	.pre_handler = avb_smc_pre_handler,
};

static struct kprobe avb_binder_kp = {
	.symbol_name = "binder_transaction",
	.pre_handler = avb_binder_pre_handler,
};

// ============================================================================
// AVB JNI Interception
// ============================================================================

static int avb_jni_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "avb_jni", "probed", 0);
	}
	return 0;
}

static struct kprobe avb_jni_kp = {
	.symbol_name = "Java_com_android_avb_AvbManager_verifyBoot",
	.pre_handler = avb_jni_pre_handler,
};

// ============================================================================
// AVB Slot Verify Interception
// ============================================================================

static int avb_slot_verify_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "avb_slot_verify", "probed", 0);
	}
	return 0;
}

static struct kprobe avb_slot_verify_kp = {
	.symbol_name = "avb_slot_verify",
	.pre_handler = avb_slot_verify_pre_handler,
};

// ============================================================================
// dm-verity Interception
// ============================================================================

static int dm_verity_ioctl_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "dm_verity", "ioctl_probed", 0);
	}
	return 0;
}

static struct kprobe dm_verity_ioctl_kp = {
	.symbol_name = "dm_verity_ioctl",
	.pre_handler = dm_verity_ioctl_pre_handler,
};

// ============================================================================
// fs-verity Interception
// ============================================================================

static int fsverity_ioctl_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	unsigned int cmd = (unsigned int)PT_REGS_ARG1(regs);

	if (sg_forensic_is_ac_pid(current->tgid)) {
		switch (cmd) {
		case 0x4004660C: // FS_IOC_ENABLE_VERITY
		case 0x8004660D: // FS_IOC_GET_VERITY
		case 0xC004660E: // FS_IOC_MEASURE_VERITY
			sg_forensic_log(current->pid, "fsverity", "ioctl_probed", (int)cmd);
			break;
		}
	}
	return 0;
}

static struct kprobe fsverity_ioctl_kp = {
	.symbol_name = "fsverity_ioctl",
	.pre_handler = fsverity_ioctl_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l2_avb_init(void)
{
	if (g_syms.sys_call_table) {
		sg_install_hook("l2_avb_smc", SG_HOOK_KPROBE,
				"smc_call", avb_smc_pre_handler, NULL);
		sg_install_hook("l2_avb_binder", SG_HOOK_KPROBE,
				"binder_transaction", avb_binder_pre_handler, NULL);
		sg_install_hook("l2_avb_jni", SG_HOOK_KPROBE,
				"Java_com_android_avb_AvbManager_verifyBoot",
				avb_jni_pre_handler, NULL);
		sg_install_hook("l2_avb_slot_verify", SG_HOOK_KPROBE,
				"avb_slot_verify", avb_slot_verify_pre_handler, NULL);
		sg_install_hook("l2_dm_verity_ioctl", SG_HOOK_KPROBE,
				"dm_verity_ioctl", dm_verity_ioctl_pre_handler, NULL);
		sg_install_hook("l2_fsverity_ioctl", SG_HOOK_KPROBE,
				"fsverity_ioctl", fsverity_ioctl_pre_handler, NULL);
	}
	return 0;
}

void l2_avb_exit(void)
{
	sg_uninstall_hook("l2_fsverity_ioctl");
	sg_uninstall_hook("l2_dm_verity_ioctl");
	sg_uninstall_hook("l2_avb_slot_verify");
	sg_uninstall_hook("l2_avb_jni");
	sg_uninstall_hook("l2_avb_binder");
	sg_uninstall_hook("l2_avb_smc");
}