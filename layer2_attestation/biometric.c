// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 2: Biometric Authentication Interception
 * 
 * CRITICAL LAYER - Biometric authentication (fingerprint, face) uses
 * hardware-backed secure elements. Complete interception required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "singularity_core.h"

// ============================================================================
// Biometric SMC Function IDs
// ============================================================================

#define BIO_FID_ENROLL           0x82000600
#define BIO_FID_AUTHENTICATE     0x82000601
#define BIO_FID_REMOVE           0x82000602
#define BIO_FID_GET_ENROLLMENTS  0x82000603
#define BIO_FID_GET_PROPERTIES   0x82000604
#define BIO_FID_SET_ACTIVE_USER  0x82000605

// ============================================================================
// Biometric Profile
// ============================================================================

struct biometric_profile {
	const char *sensor_type;       // "fingerprint", "face"
	const char *sensor_vendor;
	const char *sensor_model;
	const char *sensor_version;
	const char *sensor_serial;
	
	int max_enrollments;
	int current_enrollments;
	
	// Attestation
	const char *attestation_cert_pem;
	const char *ca_cert_pem;
} g_bio_profile = {
	.sensor_type = "fingerprint",
	.sensor_vendor = "Goodix",
	.sensor_model = "GT9897",
	.sensor_version = "1.0",
	.sensor_serial = "BIO-1A2B3C4D5E6F",
	.max_enrollments = 5,
	.current_enrollments = 2,
	.attestation_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...stock Biometric cert...\n-----END CERTIFICATE-----",
	.ca_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...Google Biometric CA...\n-----END CERTIFICATE-----",
};

// ============================================================================
// SMC Interception
// ============================================================================

static int biometric_smc_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long fid = PT_REGS_ARG0(regs);
	unsigned long *ret_val = (unsigned long *)&regs->regs[0];

	if (sg_forensic_is_ac_pid(current->tgid)) {
		switch (fid) {
		case BIO_FID_ENROLL:
		case BIO_FID_AUTHENTICATE:
		case BIO_FID_GET_ENROLLMENTS:
			*ret_val = 0;
			sg_forensic_log(current->pid, "biometric_smc", "forged", (int)fid);
			return 1;
		case BIO_FID_REMOVE:
			*ret_val = 0;
			sg_forensic_log(current->pid, "biometric_smc", "remove_forged", (int)fid);
			return 1;
		}
	}
	return 0;
}

static int biometric_binder_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "biometric_binder", "probed", 0);
	}
	return 0;
}

static struct kprobe biometric_smc_kp = {
	.symbol_name = "smc_call",
	.pre_handler = biometric_smc_pre_handler,
};

static struct kprobe biometric_binder_kp = {
	.symbol_name = "binder_transaction",
	.pre_handler = biometric_binder_pre_handler,
};

// ============================================================================
// Biometric JNI Interception
// ============================================================================

static int biometric_jni_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "biometric_jni", "probed", 0);
	}
	return 0;
}

static struct kprobe biometric_jni_kp = {
	.symbol_name = "Java_com_android_biometric_BiometricPrompt_authenticate",
	.pre_handler = biometric_jni_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l2_biometric_init(void)
{
	if (g_syms.sys_call_table) {
		sg_install_hook("l2_biometric_smc", SG_HOOK_KPROBE,
				"smc_call", biometric_smc_pre_handler, NULL);
		sg_install_hook("l2_biometric_binder", SG_HOOK_KPROBE,
				"binder_transaction", biometric_binder_pre_handler, NULL);
		sg_install_hook("l2_biometric_jni", SG_HOOK_KPROBE,
				"Java_com_android_biometric_BiometricPrompt_authenticate",
				biometric_jni_pre_handler, NULL);
	}
	return 0;
}

void l2_biometric_exit(void)
{
	sg_uninstall_hook("l2_biometric_jni");
	sg_uninstall_hook("l2_biometric_binder");
	sg_uninstall_hook("l2_biometric_smc");
}