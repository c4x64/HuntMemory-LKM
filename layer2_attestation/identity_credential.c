// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 2: Identity Credential API Interception
 * 
 * CRITICAL LAYER - Identity Credential API provides hardware-backed
 * identity documents. Complete interception and forging required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "singularity_core.h"

// ============================================================================
// Identity Credential SMC Function IDs
// ============================================================================

#define IC_FID_CREATE_CREDENTIAL      0x82000400
#define IC_FID_GET_CREDENTIAL         0x82000401
#define IC_FID_DELETE_CREDENTIAL      0x82000402
#define IC_FID_ATTEST_CREDENTIAL      0x82000403
#define IC_FID_GET_CRED_INFO          0x82000404
#define IC_FID_START_SESSION          0x82000405
#define IC_FID_END_SESSION            0x82000406

// ============================================================================
// Identity Credential Profile
// ============================================================================

struct ic_profile {
	// Stock device identity
	const char *device_brand;
	const char *device_model;
	const char *device_manufacturer;
	const char *device_serial;
	const char *device_fingerprint;
	
	// Credential info
	const char *credential_name;
	const char *credential_issuer;
	const char *credential_subject;
	const char *credential_valid_from;
	const char *credential_valid_until;
	
	// Attestation
	const char *attestation_cert_pem;
	const char *ca_cert_pem;
} g_ic_profile = {
	.device_brand = "google",
	.device_model = "Pixel 7 Pro",
	.device_manufacturer = "Google",
	.device_serial = "1A2B3C4D5E6F",
	.device_fingerprint = "google/cheetah/cheetah:14/UQ1A.240105.004/11203972:user/release-keys",
	.credential_name = "IdentityCredential",
	.credential_issuer = "Google",
	.credential_subject = "CN=Google, O=Google, C=US",
	.credential_valid_from = "2024-01-05",
	.credential_valid_until = "2034-01-05",
	.attestation_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...stock IC cert...\n-----END CERTIFICATE-----",
	.ca_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...Google IC CA...\n-----END CERTIFICATE-----",
};

// ============================================================================
// SMC Interception
// ============================================================================

static int ic_smc_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long fid = PT_REGS_ARG0(regs);
	unsigned long *ret_val = (unsigned long *)&regs->regs[0];

	if (sg_forensic_is_ac_pid(current->tgid)) {
		switch (fid) {
		case IC_FID_CREATE_CREDENTIAL:
		case IC_FID_GET_CREDENTIAL:
		case IC_FID_ATTEST_CREDENTIAL:
		case IC_FID_GET_CRED_INFO:
			*ret_val = 0;
			regs->regs[1] = 0;
			regs->regs[2] = 0;
			sg_forensic_log(current->pid, "identity_cred_smc", "forged", (int)fid);
			return 1;
		case IC_FID_DELETE_CREDENTIAL:
			*ret_val = 0;
			sg_forensic_log(current->pid, "identity_cred_smc", "delete_forged", (int)fid);
			return 1;
		case IC_FID_START_SESSION:
		case IC_FID_END_SESSION:
			*ret_val = 0;
			sg_forensic_log(current->pid, "identity_cred_smc", "session_forged", (int)fid);
			return 1;
		}
	}
	return 0;
}

static int ic_binder_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "identity_cred_binder", "probed", 0);
	}
	return 0;
}

static struct kprobe ic_smc_kp = {
	.symbol_name = "smc_call",
	.pre_handler = ic_smc_pre_handler,
};

static struct kprobe ic_binder_kp = {
	.symbol_name = "binder_transaction",
	.pre_handler = ic_binder_pre_handler,
};

// ============================================================================
// Identity Credential JNI Interception
// ============================================================================

static int ic_jni_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "identity_cred_jni", "probed", 0);
	}
	return 0;
}

static struct kprobe ic_jni_kp = {
	.symbol_name = "Java_com_android_identity_credential_IdentityCredential_createCredential",
	.pre_handler = ic_jni_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l2_identity_credential_init(void)
{
	if (g_syms.sys_call_table) {
		sg_install_hook("l2_ic_smc", SG_HOOK_KPROBE,
				"smc_call", ic_smc_pre_handler, NULL);
		sg_install_hook("l2_ic_binder", SG_HOOK_KPROBE,
				"binder_transaction", ic_binder_pre_handler, NULL);
		sg_install_hook("l2_ic_jni", SG_HOOK_KPROBE,
				"Java_com_android_identity_credential_IdentityCredential_createCredential",
				ic_jni_pre_handler, NULL);
	}
	return 0;
}

void l2_identity_credential_exit(void)
{
	sg_uninstall_hook("l2_ic_jni");
	sg_uninstall_hook("l2_ic_binder");
	sg_uninstall_hook("l2_ic_smc");
}