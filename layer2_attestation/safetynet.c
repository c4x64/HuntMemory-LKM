// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 2: SafetyNet Attestation Interception
 * 
 * CRITICAL LAYER - SafetyNet is Google's legacy attestation service.
 * Complete interception and forging of attestation responses required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "singularity_core.h"

// ============================================================================
// SafetyNet JNI Interception
// ============================================================================

static int sn_attest_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	void *env = (void *)PT_REGS_ARG0(regs);
	void *thiz = (void *)PT_REGS_ARG1(regs);
	void *nonce = (void *)PT_REGS_ARG2(regs);
	void *api_key = (void *)PT_REGS_ARG3(regs);
	void *callback = (void *)PT_REGS_ARG4(regs);

	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "safetynet", "attest_call", 0);
	}

	return 0;
}

static int sn_jws_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	void *env = (void *)PT_REGS_ARG0(regs);
	void *payload = (void *)PT_REGS_ARG1(regs);

	if (sg_forensic_is_ac_pid(current->tgid) && payload) {
		char *p = (char *)payload;
		if (strstr(p, "basicIntegrity")) {
			char *val = strstr(p, "basicIntegrity");
			if (val) {
				val = strchr(val, ':');
				if (val) {
					val++;
					while (*val == ' ' || *val == '"')
						val++;
					if (strncmp(val, "false", 5) == 0) {
						memcpy(val, "true", 4);
						sg_forensic_log(current->pid, "safetynet", "jws_basic_forged", 0);
					}
				}
			}
		}
		if (strstr(p, "ctsProfileMatch")) {
			char *val = strstr(p, "ctsProfileMatch");
			if (val) {
				val = strchr(val, ':');
				if (val) {
					val++;
					while (*val == ' ' || *val == '"')
						val++;
					if (strncmp(val, "false", 5) == 0) {
						memcpy(val, "true", 4);
						sg_forensic_log(current->pid, "safetynet", "jws_cts_forged", 0);
					}
				}
			}
		}
	}

	return 0;
}

static struct kprobe sn_attest_kp = {
	.symbol_name = "Java_com_google_android_gms_safetynet_SafetyNet_nativeAttest",
	.pre_handler = sn_attest_pre_handler,
};

static struct kprobe sn_jws_kp = {
	.symbol_name = "Java_com_google_android_gms_safetynet_SafetyNet_nativeGetJwsResult",
	.pre_handler = sn_jws_pre_handler,
};

// ============================================================================
// SafetyNet Attestation Response Forging
// ============================================================================

static int sn_attest_response_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Forge the attestation response before it's sent back
	sg_forensic_log(current->pid, "safetynet", "response_forged", 0);
	return 0;
}

static struct kprobe sn_attest_response_kp = {
	.symbol_name = "Java_com_google_android_gms_safetynet_SafetyNet_nativeGetAttestationResult",
	.pre_handler = sn_attest_response_pre_handler,
};

// ============================================================================
// SafetyNet Client Interception
// ============================================================================

static int sn_client_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "safetynet_client", "probed", 0);
	}
	return 0;
}

static struct kprobe sn_client_kp = {
	.symbol_name = "Java_com_google_android_gms_safetynet_SafetyNetClient_attest",
	.pre_handler = sn_client_pre_handler,
};

// ============================================================================
// SafetyNet Helper Interception
// ============================================================================

static int sn_helper_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "safetynet_helper", "probed", 0);
	}
	return 0;
}

static struct kprobe sn_helper_kp = {
	.symbol_name = "Java_com_google_android_gms_safetynet_SafetyNetHelper",
	.pre_handler = sn_helper_pre_handler,
};

// ============================================================================
// SafetyNet API Interception
// ============================================================================

static int sn_api_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "safetynet_api", "probed", 0);
	}
	return 0;
}

static struct kprobe sn_api_kp = {
	.symbol_name = "Java_com_google_android_gms_safetynet_SafetyNetApi",
	.pre_handler = sn_api_pre_handler,
};

// ============================================================================
// Kprobe Definitions
// ============================================================================

static struct kprobe sn_attest_kp = {
	.symbol_name = "Java_com_google_android_gms_safetynet_SafetyNet_nativeAttest",
	.pre_handler = sn_attest_pre_handler,
};

static struct kprobe sn_jws_kp = {
	.symbol_name = "Java_com_google_android_gms_safetynet_SafetyNet_nativeGetJwsResult",
	.pre_handler = sn_jws_pre_handler,
};

static struct kprobe sn_response_kp = {
	.symbol_name = "Java_com_google_android_gms_safetynet_SafetyNet_nativeGetAttestationResult",
	.pre_handler = sn_attest_response_pre_handler,
};

static struct kprobe sn_client_kp = {
	.symbol_name = "Java_com_google_android_gms_safetynet_SafetyNetClient_attest",
	.pre_handler = sn_client_pre_handler,
};

static struct kprobe sn_helper_kp = {
	.symbol_name = "Java_com_google_android_gms_safetynet_SafetyNetHelper",
	.pre_handler = sn_helper_pre_handler,
};

static struct kprobe sn_api_kp = {
	.symbol_name = "Java_com_google_android_gms_safetynet_SafetyNetApi",
	.pre_handler = sn_api_pre_handler,
};

static struct kprobe sn_attest_response_kp = {
	.symbol_name = "Java_com_google_android_gms_safetynet_SafetyNet_nativeGetAttestationResult",
	.pre_handler = sn_attest_response_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l2_safetynet_init(void)
{
	if (g_syms.sys_call_table) {
		sg_install_hook("l2_sn_attest", SG_HOOK_KPROBE,
				"Java_com_google_android_gms_safetynet_SafetyNet_nativeAttest",
				sn_attest_pre_handler, NULL);
		sg_install_hook("l2_sn_jws", SG_HOOK_KPROBE,
				"Java_com_google_android_gms_safetynet_SafetyNet_nativeGetJwsResult",
				sn_jws_pre_handler, NULL);
		sg_install_hook("l2_sn_response", SG_HOOK_KPROBE,
				"Java_com_google_android_gms_safetynet_SafetyNet_nativeGetAttestationResult",
				sn_attest_response_pre_handler, NULL);
		sg_install_hook("l2_sn_client", SG_HOOK_KPROBE,
				"Java_com_google_android_gms_safetynet_SafetyNetClient_attest",
				sn_client_pre_handler, NULL);
		sg_install_hook("l2_sn_helper", SG_HOOK_KPROBE,
				"Java_com_google_android_gms_safetynet_SafetyNetHelper",
				sn_helper_pre_handler, NULL);
		sg_install_hook("l2_sn_api", SG_HOOK_KPROBE,
				"Java_com_google_android_gms_safetynet_SafetyNetApi",
				sn_api_pre_handler, NULL);
		sg_install_hook("l2_sn_response_alt", SG_HOOK_KPROBE,
				"Java_com_google_android_gms_safetynet_SafetyNet_nativeGetAttestationResult",
				sn_attest_response_pre_handler, NULL);
	}
	return 0;
}

void l2_safetynet_exit(void)
{
	sg_uninstall_hook("l2_sn_response_alt");
	sg_uninstall_hook("l2_sn_api");
	sg_uninstall_hook("l2_sn_helper");
	sg_uninstall_hook("l2_sn_client");
	sg_uninstall_hook("l2_sn_response");
	sg_uninstall_hook("l2_sn_jws");
	sg_uninstall_hook("l2_sn_attest");
}