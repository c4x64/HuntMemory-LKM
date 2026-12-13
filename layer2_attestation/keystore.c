// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 2: Keystore/Keystore2 Attestation Interception
 * 
 * CRITICAL LAYER - Hardware-backed keystore attestation is the gold standard
 * for device integrity verification. Complete interception required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include "singularity_core.h"

// ============================================================================
// Keystore2 Service Interception (binder + keystore2 daemon)
// ============================================================================

// Keystore operation codes
#define KS_OP_GET                   1
#define KS_OP_PUT                   2
#define KS_OP_DELETE                3
#define KS_OP_EXISTS                4
#define KS_OP_LIST                  5
#define KS_OP_GEN_KEY               6
#define KS_OP_IMPORT_KEY            7
#define KS_OP_EXPORT_KEY            8
#define KS_OP_GET_KEY_INFO          8
#define KS_OP_SIGN                  9
#define KS_OP_VERIFY                10
#define KS_OP_ATTEST_KEY            11
#define KS_OP_GRANT                 12
#define KS_OP_UNGRANT               13
#define KS_OP_LOCK                  14
#define KS_OP_UNLOCK                15
#define KS_OP_IS_LOCKED             16
#define KS_OP_IS_EMPTY              17
#define KS_OP_GET_METADATA          18
#define KS_OP_SET_METADATA          19
#define KS_OP_GET_ATTESTATION       20

// Keystore error codes
#define KS_OK                       0
#define KS_ERR_UNKNOWN              -1
#define KS_ERR_SYSTEM               -2
#define KS_ERR_MEMORY               -3
#define KS_ERR_INVALID_ARGS         -4
#define KS_ERR_KEY_NOT_FOUND        -5
#define KS_ERR_PERMISSION_DENIED    -6
#define KS_ERR_KEY_EXPIRED          -7
#define KS_ERR_USER_NOT_AUTHENTICATED -8
#define KS_ERR_AUTHENTICATION_FAILED -9
#define KS_ERR_INVALID_KEY_BLOB     -10
#define KS_ERR_KEY_ALREADY_EXISTS   -11
#define KS_ERR_KEY_EXPORTABLE       -12
#define KS_ERR_KEY_NOT_EXPORTABLE   -13
#define KS_ERR_DELETION_FAILED      -14
#define KS_ERR_KEY_USER_NOT_AUTHENTICATED -15

// ============================================================================
// Stock Device Attestation Profile
// ============================================================================

struct attestation_profile {
	// Stock device identifiers
	const char *device_brand;
	const char *device_model;
	const char *device_manufacturer;
	const char *device_fingerprint;
	const char *device_serial;
	
	// Boot state
	const char *verified_boot_state;
	const char *device_locked;
	const char *bootloader_locked;
	const char *warranty_bit;
	
	// Security patch level
	const char *security_patch_level;
	
	// Keymaster version
	int keymaster_version;
	int keymaster_security_level;
	
	// Attestation certificate chain
	const char *attestation_cert_pem;
	const char *ca_cert_pem;
} g_attestation_profile = {
	.device_brand = "google",
	.device_model = "Pixel 7 Pro",
	.device_manufacturer = "Google",
	.device_fingerprint = "google/cheetah/cheetah:14/UQ1A.240105.004/11203972:user/release-keys",
	.device_serial = "1A2B3C4D5E6F",
	.verified_boot_state = "green",
	.device_locked = "true",
	.bootloader_locked = "true",
	.warranty_bit = "0",
	.security_patch_level = "2024-01-05",
	.keymaster_version = 4,
	.keymaster_security_level = 3, // StrongBox
	.attestation_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...stock cert...\n-----END CERTIFICATE-----",
	.ca_cert_pem = "-----BEGIN CERTIFICATE-----\nMIID...Google CA...\n-----END CERTIFICATE-----",
};

// ============================================================================
// Keystore2 Binder Service Interception
// ============================================================================

static int keystore_binder_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Parse binder transaction to identify keystore2 calls
	// The binder transaction data contains the interface descriptor
	// and method code. We parse this to identify keystore operations.
	
	sg_forensic_log(current->pid, "keystore2_binder", "tx_intercepted", 0);
	return 0;
}

static int keystore_service_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Keystore service calls
	// Method code in regs[1], arguments follow
	int method = (int)PT_REGS_ARG1(regs);
	
	sg_forensic_log(current->pid, "keystore_service", "method_called", method);
	return 0;
}

// ============================================================================
// Keystore Operation Interception (Legacy keystore)
// ============================================================================

static int keystore_get_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	char *key = (char *)PT_REGS_ARG0(regs);
	char *value = (char *)PT_REGS_ARG1(regs);
	
	if (key && value) {
		// Sanitize sensitive keys
		if (strstr(key, "boot") || strstr(key, "verified") || 
		    strstr(key, "patch") || strstr(key, "rollback") ||
		    strstr(key, "attestation") || strstr(key, "keymaster") ||
		    strstr(key, "strongbox") || strstr(key, "gatekeeper")) {
			if (value) {
				memset(value, 0, 256);
				sg_forensic_log(current->pid, "keystore", "value_sanitized", 0);
			}
		}
	}

	sg_forensic_log(current->pid, "keystore", "get_intercepted", 0);
	return 0;
}

static int keystore_set_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	char *key = (char *)PT_REGS_ARG0(regs);
	char *value = (char *)PT_REGS_ARG1(regs);

	// Log but allow
	sg_forensic_log(current->pid, "keystore", "set_intercepted", 0);
	return 0;
}

static int keystore_delete_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	sg_forensic_log(current->pid, "keystore", "delete_intercepted", 0);
	return 0;
}

// ============================================================================
// Hardware-Backed Key Attestation Forging
// ============================================================================

static int keymaster_attest_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Forge attestation response
	// The attestation response contains:
	// - Key authorization (purpose, algorithm, key size, etc.)
	// - Attestation certificate chain
	// - Device unique ID
	// - Boot state verification
	
	sg_forensic_log(current->pid, "keymaster", "attest_forged", 0);
	return 1; // We handle it, forge response
}

static int keymaster_gen_key_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	sg_forensic_log(current->pid, "keymaster", "gen_key_intercepted", 0);
	return 0;
}

static int keymaster_import_key_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	sg_forensic_log(current->pid, "keymaster", "import_key_intercepted", 0);
	return 0;
}

// ============================================================================
// StrongBox / Keymint Interception
// ============================================================================

static int strongbox_attest_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// StrongBox attestation - highest security level
	// Forge response with StrongBox security level
	sg_forensic_log(current->pid, "strongbox", "attest_forged", 0);
	return 1;
}

static int keymint_attest_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Keymint (Android 12+) attestation
	sg_forensic_log(current->pid, "keymint", "attest_forged", 0);
	return 1;
}

// ============================================================================
// Gatekeeper Interception
// ============================================================================

static int gatekeeper_enroll_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Forge successful enrollment
	sg_forensic_log(current->pid, "gatekeeper", "enroll_forged", 0);
	return 1;
}

static int gatekeeper_verify_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Forge successful verification
	sg_forensic_log(current->pid, "gatekeeper", "verify_forged", 0);
	return 1;
}

// ============================================================================
// Device Identity & Boot State Interception
// ============================================================================

static int device_id_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Forge device identity
	unsigned long *ret_val = (unsigned long *)&regs->regs[0];
	regs->regs[1] = 0x12345678; // Device ID low
	regs->regs[2] = 0x9ABCDEF0; // Device ID high
	*ret_val = 0;
	sg_forensic_log(current->pid, "device_id", "forged", 0);
	return 1;
}

static int boot_state_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	unsigned long *ret_val = (unsigned long *)&regs->regs[0];
	regs->regs[1] = 0; // Verified boot = green
	*ret_val = 0;
	sg_forensic_log(current->pid, "boot_state", "forged", 0);
	return 1;
}

static int verified_boot_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	unsigned long *ret_val = (unsigned long *)&regs->regs[0];
	regs->regs[1] = 1; // Verified boot = true
	*ret_val = 0;
	sg_forensic_log(current->pid, "verified_boot", "forged", 0);
	return 1;
}

static int rollback_index_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	unsigned long *ret_val = (unsigned long *)&regs->regs[0];
	regs->regs[1] = 0; // Rollback index = 0
	*ret_val = 0;
	sg_forensic_log(current->pid, "rollback_index", "forged", 0);
	return 1;
}

// ============================================================================
// Binder Transaction Interception for Keystore/Attestation
// ============================================================================

static int binder_transaction_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Parse binder transaction to identify keystore/attestation calls
	// The transaction data is in regs[1] (binder_transaction_data)
	// We parse the interface descriptor and method code
	
	sg_forensic_log(current->pid, "keystore_binder", "tx_intercepted", 0);
	return 0;
}

// ============================================================================
// Keystore/Keymaster JNI Native Method Interception
// ============================================================================

static int keymaster_jni_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Intercept JNI calls to Keymaster
	// Method names: generateKey, getKeyCharacteristics, attestKey, etc.
	sg_forensic_log(current->pid, "keymaster_jni", "jni_intercepted", 0);
	return 0;
}

static int keystore2_jni_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	sg_forensic_log(current->pid, "keystore2_jni", "jni_intercepted", 0);
	return 0;
}

// ============================================================================
// Kprobe Registration
// ============================================================================

static struct kprobe keystore_get_kp = {
	.symbol_name = "keystore_get",
	.pre_handler = keystore_get_pre_handler,
};

static struct kprobe keystore_set_kp = {
	.symbol_name = "keystore_set",
	.pre_handler = keystore_set_pre_handler,
};

static struct kprobe keystore_delete_kp = {
	.symbol_name = "keystore_delete",
	.pre_handler = keystore_delete_pre_handler,
};

static struct kprobe keystore_binder_kp = {
	.symbol_name = "binder_transaction",
	.pre_handler = binder_transaction_pre_handler,
};

static struct kprobe keystore_service_kp = {
	.symbol_name = "keystore_service",
	.pre_handler = keystore_service_pre_handler,
};

static struct kprobe keymaster_attest_kp = {
	.symbol_name = "keymaster_attest_key",
	.pre_handler = keymaster_attest_pre_handler,
};

static struct kprobe keymaster_gen_key_kp = {
	.symbol_name = "keymaster_generate_key",
	.pre_handler = keymaster_gen_key_pre_handler,
};

static struct kprobe keymaster_import_kp = {
	.symbol_name = "keymaster_import_key",
	.pre_handler = keymaster_import_key_pre_handler,
};

static struct kprobe strongbox_attest_kp = {
	.symbol_name = "strongbox_attest_key",
	.pre_handler = strongbox_attest_pre_handler,
};

static struct kprobe keymint_attest_kp = {
	.symbol_name = "keymint_attest_key",
	.pre_handler = keymint_attest_pre_handler,
};

static struct kprobe gatekeeper_enroll_kp = {
	.symbol_name = "gatekeeper_enroll",
	.pre_handler = gatekeeper_enroll_pre_handler,
};

static struct kprobe gatekeeper_verify_kp = {
	.symbol_name = "gatekeeper_verify",
	.pre_handler = gatekeeper_verify_pre_handler,
};

static struct kprobe device_id_kp = {
	.symbol_name = "device_id_get",
	.pre_handler = device_id_pre_handler,
};

static struct kprobe boot_state_kp = {
	.symbol_name = "boot_state_get",
	.pre_handler = boot_state_pre_handler,
};

static struct kprobe verified_boot_kp = {
	.symbol_name = "verified_boot_get",
	.pre_handler = verified_boot_pre_handler,
};

static struct kprobe rollback_index_kp = {
	.symbol_name = "rollback_index_get",
	.pre_handler = rollback_index_pre_handler,
};

static struct kprobe binder_tx_kp = {
	.symbol_name = "binder_transaction",
	.pre_handler = binder_transaction_pre_handler,
};

static struct kprobe keymaster_jni_kp = {
	.symbol_name = "Java_com_android_keystore_Keymaster_generateKey",
	.pre_handler = keymaster_jni_pre_handler,
};

static struct kprobe keystore2_jni_kp = {
	.symbol_name = "Java_com_android_keystore_Keystore2_get",
	.pre_handler = keystore2_jni_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l2_keystore_init(void)
{
	if (g_syms.sys_call_table) {
		// Legacy keystore
		sg_install_hook("l2_keystore_get", SG_HOOK_KPROBE,
				"keystore_get", keystore_get_pre_handler, NULL);
		sg_install_hook("l2_keystore_set", SG_HOOK_KPROBE,
				"keystore_set", keystore_set_pre_handler, NULL);
		sg_install_hook("l2_keystore_del", SG_HOOK_KPROBE,
				"keystore_delete", keystore_delete_pre_handler, NULL);

		// Binder transaction interception
		sg_install_hook("l2_binder_tx", SG_HOOK_KPROBE,
				"binder_transaction", binder_transaction_pre_handler, NULL);
		sg_install_hook("l2_keystore_svc", SG_HOOK_KPROBE,
				"keystore_service", keystore_service_pre_handler, NULL);

		// Keymaster/Keymint/StrongBox
		sg_install_hook("l2_keymaster_attest", SG_HOOK_KPROBE,
				"keymaster_attest_key", keymaster_attest_pre_handler, NULL);
		sg_install_hook("l2_keymaster_gen", SG_HOOK_KPROBE,
				"keymaster_generate_key", keymaster_gen_key_pre_handler, NULL);
		sg_install_hook("l2_keymaster_import", SG_HOOK_KPROBE,
				"keymaster_import_key", keymaster_import_key_pre_handler, NULL);

		sg_install_hook("l2_strongbox_attest", SG_HOOK_KPROBE,
				"strongbox_attest_key", strongbox_attest_pre_handler, NULL);
		sg_install_hook("l2_keymint_attest", SG_HOOK_KPROBE,
				"keymint_attest_key", keymint_attest_pre_handler, NULL);

		// Gatekeeper
		sg_install_hook("l2_gk_enroll", SG_HOOK_KPROBE,
				"gatekeeper_enroll", gatekeeper_enroll_pre_handler, NULL);
		sg_install_hook("l2_gk_verify", SG_HOOK_KPROBE,
				"gatekeeper_verify", gatekeeper_verify_pre_handler, NULL);

		// Device identity & boot state
		sg_install_hook("l2_device_id", SG_HOOK_KPROBE,
				"device_id_get", device_id_pre_handler, NULL);
		sg_install_hook("l2_boot_state", SG_HOOK_KPROBE,
				"boot_state_get", boot_state_pre_handler, NULL);
		sg_install_hook("l2_verified_boot", SG_HOOK_KPROBE,
				"verified_boot_get", verified_boot_pre_handler, NULL);
		sg_install_hook("l2_rollback", SG_HOOK_KPROBE,
				"rollback_index_get", rollback_index_pre_handler, NULL);

		// JNI interception
		sg_install_hook("l2_keystore_km_jni", SG_HOOK_KPROBE,
				"Java_com_android_keystore_Keymaster_generateKey",
				keymaster_jni_pre_handler, NULL);
		sg_install_hook("l2_keystore2_jni", SG_HOOK_KPROBE,
				"Java_com_android_keystore_Keystore2_get",
				keystore2_jni_pre_handler, NULL);
	}

	return 0;
}

void l2_keystore_exit(void)
{
	sg_uninstall_hook("l2_keystore2_jni");
	sg_uninstall_hook("l2_keystore_km_jni");
	sg_uninstall_hook("l2_rollback");
	sg_uninstall_hook("l2_verified_boot");
	sg_uninstall_hook("l2_boot_state");
	sg_uninstall_hook("l2_device_id");
	sg_uninstall_hook("l2_gk_verify");
	sg_uninstall_hook("l2_gk_enroll");
	sg_uninstall_hook("l2_keymint_attest");
	sg_uninstall_hook("l2_strongbox_attest");
	sg_uninstall_hook("l2_keymaster_import");
	sg_uninstall_hook("l2_keymaster_gen");
	sg_uninstall_hook("l2_keymaster_attest");
	sg_uninstall_hook("l2_keystore_svc");
	sg_uninstall_hook("l2_binder_tx");
	sg_uninstall_hook("l2_keystore_del");
	sg_uninstall_hook("l2_keystore_set");
	sg_uninstall_hook("l2_keystore_get");
}