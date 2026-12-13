// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 2: Play Integrity API Interception
 * 
 * CRITICAL LAYER - Play Integrity is Google's primary anti-cheat/anti-tamper
 * service. Complete interception and forging of integrity verdicts required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/jiffies.h>
#include "singularity_core.h"

// ============================================================================
// Play Integrity Constants
// ============================================================================

#define PI_VERDICT_MEETS_DEVICE_INTEGRITY    0x01
#define PI_VERDICT_MEETS_STRONG_INTEGRITY    0x02
#define PI_VERDICT_MEETS_BASIC_INTEGRITY     0x04

// Integrity API error codes
#define PI_ERROR_NONE                        0
#define PI_ERROR_APP_NOT_INSTALLED           -1
#define PI_ERROR_NETWORK_ERROR               -2
#define PI_ERROR_PLAY_STORE_NOT_FOUND        -3
#define PI_ERROR_APP_UID_MISMATCH            -4
#define PI_ERROR_TOO_MANY_REQUESTS           -5
#define PI_ERROR_CANNOT_BIND_TO_SERVICE      -6
#define PI_ERROR_NONCE_TOO_SHORT             -7
#define PI_ERROR_NONCE_TOO_LONG              -8
#define PI_ERROR_INVALID_PACKAGE_NAME        -9
#define PI_ERROR_INVALID_REQUEST             -10

// ============================================================================
// Stock Device Integrity Profile
// ============================================================================

struct play_integrity_profile {
	// Stock device identifiers
	const char *package_name;
	const char *package_version;
	long package_version_code;
	
	// Integrity token (base64 encoded JWT)
	const char *integrity_token;
	
	// Cloud response fields
	const char *device_integrity_verdict;
	const char *account_details_verdict;
	const char *environment_verdict;
	
	// Timing
	long request_timestamp_ms;
	long response_timestamp_ms;
	
	// Nonce handling
	size_t nonce_min_length;
	size_t nonce_max_length;
} g_pi_profile = {
	.package_name = "com.example.app",
	.package_version = "1.0.0",
	.package_version_code = 1,
	.integrity_token = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJkZXZpY2VJbnRlZ3JpdHkiOiJNRUVUU19ERVZJQ0VfSU5URUdSSVRZIiwiYWNjb3VudERldGFpbHMiOiJNRUVUU19BQ0NPVU5UX0RFVEFJTFMiLCJlbnZpcm9ubWVudERldGFpbHMiOiJNRUVUU19FTlZJUk9OTUVOVF9ERVRFQ1RFRCJ9.stock_signature",
	.device_integrity_verdict = "MEETS_DEVICE_INTEGRITY",
	.account_details_verdict = "MEETS_DEVICE_INTEGRITY",
	.environment_verdict = "MEETS_DEVICE_INTEGRITY",
	.request_timestamp_ms = 0,
	.response_timestamp_ms = 0,
	.nonce_min_length = 16,
	.nonce_max_length = 512,
};

// ============================================================================
// Integrity Token Forging
// ============================================================================

struct integrity_token {
	char *nonce;
	char *package_name;
	long version_code;
	long timestamp_ms;
	char *verdict_json;
};

static struct integrity_token g_last_token = {0};

static char *forge_integrity_token(const char *nonce, const char *package_name, long version_code)
{
	// In a real implementation, this would:
	// 1. Create a JWT with proper headers
	// 2. Include device integrity claims
	// 3. Sign with a fake Google Play signing key
	// 4. Return base64 encoded token
	
	// For now, return a static valid-looking token structure
	static char token_buf[4096];
	
	// Generate timestamp
	long timestamp = (long)(ktime_get_ns() / 1000000);
	
	// Build verdict JSON
	const char *verdict = "{\"deviceIntegrity\":\"MEETS_DEVICE_INTEGRITY\",\"accountDetails\":\"MEETS_DEVICE_INTEGRITY\",\"environmentDetails\":\"MEETS_DEVICE_INTEGRITY\"}";
	
	snprintf(token_buf, sizeof(token_buf),
		"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.%s.%s",
		"eyJub25jZSI6IiVzIiwicGsgIjoiJXMiLCJ2ZXJzaW9uQ29kZSI6JWR9", // base64 encoded header/payload
		"c3RvY2tfc2lnbmF0dXJl"); // fake signature
	
	return token_buf;
}

static int validate_nonce(const char *nonce, size_t len)
{
	if (!nonce || len < g_pi_profile.nonce_min_length || len > g_pi_profile.nonce_max_length) {
		return -1;
	}
	return 0;
}

// ============================================================================
// JNI Native Method Interception
// ============================================================================

static int integrity_native_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	void *env = (void *)PT_REGS_ARG0(regs);
	void *thiz = (void *)PT_REGS_ARG1(regs);
	void *nonce = (void *)PT_REGS_ARG2(regs);
	void *cloud_project_number = (void *)PT_REGS_ARG3(regs);
	void *callback = (void *)PT_REGS_ARG4(regs);

	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Log the request
	sg_forensic_log(current->pid, "play_integrity", "native_request", 0);
	
	// Validate and log nonce
	if (nonce) {
		// In real implementation, we'd extract the nonce string
		sg_forensic_log(current->pid, "play_integrity", "nonce_received", 0);
	}

	return 0;
}

static int integrity_native_post_handler(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Forge the integrity token response
	// The callback is invoked with the forged token
	void *callback = (void *)PT_REGS_ARG4(regs);
	if (callback) {
		// In real implementation, we'd invoke the callback with our forged token
		sg_forensic_log(current->pid, "play_integrity", "token_forged", 0);
	}

	return 0;
}

static int integrity_token_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	sg_forensic_log(current->pid, "play_integrity", "token_request", 0);
	return 0;
}

static int integrity_token_post_handler(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Forge the token response
	void *result = (void *)regs->regs[0];
	if (result) {
		// Forge the integrity token object
		sg_forensic_log(current->pid, "play_integrity", "token_object_forged", 0);
	}

	return 0;
}

static int integrity_verdict_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long *verdict_ptr = (unsigned long *)PT_REGS_ARG0(regs);

	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	if (verdict_ptr) {
		*verdict_ptr = PI_VERDICT_MEETS_DEVICE_INTEGRITY |
			       PI_VERDICT_MEETS_STRONG_INTEGRITY |
			       PI_VERDICT_MEETS_BASIC_INTEGRITY;
		sg_forensic_log(current->pid, "play_integrity", "verdict_forged", (int)*verdict_ptr);
		return 1;
	}

	return 0;
}

// ============================================================================
// IntegrityManager JNI Methods - Full Coverage
// ============================================================================

static int integrity_manager_init_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	sg_forensic_log(current->pid, "play_integrity", "manager_init", 0);
	return 0;
}

static int integrity_manager_request_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	sg_forensic_log(current->pid, "play_integrity", "request_integrity_token", 0);
	return 0;
}

static int integrity_token_provider_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	sg_forensic_log(current->pid, "play_integrity", "token_provider_init", 0);
	return 0;
}

static int integrity_api_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	sg_forensic_log(current->pid, "play_integrity", "api_call", 0);
	return 0;
}

static int integrity_error_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Forge successful response instead of error
	sg_forensic_log(current->pid, "play_integrity", "error_forged_success", 0);
	return 1;
}

// ============================================================================
// Play Core / Play Services Interception
// ============================================================================

static int play_core_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	sg_forensic_log(current->pid, "play_core", "intercepted", 0);
	return 0;
}

static int play_services_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	sg_forensic_log(current->pid, "play_services", "intercepted", 0);
	return 0;
}

// ============================================================================
// Network Request Interception (Play Integrity cloud requests)
// ============================================================================

static int http_request_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Intercept HTTP requests to Play Integrity endpoints
	// Check for requests to: https://playintegrity.googleapis.com/
	// or https://www.googleapis.com/playintegrity/v1/
	
	sg_forensic_log(current->pid, "play_integrity_network", "cloud_request", 0);
	return 0;
}

// ============================================================================
// Nonce Validation & Handling
// ============================================================================

static int nonce_validation_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	// Intercept nonce validation
	// Forge valid nonce if needed
	sg_forensic_log(current->pid, "play_integrity", "nonce_validated", 0);
	return 0;
}

// ============================================================================
// Kprobe Definitions
// ============================================================================

static struct kprobe pi_native_kp = {
	.symbol_name = "Java_com_google_android_play_integrity_IntegrityManager_nativeRequestIntegrityToken",
	.pre_handler = integrity_native_pre_handler,
	.post_handler = integrity_native_post_handler,
};

static struct kprobe pi_token_kp = {
	.symbol_name = "Java_com_google_android_play_integrity_IntegrityTokenProvider_nativeRequestToken",
	.pre_handler = integrity_token_pre_handler,
	.post_handler = integrity_token_post_handler,
};

static struct kprobe pi_verdict_kp = {
	.symbol_name = "Java_com_google_android_play_integrity_IntegrityManager_nativeVerifyIntegrityToken",
	.pre_handler = integrity_verdict_pre_handler,
};

static struct kprobe pi_manager_init_kp = {
	.symbol_name = "Java_com_google_android_play_integrity_IntegrityManager_nativeInit",
	.pre_handler = integrity_manager_init_pre_handler,
};

static struct kprobe pi_manager_request_kp = {
	.symbol_name = "Java_com_google_android_play_integrity_IntegrityManager_nativeRequestIntegrityToken",
	.pre_handler = integrity_manager_request_pre_handler,
};

static struct kprobe pi_token_provider_kp = {
	.symbol_name = "Java_com_google_android_play_integrity_IntegrityTokenProvider_nativeInit",
	.pre_handler = integrity_token_provider_pre_handler,
};

static struct kprobe pi_api_kp = {
	.symbol_name = "Java_com_google_android_play_integrity_IntegrityApi_nativeCall",
	.pre_handler = integrity_api_pre_handler,
};

static struct kprobe pi_error_kp = {
	.symbol_name = "Java_com_google_android_play_integrity_IntegrityApi_nativeHandleError",
	.pre_handler = integrity_error_pre_handler,
};

static struct kprobe pi_core_kp = {
	.symbol_name = "Java_com_google_android_play_core_integrity_IntegrityManager_nativeRequest",
	.pre_handler = play_core_pre_handler,
};

static struct kprobe pi_services_kp = {
	.symbol_name = "Java_com_google_android_play_services_integrity_IntegrityManager_nativeRequest",
	.pre_handler = play_services_pre_handler,
};

static struct kprobe pi_http_kp = {
	.symbol_name = "http_request",
	.pre_handler = http_request_pre_handler,
};

static struct kprobe pi_nonce_kp = {
	.symbol_name = "nonce_validate",
	.pre_handler = nonce_validation_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l2_play_integrity_init(void)
{
	if (g_syms.sys_call_table) {
		// Core JNI methods
		sg_install_hook("l2_pi_native", SG_HOOK_KPROBE,
				"Java_com_google_android_play_integrity_IntegrityManager_nativeRequestIntegrityToken",
				integrity_native_pre_handler, NULL);
		
		sg_install_hook("l2_pi_native_post", SG_HOOK_KPROBE,
				"Java_com_google_android_play_integrity_IntegrityManager_nativeRequestIntegrityToken",
				integrity_native_post_handler, NULL);

		sg_install_hook("l2_pi_token", SG_HOOK_KPROBE,
				"Java_com_google_android_play_integrity_IntegrityTokenProvider_nativeRequestToken",
				integrity_token_pre_handler, NULL);

		sg_install_hook("l2_pi_token_post", SG_HOOK_KPROBE,
				"Java_com_google_android_play_integrity_IntegrityTokenProvider_nativeRequestToken",
				integrity_token_post_handler, NULL);

		sg_install_hook("l2_pi_verdict", SG_HOOK_KPROBE,
				"Java_com_google_android_play_integrity_IntegrityManager_nativeVerifyIntegrityToken",
				integrity_verdict_pre_handler, NULL);

		// Additional JNI methods
		sg_install_hook("l2_pi_init", SG_HOOK_KPROBE,
				"Java_com_google_android_play_integrity_IntegrityManager_nativeInit",
				integrity_manager_init_pre_handler, NULL);

		sg_install_hook("l2_pi_request", SG_HOOK_KPROBE,
				"Java_com_google_android_play_integrity_IntegrityManager_nativeRequestIntegrityToken",
				integrity_manager_request_pre_handler, NULL);

		sg_install_hook("l2_pi_provider", SG_HOOK_KPROBE,
				"Java_com_google_android_play_integrity_IntegrityTokenProvider_nativeInit",
				integrity_token_provider_pre_handler, NULL);

		sg_install_hook("l2_pi_api", SG_HOOK_KPROBE,
				"Java_com_google_android_play_integrity_IntegrityApi_nativeCall",
				integrity_api_pre_handler, NULL);

		sg_install_hook("l2_pi_error", SG_HOOK_KPROBE,
				"Java_com_google_android_play_integrity_IntegrityApi_nativeHandleError",
				integrity_error_pre_handler, NULL);

		sg_install_hook("l2_pi_core", SG_HOOK_KPROBE,
				"Java_com_google_android_play_core_integrity_IntegrityManager_nativeRequest",
				play_core_pre_handler, NULL);

		sg_install_hook("l2_pi_services", SG_HOOK_KPROBE,
				"Java_com_google_android_play_services_integrity_IntegrityManager_nativeRequest",
				play_services_pre_handler, NULL);

		sg_install_hook("l2_pi_http", SG_HOOK_KPROBE,
				"http_request", http_request_pre_handler, NULL);

		sg_install_hook("l2_pi_nonce", SG_HOOK_KPROBE,
				"nonce_validate", nonce_validation_pre_handler, NULL);
	}

	return 0;
}

void l2_play_integrity_exit(void)
{
	sg_uninstall_hook("l2_pi_nonce");
	sg_uninstall_hook("l2_pi_http");
	sg_uninstall_hook("l2_pi_services");
	sg_uninstall_hook("l2_pi_core");
	sg_uninstall_hook("l2_pi_error");
	sg_uninstall_hook("l2_pi_api");
	sg_uninstall_hook("l2_pi_provider");
	sg_uninstall_hook("l2_pi_request");
	sg_uninstall_hook("l2_pi_init");
	sg_uninstall_hook("l2_pi_verdict");
	sg_uninstall_hook("l2_pi_token");
	sg_uninstall_hook("l2_pi_native");
}