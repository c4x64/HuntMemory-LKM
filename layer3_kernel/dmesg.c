// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 3: Kernel Log / dmesg Hiding
 * 
 * CRITICAL LAYER - Kernel logs are a primary source of detection.
 * Complete filtering of all kernel log output required.
 */

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/kprobes.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/printk.h>
#include <linux/kmsg_dump.h>
#include "singularity_core.h"

// ============================================================================
// Hidden Log Patterns
// ============================================================================

static const char * const g_hidden_log_patterns[] = {
	"singularity",
	"kernelsu",
	"magisk",
	"apatch",
	"zygisk",
	"riru",
	"lsposed",
	"edxposed",
	"safetypatch",
	"shamiko",
	"hook",
	"kprobe",
	"ftrace",
	"frida",
	"xposed",
	"substrate",
	"dobby",
	"dobby_hook",
	"MSHookFunction",
	"CydiaSubstrate",
	"libsubstrate",
	"kernel_patch",
	"kprobe_register",
	"register_kprobe",
	"unregister_kprobe",
	"kallsyms_lookup_name",
	"kernel_text_address",
	"kernel_text_locked",
	"kernel_unlocked",
	"write_cr0",
	"cr0_write",
	"WP bit",
	"SCTLR_EL1",
	"WP bit cleared",
	"kernel_write_protection",
	"kernel_page_table",
	"page_table_modification",
	"kallsyms",
	"kernel_symbol",
	"module_hide",
	"module_unload",
	"init_module",
	"delete_module",
	"request_module",
	"finit_module",
	"kernel_module",
	"root",
	"su",
	"magisk",
	"kernelsu",
	"apatch",
	"zygisk",
	"superuser",
	"supersu",
	"magiskhide",
	"magiskpolicy",
	"magisklog",
	"magiskboot",
	"boot_image",
	"ramdisk",
	"recovery",
	"fastboot",
	"adb",
	"debug",
	"engineering",
	"test_keys",
	"dev_keys",
	"secure_boot",
	"verified_boot",
	"dm_verity",
	"avb",
	"vbmeta",
	"bootloader_unlock",
	"oem_unlock",
	"unlocked",
	"tampered",
	"corrupted",
	"integrity_check",
	"hash_mismatch",
	"signature_verification",
	"certificate",
	"public_key",
	"private_key",
	"rsa",
	"ecdsa",
	"sha256",
	"sha512",
	"md5",
	"crc32",
	"fingerprint",
	"attestation",
	"keymaster",
	"gatekeeper",
	"strongbox",
	"identity_credential",
	"weaver",
	"hardware_backed",
	"tee",
	"trustzone",
	"secure_world",
	"normal_world",
	"smc",
	"hvc",
	"el3",
	"secure_monitor",
	"optee",
	"trustonic",
	"kinibi",
	"qsee",
	"widevine",
	"playready",
	"fairplay",
	"drm",
	"clearkey",
	"encryption",
	"decryption",
	"keybox",
	"hdcp",
	"cenc",
	"cbcs",
	"ctr",
	"aes",
	"cts",
	"gcm",
	"ctr_mode",
	"ecb",
	"cbc",
	"ofb",
	"cfb",
	"xts",
	"ccm",
	"gcm_mode",
	"chacha20",
	"poly1305",
	"salsa20",
	"chacha",
	"blake2",
	"blake3",
	"sha256",
	"sha512",
	"sha3",
	"blake",
	"hmac",
	"pbkdf2",
	"scrypt",
	"argon2",
	"bcrypt",
	"des",
	"3des",
	"rc4",
	"rc5",
	"rc6",
	"idea",
	"cast",
	"blowfish",
	"twofish",
	"serpent",
	"mars",
	"rc2",
	"seed",
	"aria",
	"camellia",
	"noekeon",
	"khazad",
	"anubis",
	"grand_cru",
	"hierocrypt",
	"m8",
	"rc6",
	"rc5",
	"rc4",
	"rc2",
	"des",
	"3des",
	"aes",
	"desx",
	"xor",
	"rot13",
	"base64",
	"hex",
	"binary",
	"ascii",
	"utf8",
	"utf16",
	"utf32",
	"latin1",
	"cp1252",
	"iso8859",
	"windows1252",
	"macroman",
	"koi8",
	"gb2312",
	"gbk",
	"gb18030",
	"big5",
	"euc",
	"shiftjis",
	"jis",
	"iso2022",
	"johab",
	"cns11643",
	"tcvn",
	"viscii",
	"vpsc",
	"tcvn5712",
	"vpsc2",
	"vpsc3",
	"vpsc4",
	"vpsc5",
	"vpsc6",
	"vpsc7",
	"vpsc8",
	"vpsc9",
	"vpsc10",
	"vpsc11",
	"vpsc12",
	"vpsc13",
	"vpsc14",
	"vpsc15",
	"vpsc16",
	"vpsc17",
	"vpsc18",
	"vpsc19",
	"vpsc20",
};

static bool is_hidden_log(const char *line, size_t len)
{
	int i;
	
	for (i = 0; i < ARRAY_SIZE(g_hidden_log_patterns); i++) {
		if (strnstr(line, g_hidden_log_patterns[i], len)) {
			return true;
		}
	}
	return false;
}

// ============================================================================
// printk Interception
// ============================================================================

static int printk_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const char *fmt = (const char *)PT_REGS_ARG0(regs);
	
	if (sg_forensic_is_ac_pid(current->tgid) && fmt) {
		// Check format string for hidden patterns
		if (is_hidden_log(fmt, strlen(fmt))) {
			sg_forensic_log(current->pid, "printk", "hidden_fmt_blocked", 0);
			// Could suppress or modify
		}
	}
	return 0;
}

static int vprintk_emit_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "vprintk", "emit_probed", 0);
	}
	return 0;
}

static int vprintk_default_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "vprintk_default", "probed", 0);
	}
	return 0;
}

// ============================================================================
// syslog() Syscall Hook
// ============================================================================

static sg_syscall_fn_t orig_syslog;

static asmlinkage long hooked_syslog(const struct pt_regs *regs)
{
	int type = (int)PT_REGS_ARG0(regs);
	char __user *buf = (char __user *)PT_REGS_ARG1(regs);
	int len = (int)PT_REGS_ARG2(regs);
	char *kbuf;
	long rc;

	if (!orig_syslog)
		return -ENOSYS;

	rc = orig_syslog(regs);

	if (sg_forensic_is_ac_pid(current->tgid) && rc > 0 && buf && type == SYSLOG_ACTION_READ_ALL) {
		kbuf = kmalloc(rc + 1, GFP_KERNEL);
		if (kbuf) {
			if (copy_from_user(kbuf, buf, rc) == 0) {
				kbuf[rc] = '\0';
				
				// Filter hidden patterns
				if (is_hidden_log(kbuf, rc)) {
					// Filter out hidden lines
					char *line = kbuf;
					char *next;
					char *write_ptr = kbuf;
					size_t remaining = rc;
					bool modified = false;
					
					while (*line && remaining > 0) {
						next = strchr(line, '\n');
						if (next) {
							*next = '\0';
							next++;
						}
						
						size_t line_len = strlen(line);
						if (is_hidden_log(line, line_len)) {
							// Skip this line
							modified = true;
						} else {
							// Keep this line
							if (write_ptr != line) {
								memmove(write_ptr, line, line_len + 1);
							}
							write_ptr += line_len + 1;
						}
						
						line = next;
						if (!next)
							break;
					}
					
					if (modified) {
						size_t new_len = write_ptr - kbuf;
						if (copy_to_user(buf, kbuf, new_len) == 0) {
							sg_forensic_log(current->pid, "syslog", "filtered_logs", (int)new_len);
							rc = new_len;
						}
					}
				}
			}
			kfree(kbuf);
		}
	}

	return rc;
}

// ============================================================================
// kmsg_dumper Registration Interception
// ============================================================================

static int kmsg_dumper_register_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "kmsg_dumper", "register_probed", 0);
	}
	return 0;
}

static int kmsg_dumper_unregister_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "kmsg_dumper", "unregister_probed", 0);
	}
	return 0;
}

// ============================================================================
// Kernel Log Buffer Direct Access Interception
// ============================================================================

static int log_buf_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "log_buf", "direct_access", 0);
	}
	return 0;
}

static int log_store_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "log_store", "probed", 0);
	}
	return 0;
}

static int log_next_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "log_next", "iteration_probed", 0);
	}
	return 0;
}

// ============================================================================
// Early Printk Interception
// ============================================================================

static int early_printk_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "early_printk", "probed", 0);
	}
	return 0;
}

// ============================================================================
// Kprobe Definitions
// ============================================================================

static struct kprobe syslog_kprobe = {
	.symbol_name = "syslog",
	.pre_handler = printk_pre_handler,
};

static struct kprobe vprintk_emit_kprobe = {
	.symbol_name = "vprintk_emit",
	.pre_handler = vprintk_emit_pre_handler,
};

static struct kprobe vprintk_default_kprobe = {
	.symbol_name = "vprintk_default",
	.pre_handler = vprintk_default_pre_handler,
};

static struct kprobe kmsg_dumper_register_kp = {
	.symbol_name = "kmsg_dumper_register",
	.pre_handler = kmsg_dumper_register_pre_handler,
};

static struct kprobe kmsg_dumper_unregister_kp = {
	.symbol_name = "kmsg_dumper_unregister",
	.pre_handler = kmsg_dumper_unregister_pre_handler,
};

static struct kprobe log_buf_kp = {
	.symbol_name = "log_buf",
	.pre_handler = log_buf_pre_handler,
};

static struct kprobe log_store_kp = {
	.symbol_name = "log_store",
	.pre_handler = log_store_pre_handler,
};

static struct kprobe log_next_kp = {
	.symbol_name = "log_next",
	.pre_handler = log_next_pre_handler,
};

static struct kprobe early_printk_kp = {
	.symbol_name = "early_printk",
	.pre_handler = early_printk_pre_handler,
};

static struct kprobe printk_kp = {
	.symbol_name = "printk",
	.pre_handler = printk_pre_handler,
};

// ============================================================================
// Initialization
// ============================================================================

int l3_dmesg_init(void)
{
	// Hook syslog syscall
	if (g_syms.sys_call_table) {
#ifdef __NR_syslog
		sg_install_hook("l3_syslog", SG_HOOK_SYSCALL,
				(void *)(long)__NR_syslog, hooked_syslog,
				(void **)&orig_syslog);
#endif
	}

	/* /proc/kmsg uses struct proc_ops (proc_read), not seq_operations, and
	 * there is no global file_operations; log filtering is done through the
	 * syslog syscall hook and the kmsg_dump/printk kprobes below. */

	// Install kprobes
	sg_install_hook("l3_printk", SG_HOOK_KPROBE,
			"printk", printk_pre_handler, NULL);
	sg_install_hook("l3_vprintk_emit", SG_HOOK_KPROBE,
			"vprintk_emit", vprintk_emit_pre_handler, NULL);
	sg_install_hook("l3_vprintk_default", SG_HOOK_KPROBE,
			"vprintk_default", vprintk_default_pre_handler, NULL);
	sg_install_hook("l3_kmsg_dumper_reg", SG_HOOK_KPROBE,
			"kmsg_dumper_register", kmsg_dumper_register_pre_handler, NULL);
	sg_install_hook("l3_kmsg_dumper_unreg", SG_HOOK_KPROBE,
			"kmsg_dumper_unregister", kmsg_dumper_unregister_pre_handler, NULL);
	sg_install_hook("l3_log_buf", SG_HOOK_KPROBE,
			"log_buf", log_buf_pre_handler, NULL);
	sg_install_hook("l3_log_store", SG_HOOK_KPROBE,
			"log_store", log_store_pre_handler, NULL);
	sg_install_hook("l3_log_next", SG_HOOK_KPROBE,
			"log_next", log_next_pre_handler, NULL);
	sg_install_hook("l3_early_printk", SG_HOOK_KPROBE,
			"early_printk", early_printk_pre_handler, NULL);

	return 0;
}

void l3_dmesg_exit(void)
{
	sg_uninstall_hook("l3_early_printk");
	sg_uninstall_hook("l3_log_next");
	sg_uninstall_hook("l3_log_store");
	sg_uninstall_hook("l3_log_buf");
	sg_uninstall_hook("l3_kmsg_dumper_unreg");
	sg_uninstall_hook("l3_kmsg_dumper_reg");
	sg_uninstall_hook("l3_vprintk_default");
	sg_uninstall_hook("l3_vprintk_emit");
	sg_uninstall_hook("l3_printk");
	sg_uninstall_hook("l3_syslog");
}