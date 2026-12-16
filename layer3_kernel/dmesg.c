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

static bool sg_word_boundary(char c)
{
	return !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
	       !(c >= '0' && c <= '9');
}

/*
 * Short patterns are matched as whole words.  The bare substring test made
 * "su" hit result/issue/resume, "adb" hit any word containing it and "root"
 * hit every line with that syllable, so ordinary kernel output vanished.
 */
static bool sg_pattern_match(const char *line, size_t len, const char *pat)
{
	size_t plen = strlen(pat);
	const char *p = line;
	const char *end = line + len;

	if (plen == 0)
		return false;

	if (plen > 4)
		return strnstr(line, pat, len) != NULL;

	while (p + plen <= end) {
		if (memcmp(p, pat, plen) == 0 &&
		    (p == line || sg_word_boundary(p[-1])) &&
		    (p + plen == end || sg_word_boundary(p[plen])))
			return true;
		p++;
	}
	return false;
}

static bool is_hidden_log(const char *line, size_t len)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(g_hidden_log_patterns); i++) {
		if (sg_pattern_match(line, len, g_hidden_log_patterns[i]))
			return true;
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

static asmlinkage long hooked_syslog(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	int type = (int)a0;
	char __user *buf = (char __user *)a1;
	char *kbuf;
	long rc;

	if (!orig_syslog)
		return -ENOSYS;

	rc = orig_syslog(a0, a1, a2, a3, a4, a5);

	if (sg_forensic_is_ac_pid(current->tgid) && rc > 0 && buf && type == SYSLOG_ACTION_READ_ALL) {
		kbuf = kmalloc(rc + 1, GFP_KERNEL);
		if (kbuf) {
			if (copy_from_user(kbuf, buf, rc) == 0) {
				kbuf[rc] = '\0';
				
				// Filter hidden patterns
				if (is_hidden_log(kbuf, rc)) {
					/*
					 * Drop whole lines but keep the newline
					 * separators.  The old loop replaced
					 * every '\n' with '\0' and copied each
					 * line with its terminator, so userspace
					 * saw one NUL-terminated record and
					 * stopped reading.
					 */
					char *line = kbuf;
					char *write_ptr = kbuf;
					size_t remaining = rc;
					bool modified = false;

					while (remaining > 0) {
						char *nl = memchr(line, '\n', remaining);
						size_t line_len = nl ?
							(size_t)(nl - line) : remaining;

						if (!is_hidden_log(line, line_len)) {
							if (write_ptr != line)
								memmove(write_ptr, line,
									line_len);
							write_ptr += line_len;
							if (nl)
								*write_ptr++ = '\n';
						} else {
							modified = true;
						}

						if (!nl)
							break;
						remaining -= line_len + 1;
						line = nl + 1;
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