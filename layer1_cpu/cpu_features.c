// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 1: CPU Feature Flags Spoofing
 * 
 * CRITICAL LAYER - CPU feature flags (HWCAP) are used by apps to detect
 * modified kernels and hook presence. Complete spoofing required.
 */

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/auxvec.h>
#include <linux/elf.h>
#include <linux/elfcore.h>
#include <linux/cpu.h>
#include <linux/smp.h>
#include <uapi/asm/unistd.h>
#include <asm/hwcap.h>
#include "singularity_core.h"

// ============================================================================
// Target CPU Feature Profile (Stock Snapdragon 8 Gen 1 / SM8450)
// ============================================================================

struct cpu_feature_profile {
	// HWCAP (AT_HWCAP)
	unsigned long hwcap;
	// HWCAP2 (AT_HWCAP2)
	unsigned long hwcap2;
	// CPU info for /proc/cpuinfo
	const char *cpu_implementer;
	const char *cpu_architecture;
	const char *cpu_variant;
	const char *cpu_part;
	const char *cpu_revision;
	const char *cpu_name;
	// CPU features array for kernel cpu_hwcaps
	unsigned long kernel_hwcaps[2];
	// Per-CPU feature override
	bool per_cpu_override[NR_CPUS];
} g_cpu_feature_profile = {
	/*
	 * Desired mask, not the advertised one.  init_cpu_feature_pointers()
	 * intersects it with the mask the kernel derived from the real core,
	 * so this table can name any SoC without ever promising a feature the
	 * hardware lacks.  Bits the core does not have are dropped and logged.
	 */
	.hwcap = HWCAP_FP | HWCAP_ASIMD | HWCAP_EVTSTRM | HWCAP_AES | HWCAP_PMULL | 
		 HWCAP_SHA1 | HWCAP_SHA2 | HWCAP_CRC32 | HWCAP_ATOMICS | HWCAP_FPHP | 
		 HWCAP_ASIMDHP | HWCAP_CPUID | HWCAP_ASIMDRDM | HWCAP_JSCVT | 
		 HWCAP_FCMA | HWCAP_LRCPC | HWCAP_DCPOP | HWCAP_SHA3 | HWCAP_SM3 | 
		 HWCAP_SM4 | HWCAP_ASIMDDP | HWCAP_SHA512 | HWCAP_SVE |
		 HWCAP_FLAGM | HWCAP_SSBS | HWCAP_PACA | HWCAP_PACG,
	.hwcap2 = HWCAP2_DCPODP | HWCAP2_SVE2 | HWCAP2_SVEAES |
		  HWCAP2_SVEPMULL | HWCAP2_SVEBITPERM | HWCAP2_SVESHA3 |
		  HWCAP2_SVESM4 | HWCAP2_SVE2P1,
	.cpu_implementer = "0x41",
	.cpu_architecture = "8",
	.cpu_variant = "0x0",
	.cpu_part = "0xd46",
	.cpu_revision = "1",
	.cpu_name = "ARMv8 Processor rev 1 (v8l)",
	.kernel_hwcaps = {0, 0},
};

// Feature list rendered from the advertised mask; see build_features_line().
static char g_features_line[256];

// ============================================================================
// /proc/cpuinfo Spoofing (Feature Flags in output)
// ============================================================================

static int (*orig_cpuinfo_show)(struct seq_file *m, void *v);

static int hooked_cpuinfo_show(struct seq_file *m, void *v)
{
	if (!orig_cpuinfo_show)
		return 0;

	size_t before = m->count;
	int rc = orig_cpuinfo_show(m, v);

	if (rc == 0 && m->count > before && m->buf && sg_forensic_is_ac_pid(current->tgid)) {
		char *line = m->buf + before;
		size_t len = m->count - before;

		// Spoof Features line
		if (strnstr(line, "Features", len)) {
			// Replace with our spoofed features
			char *features_start = strstr(line, ":");
			if (features_start) {
				features_start++;
				while (*features_start == ' ') features_start++;
				char *features_end = strchr(features_start, '\n');
				if (features_end) {
					/*
					 * The line is generated from the same mask
					 * the kernel hands out as AT_HWCAP, so
					 * cpuinfo and getauxval agree.  A literal
					 * here would advertise features the core
					 * cannot execute.
					 */
					const char *stock_features = g_features_line;
					size_t stock_len = strlen(stock_features);
					size_t suffix_len = features_end - features_start;
					ssize_t shift = (ssize_t)stock_len - (ssize_t)suffix_len;

					if (shift != 0 &&
					    (ssize_t)m->count + shift <= (ssize_t)m->size) {
						size_t tail = m->count - (features_end - m->buf);

						memmove(features_end + shift, features_end, tail);
						m->count += shift;
					}
					/*
					 * Only overwrite in place when the new line
					 * fits the old one; otherwise it would run
					 * into the next line or past m->buf.
					 */
					if (stock_len <= suffix_len)
						memcpy(features_start, stock_features,
						       stock_len);
					sg_forensic_log(current->pid, "cpuinfo", "features_spoofed", 0);
				}
			}
		}

		// Spoof CPU implementer/part/revision
		if (strnstr(line, "CPU implementer", len)) {
			char *val = strstr(line, ":");
			if (val) {
				scnprintf(val + 1, len - (size_t)(val + 1 - line),
					  " %s", g_cpu_feature_profile.cpu_implementer);
				sg_forensic_log(current->pid, "cpuinfo", "implementer_spoofed", 0);
			}
		}
		if (strnstr(line, "CPU architecture", len)) {
			char *val = strstr(line, ":");
			if (val) {
				scnprintf(val + 1, len - (size_t)(val + 1 - line),
					  " %s", g_cpu_feature_profile.cpu_architecture);
				sg_forensic_log(current->pid, "cpuinfo", "architecture_spoofed", 0);
			}
		}
		if (strnstr(line, "CPU variant", len)) {
			char *val = strstr(line, ":");
			if (val) {
				scnprintf(val + 1, len - (size_t)(val + 1 - line),
					  " %s", g_cpu_feature_profile.cpu_variant);
				sg_forensic_log(current->pid, "cpuinfo", "variant_spoofed", 0);
			}
		}
		if (strnstr(line, "CPU part", len)) {
			char *val = strstr(line, ":");
			if (val) {
				scnprintf(val + 1, len - (size_t)(val + 1 - line),
					  " %s", g_cpu_feature_profile.cpu_part);
				sg_forensic_log(current->pid, "cpuinfo", "part_spoofed", 0);
			}
		}
		if (strnstr(line, "CPU revision", len)) {
			char *val = strstr(line, ":");
			if (val) {
				scnprintf(val + 1, len - (size_t)(val + 1 - line),
					  " %s", g_cpu_feature_profile.cpu_revision);
				sg_forensic_log(current->pid, "cpuinfo", "revision_spoofed", 0);
			}
		}
	}

	return rc;
}

// ============================================================================
// Kernel CPU Feature Array
// ============================================================================

static unsigned long *g_elf_hwcap_ptr;
static unsigned long *g_elf_hwcap2_ptr;
static unsigned long orig_elf_hwcap;
static unsigned long orig_elf_hwcap2;

static const struct sg_hwcap_name {
	unsigned long bit;
	const char *name;
} sg_hwcap_names[] = {
	{ HWCAP_FP, "fp" },
	{ HWCAP_ASIMD, "asimd" },
	{ HWCAP_EVTSTRM, "evtstrm" },
	{ HWCAP_AES, "aes" },
	{ HWCAP_PMULL, "pmull" },
	{ HWCAP_SHA1, "sha1" },
	{ HWCAP_SHA2, "sha2" },
	{ HWCAP_CRC32, "crc32" },
	{ HWCAP_ATOMICS, "atomics" },
	{ HWCAP_FPHP, "fphp" },
	{ HWCAP_ASIMDHP, "asimdhp" },
	{ HWCAP_CPUID, "cpuid" },
	{ HWCAP_ASIMDRDM, "asimdrdm" },
	{ HWCAP_JSCVT, "jscvt" },
	{ HWCAP_FCMA, "fcma" },
	{ HWCAP_LRCPC, "lrcpc" },
	{ HWCAP_DCPOP, "dcpop" },
	{ HWCAP_SHA3, "sha3" },
	{ HWCAP_SM3, "sm3" },
	{ HWCAP_SM4, "sm4" },
	{ HWCAP_ASIMDDP, "asimddp" },
	{ HWCAP_SHA512, "sha512" },
	{ HWCAP_SVE, "sve" },
	{ HWCAP_FLAGM, "flagm" },
	{ HWCAP_SSBS, "ssbs" },
	{ HWCAP_PACA, "paca" },
	{ HWCAP_PACG, "pacg" },
};

static void build_features_line(void)
{
	size_t pos = 0;
	size_t i;

	g_features_line[0] = '\0';
	for (i = 0; i < ARRAY_SIZE(sg_hwcap_names); i++) {
		if (!(g_cpu_feature_profile.hwcap & sg_hwcap_names[i].bit))
			continue;
		pos += scnprintf(g_features_line + pos,
				 sizeof(g_features_line) - pos, "%s%s",
				 pos ? " " : "", sg_hwcap_names[i].name);
	}
}

/*
 * The kernel builds AT_HWCAP for every new process out of these two
 * variables, and bionic resolves memcpy/strlen/... through ifuncs keyed on
 * AT_HWCAP.  Advertising a bit the core does not implement therefore makes
 * unrelated processes execute undecodable instructions and die with SIGILL -
 * a Cortex-X2 mask on a Cortex-A55/A75 device did exactly that.
 *
 * So the advertised mask is desired & real: this layer can hide a feature but
 * can never invent one.  Dropped bits are logged once, which turns a bad
 * profile into one dmesg line instead of a device that cannot fork.
 */
static int init_cpu_feature_pointers(void)
{
	unsigned long desired = g_cpu_feature_profile.hwcap;
	unsigned long desired2 = g_cpu_feature_profile.hwcap2;
	unsigned long dropped;

	g_elf_hwcap_ptr = (unsigned long *)sg_ksym("elf_hwcap");
	g_elf_hwcap2_ptr = (unsigned long *)sg_ksym("elf_hwcap2");

	if (!g_elf_hwcap_ptr)
		return -ENOENT;

	orig_elf_hwcap = READ_ONCE(*g_elf_hwcap_ptr);
	g_cpu_feature_profile.hwcap = desired & orig_elf_hwcap;
	dropped = desired & ~orig_elf_hwcap;

	if (g_elf_hwcap2_ptr) {
		orig_elf_hwcap2 = READ_ONCE(*g_elf_hwcap2_ptr);
		g_cpu_feature_profile.hwcap2 = desired2 & orig_elf_hwcap2;
		dropped |= desired2 & ~orig_elf_hwcap2;
	} else {
		g_cpu_feature_profile.hwcap2 = 0;
	}

	if (dropped)
		pr_info(SG_LOG_TAG
			": hwcap profile trimmed to this core, dropped 0x%lx\n",
			dropped);

	if (g_cpu_feature_profile.hwcap != orig_elf_hwcap)
		WRITE_ONCE(*g_elf_hwcap_ptr, g_cpu_feature_profile.hwcap);
	if (g_elf_hwcap2_ptr &&
	    g_cpu_feature_profile.hwcap2 != orig_elf_hwcap2)
		WRITE_ONCE(*g_elf_hwcap2_ptr, g_cpu_feature_profile.hwcap2);

	build_features_line();
	return 0;
}

static void restore_cpu_feature_pointers(void)
{
	if (g_elf_hwcap_ptr)
		WRITE_ONCE(*g_elf_hwcap_ptr, orig_elf_hwcap);
	if (g_elf_hwcap2_ptr)
		WRITE_ONCE(*g_elf_hwcap2_ptr, orig_elf_hwcap2);
}

// ============================================================================
// ELF Auxiliary Vector Spoofing (AT_HWCAP, AT_HWCAP2)
// ============================================================================

static ssize_t (*orig_auxv_read)(struct file *file, char __user *buf,
				 size_t count, loff_t *ppos);

static pid_t get_pid_from_auxv(struct file *file)
{
	struct dentry *parent;
	int pid = 0;

	if (!file || !file->f_path.dentry)
		return 0;
	parent = file->f_path.dentry->d_parent;
	if (!parent || !parent->d_name.name)
		return 0;
	if (kstrtoint(parent->d_name.name, 10, &pid) < 0)
		return 0;
	return (pid_t)pid;
}

static ssize_t hooked_auxv_read(struct file *file, char __user *buf,
				 size_t count, loff_t *ppos)
{
	ssize_t rc;
	pid_t pid;
	unsigned long *kbuf;
	size_t nwords, i;
	bool modified = false;

	if (!orig_auxv_read)
		return -EINVAL;

	rc = orig_auxv_read(file, buf, count, ppos);
	if (rc <= 0 || (rc % (2 * sizeof(unsigned long))) != 0)
		return rc;

	pid = get_pid_from_auxv(file);
	if (pid <= 0 || !sg_entry_find_pid_any(pid))
		return rc;

	kbuf = kmalloc(rc, GFP_KERNEL);
	if (!kbuf)
		return rc;

	if (copy_from_user(kbuf, buf, rc)) {
		kfree(kbuf);
		return rc;
	}

	nwords = rc / sizeof(unsigned long);
	for (i = 0; i + 1 < nwords; i += 2) {
		if (kbuf[i] == AT_NULL)
			break;
		if (kbuf[i] == AT_HWCAP) {
			kbuf[i + 1] = g_cpu_feature_profile.hwcap;
			modified = true;
			sg_forensic_log(current->pid, "auxv", "hwcap_spoofed", 0);
		} else if (kbuf[i] == AT_HWCAP2) {
			kbuf[i + 1] = g_cpu_feature_profile.hwcap2;
			modified = true;
			sg_forensic_log(current->pid, "auxv", "hwcap2_spoofed", 0);
		} else if (kbuf[i] == AT_PAGESZ) {
			kbuf[i + 1] = PAGE_SIZE;
		} else if (kbuf[i] == AT_CLKTCK) {
			kbuf[i + 1] = 100;
		}
	}

	if (modified) {
		if (copy_to_user(buf, kbuf, rc))
			;
		sg_forensic_log(current->pid, "auxv", "spoofed_hwcap", 0);
	}

	kfree(kbuf);
	return rc;
}

// ============================================================================
// Per-CPU Feature Override
// ============================================================================

static int init_cpu_feature_override(void)
{
	size_t i;

	for (i = 0; i < NR_CPUS; i++)
		g_cpu_feature_profile.per_cpu_override[i] = true;
	return 0;
}

// ============================================================================
// Hardware Capability Initialization
// ============================================================================

// ============================================================================
// Initialization
// ============================================================================

int l1_features_init(void)
{
	init_cpu_feature_override();
	init_cpu_feature_pointers();

	// Hook auxv read for AT_HWCAP spoofing
	if (g_syms.auxv_fops) {
		sg_install_hook("l1_auxv_hwcap", SG_HOOK_FNPTR,
				&g_syms.auxv_fops->read, hooked_auxv_read,
				(void **)&orig_auxv_read);
	}

	// Hook cpuinfo show for feature spoofing
	if (g_syms.cpuinfo_ops) {
		sg_install_hook("l1_cpuinfo_features", SG_HOOK_FNPTR,
				&g_syms.cpuinfo_ops->show, hooked_cpuinfo_show,
				(void **)&orig_cpuinfo_show);
	}

	return 0;
}

void l1_features_exit(void)
{
	restore_cpu_feature_pointers();
	sg_uninstall_hook("l1_cpuinfo_features");
	sg_uninstall_hook("l1_auxv_hwcap");
}