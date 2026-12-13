// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 1: CPU/Architecture Identity Spoofing
 * 
 * FOUNDATIONAL LAYER - If this fails, entire deception collapses.
 * Handles ALL system register reads, timing sources, and architecture identity.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/ctype.h>
#include <linux/kallsyms.h>
#include <asm/ptrace.h>
#include <asm/unistd.h>
#include <asm/cputype.h>
#include <asm/cpufeature.h>
#include "singularity_core.h"

// Forward declarations
int l1_timing_init(void); void l1_timing_exit(void);
int l1_cache_init(void); void l1_cache_exit(void);
int l1_features_init(void); void l1_features_exit(void);

// ============================================================================
// Target Device Profile - Stock device we're emulating
// ============================================================================

struct cpu_spoof_profile {
	// MIDR_EL1 - Main ID Register
	u64 midr_el1;
	// MPIDR_EL1 - Multiprocessor Affinity Register
	u64 mpidr_el1;
	// CTR_EL0 - Cache Type Register
	u64 ctr_el0;
	// ID Registers
	u64 id_aa64isar0_el1;
	u64 id_aa64isar1_el1;
	u64 id_aa64mmfr0_el1;
	u64 id_aa64mmfr1_el1;
	u64 id_aa64mmfr2_el1;
	u64 id_aa64pfr0_el1;
	u64 id_aa64pfr1_el1;
	// Cache info
	u64 clidr_el1;
	u64 ccsidr_el1;
	// TLB info
	u64 id_aa64mmfr3_el1;
	// CPU features (HWCAP)
	unsigned long hwcap;
	unsigned long hwcap2;
	// CPU info for /proc/cpuinfo
	const char *cpu_implementer;
	const char *cpu_architecture;
	const char *cpu_variant;
	const char *cpu_part;
	const char *cpu_revision;
	const char *cpu_name;
} g_cpu_profile = {
	// Snapdragon 8 Gen 1 (SM8450) - common stock device
	.midr_el1 = 0xC0000000 | (0x41 << 24) | (0xD46 << 16) | (0x0 << 4) | 0x1, // ARM, Cortex-X2
	.mpidr_el1 = 0x80000000 | (0x0 << 8) | (0x0 << 0), // Single cluster, CPU 0
	.ctr_el0 = 0x8444C004, // Cache line size 64, L1 4-way, L2 8-way
	.id_aa64isar0_el1 = 0x00011111,
	.id_aa64isar1_el1 = 0x00011111,
	.id_aa64mmfr0_el1 = 0x00001124,
	.id_aa64mmfr1_el1 = 0x00000000,
	.id_aa64mmfr2_el1 = 0x00000000,
	.id_aa64pfr0_el1 = 0x00000131,
	.id_aa64pfr1_el1 = 0x00000001,
	.clidr_el1 = 0x0A200023, // 3 levels, L1 I+D, L2 unified, L3 unified
	.ccsidr_el1 = 0x7003E03A, // 64KB L1D, 4-way, 64-byte line
	.id_aa64mmfr3_el1 = 0x00000000,
	.hwcap = HWCAP_FP | HWCAP_ASIMD | HWCAP_EVTSTRM | HWCAP_AES | HWCAP_PMULL | HWCAP_SHA1 | HWCAP_SHA2 | HWCAP_CRC32 | HWCAP_ATOMICS | HWCAP_FPHP | HWCAP_ASIMDHP | HWCAP_CPUID | HWCAP_ASIMDRDM | HWCAP_JSCVT | HWCAP_FCMA | HWCAP_LRCPC | HWCAP_DCPOP | HWCAP_SHA3 | HWCAP_SM3 | HWCAP_SM4 | HWCAP_ASIMDDP | HWCAP_SHA512 | HWCAP_SVE | HWCAP_SVE2 | HWCAP_SVEAES | HWCAP_SVEPMULL | HWCAP_SVEBITPERM | HWCAP_SVESHA3 | HWCAP_SVESM4 | HWCAP_FLAGM | HWCAP_SSBS | HWCAP_PACA | HWCAP_PACG,
	.hwcap2 = HWCAP2_DCPODP | HWCAP2_SVE2P1 | HWCAP2_SVE2P2,
	.cpu_implementer = "0x41",
	.cpu_architecture = "8",
	.cpu_variant = "0x0",
	.cpu_part = "0xd46",
	.cpu_revision = "1",
	.cpu_name = "ARMv8 Processor rev 1 (v8l)",
};

// ============================================================================
// System Register Decoding
// ============================================================================

static inline bool decode_mrs_instr(u32 instr, u8 *rt, u8 *op0, u8 *op1, u8 *crn, u8 *crm, u8 *op2)
{
	if ((instr & 0xFFE00000) != 0xD5380000)
		return false;

	*rt = instr & 0x1F;
	*op0 = (instr >> 19) & 0x1;
	*op1 = (instr >> 16) & 0x7;
	*crn = (instr >> 12) & 0xF;
	*crm = (instr >> 8) & 0xF;
	*op2 = (instr >> 5) & 0x7;
	return true;
}

static inline bool decode_msr_instr(u32 instr, u8 *rt, u8 *op0, u8 *op1, u8 *crn, u8 *crm, u8 *op2)
{
	if ((instr & 0xFFE00000) != 0xD5180000)
		return false;

	*rt = instr & 0x1F;
	*op0 = (instr >> 19) & 0x1;
	*op1 = (instr >> 16) & 0x7;
	*crn = (instr >> 12) & 0xF;
	*crm = (instr >> 8) & 0xF;
	*op2 = (instr >> 5) & 0x7;
	return true;
}

static inline bool is_sysreg(u8 op0, u8 op1, u8 crn, u8 crm, u8 op2,
			     u8 e_op0, u8 e_op1, u8 e_crn, u8 e_crm, u8 e_op2)
{
	return op0 == e_op0 && op1 == e_op1 && crn == e_crn && crm == e_crm && op2 == e_op2;
}

static u64 get_spoofed_sysreg(u8 op0, u8 op1, u8 crn, u8 crm, u8 op2)
{
	// MIDR_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 0, 0, 0, 0))
		return g_cpu_profile.midr_el1;
	// MPIDR_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 0, 0, 0, 5))
		return g_cpu_profile.mpidr_el1;
	// CTR_EL0
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 0, 0, 0, 1))
		return g_cpu_profile.ctr_el0;
	// ID_AA64ISAR0_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 0, 0, 6, 0))
		return g_cpu_profile.id_aa64isar0_el1;
	// ID_AA64ISAR1_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 0, 0, 6, 1))
		return g_cpu_profile.id_aa64isar1_el1;
	// ID_AA64MMFR0_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 0, 0, 7, 0))
		return g_cpu_profile.id_aa64mmfr0_el1;
	// ID_AA64MMFR1_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 0, 0, 7, 1))
		return g_cpu_profile.id_aa64mmfr1_el1;
	// ID_AA64MMFR2_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 0, 0, 7, 2))
		return g_cpu_profile.id_aa64mmfr2_el1;
	// ID_AA64PFR0_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 0, 0, 4, 0))
		return g_cpu_profile.id_aa64pfr0_el1;
	// ID_AA64PFR1_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 0, 0, 4, 1))
		return g_cpu_profile.id_aa64pfr1_el1;
	// CLIDR_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 0, 0, 0, 6))
		return g_cpu_profile.clidr_el1;
	// CCSIDR_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 1, 0, 0, 0))
		return g_cpu_profile.ccsidr_el1;
	// ID_AA64MMFR3_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 0, 0, 7, 3))
		return g_cpu_profile.id_aa64mmfr3_el1;
	// REVIDR_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 0, 0, 0, 6))
		return 0x0;
	// AIDR_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 1, 0, 0, 7))
		return 0x0;
	// CSSELR_EL1
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 2, 15, 0, 1))
		return 0x0;

	return 0;
}

// ============================================================================
// MRS Instruction Interception (System Register Reads)
// ============================================================================

static int kprobe_mrs_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	u32 mrs_instr;
	u8 rt, op0, op1, crn, crm, op2;
	unsigned long *target_reg;
	u64 spoofed_val = 0;
	bool handled = false;

	mrs_instr = *(u32 *)instruction_pointer(regs);
	if (!decode_mrs_instr(mrs_instr, &rt, &op0, &op1, &crn, &crm, &op2))
		return 0;

	spoofed_val = get_spoofed_sysreg(op0, op1, crn, crm, op2);
	if (spoofed_val != 0) {
		handled = true;
	} else {
		// Log unhandled but don't block
		sg_forensic_log(current->pid, "cpu_arch", "mrs_unhandled", 
			(int)(op0<<24 | op1<<21 | crn<<16 | crm<<12 | op2<<5 | rt));
	}

	if (handled) {
		target_reg = (unsigned long *)&regs->regs[rt];
		*target_reg = spoofed_val;
		regs->pc += 4;
		sg_forensic_log(current->pid, "cpu_arch", "mrs_spoofed", 
			(int)(op0<<24 | op1<<21 | crn<<16 | crm<<12 | op2<<5 | rt));
		return 1;
	}

	return 0;
}

// ============================================================================
// MSR Instruction Interception (System Register Writes - log but allow)
// ============================================================================

static int kprobe_msr_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	u32 msr_instr;
	u8 rt, op0, op1, crn, crm, op2;

	msr_instr = *(u32 *)instruction_pointer(regs);
	if (!decode_msr_instr(msr_instr, &rt, &op0, &op1, &crn, &crm, &op2))
		return 0;

	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "cpu_arch", "msr_write", 
			(int)(op0<<24 | op1<<21 | crn<<16 | crm<<12 | op2<<5 | rt));
	}

	// Allow writes but log them
	return 0;
}

// ============================================================================
// /proc/cpuinfo Spoofing
// ============================================================================

static int (*orig_cpuinfo_show)(struct seq_file *m, void *v);

static int hooked_cpuinfo_show(struct seq_file *m, void *v)
{
	if (!orig_cpuinfo_show)
		return 0;

	// We could completely rewrite the output, but for now just let original run
	// and the MRS hooks will handle register reads
	return orig_cpuinfo_show(m, v);
}

// ============================================================================
// Kprobes for MRS/MSR interception
// ============================================================================

static struct kprobe mrs_kprobe = {
	.symbol_name = "do_undefined_instruction",
	.pre_handler = kprobe_mrs_pre_handler,
};

static struct kprobe msr_kprobe = {
	.symbol_name = "do_undefined_instruction",
	.pre_handler = kprobe_msr_pre_handler,
};

// ============================================================================
// Init/Exit
// ============================================================================

int l1_cpu_init(void)
{
	if (g_syms.cpuinfo_ops)
		sg_install_hook("l1_cpuinfo", SG_HOOK_FNPTR,
				&g_syms.cpuinfo_ops->show, hooked_cpuinfo_show,
				(void **)&orig_cpuinfo_show);

	// Install MRS/MSR interception via undefined instruction handler
	sg_install_hook("l1_mrs", SG_HOOK_KPROBE,
			"do_undefined_instruction",
			(void *)kprobe_mrs_pre_handler, NULL);
	sg_install_hook("l1_msr", SG_HOOK_KPROBE,
			"do_undefined_instruction",
			(void *)kprobe_msr_pre_handler, NULL);

	l1_timing_init();
	l1_cache_init();
	l1_features_init();
	return 0;
}

void l1_cpu_exit(void)
{
	l1_features_exit();
	l1_cache_exit();
	l1_timing_exit();
	sg_uninstall_hook("l1_cpuinfo");
	sg_uninstall_hook("l1_mrs");
	sg_uninstall_hook("l1_msr");
}

void l1_cpu_on_inject(struct sg_entry *e)
{
	if (e)
		e->layer_state |= (1U << 1);
}

void l1_cpu_on_exit(struct sg_entry *e)
{
	if (e)
		e->layer_state &= ~(1U << 1);
}