// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 1: Timing Attack Defense
 * 
 * CRITICAL LAYER - Timing attacks are the #1 way to detect hooks.
 * Comprehensive defense against all timing side-channels.
 */

#include <linux/kernel.h>
#include <linux/hrtimer.h>
#include <linux/ktime.h>
#include <linux/uaccess.h>
#include <linux/timekeeping.h>
#include <linux/time.h>
#include <linux/timer.h>
#include <linux/hrtimer.h>
#include <linux/timerfd.h>
#include <linux/perf_event.h>
#include <linux/sched/clock.h>
#include <linux/sched/task.h>
#include <linux/cpumask.h>
#include <uapi/asm/unistd.h>
#include <asm/ptrace.h>
#include <asm/unistd.h>
#include "singularity_core.h"

// ============================================================================
// Timing Defense Configuration
// ============================================================================

struct timing_defense_state {
	// Per-CPU jitter seeds
	u64 jitter_seed[NR_CPUS];
	// Per-PID timing offset
	u64 pid_offset[65536];
	// PMU blocked flags
	atomic_t pmu_blocked;
	// Clock sources spoofed
	bool clock_spoofed;
	// CNTVCT offset for AC processes
	s64 cntvct_offset;
} g_timing_state;

// ============================================================================
// CNTVCT_EL0 Interception (Virtual Counter)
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

static inline bool is_sysreg(u8 op0, u8 op1, u8 crn, u8 crm, u8 op2,
			     u8 e_op0, u8 e_op1, u8 e_crn, u8 e_crm, u8 e_op2)
{
	return op0 == e_op0 && op1 == e_op1 && crn == e_crn && crm == e_crm && op2 == e_op2;
}

static int kprobe_cntvct_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	u32 mrs_instr;
	u8 rt, op0, op1, crn, crm, op2;
	unsigned long *target_reg;
	u64 cntvct_val;

	mrs_instr = *(u32 *)instruction_pointer(regs);
	if (!decode_mrs_instr(mrs_instr, &rt, &op0, &op1, &crn, &crm, &op2))
		return 0;

	// CNTVCT_EL0: op0=3, op1=3, crn=14, crm=0, op2=0
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 3, 14, 0, 0)) {
		target_reg = (unsigned long *)&regs->regs[rt];
		
		// For AC processes, add a small randomized offset
		cntvct_val = ktime_get_ns();
		if (sg_forensic_is_ac_pid(current->tgid)) {
			cntvct_val += g_timing_state.cntvct_offset;
			sg_forensic_log(current->pid, "cntvct_el0", "spoofed_offset", (int)g_timing_state.cntvct_offset);
		}
		
		*(u64 *)target_reg = cntvct_val;
		regs->pc += 4;
		sg_forensic_log(current->pid, "cntvct_el0", "spoofed", 0);
		return 1;
	}

	// PMCCTR_EL0 (Performance Monitors Cycle Counter)
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 3, 14, 0, 1)) {
		sg_forensic_log(current->pid, "pmu", "pmcctr_blocked", 0);
		return 1; // Block access
	}

	// PMXEVCTR_EL0 (Performance Monitors Event Counter)
	if (is_sysreg(op0, op1, crn, crm, op2, 3, 3, 14, 0, 2)) {
		sg_forensic_log(current->pid, "pmu", "pmxevctr_blocked", 0);
		return 1;
	}

	return 0;
}

// ============================================================================
// PMU (Performance Monitoring Unit) Blocking
// ============================================================================

static sg_syscall_fn_t orig_perf_event_open;

static asmlinkage long hooked_perf_event_open(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	struct perf_event_attr __user *attr = (struct perf_event_attr __user *)a0;
	pid_t pid = (pid_t)a1;

	/*
	 * Refusing every perf_event_open() for the protected process broke all
	 * legitimate profiling.  Only hardware counter events are refused;
	 * software events and tracepoints pass through to the real syscall.
	 */
	if (sg_forensic_is_ac_pid(current->tgid) && attr) {
		struct perf_event_attr kattr;

		if (copy_from_user(&kattr, attr, sizeof(kattr)) == 0 &&
		    kattr.type == PERF_TYPE_HARDWARE) {
			sg_forensic_log(current->pid, "perf_event_open",
					"blocked_pmu", -EACCES);
			atomic_inc(&g_timing_state.pmu_blocked);
			return -EACCES;
		}
	}

	// For non-AC, allow but log if suspicious
	if (attr) {
		struct perf_event_attr kattr;
		if (copy_from_user(&kattr, attr, sizeof(kattr)) == 0) {
			if (kattr.type == PERF_TYPE_HARDWARE &&
			    (kattr.config == PERF_COUNT_HW_CPU_CYCLES ||
			     kattr.config == PERF_COUNT_HW_INSTRUCTIONS ||
			     kattr.config == PERF_COUNT_HW_CACHE_REFERENCES ||
			     kattr.config == PERF_COUNT_HW_CACHE_MISSES)) {
				sg_forensic_log(current->pid, "perf_event_open", "hardware_counter_requested", kattr.config);
			}
		}
	}

	return orig_perf_event_open ? orig_perf_event_open(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

// ============================================================================
// clock_gettime Hook with Cryptographic Jitter
// ============================================================================

static sg_syscall_fn_t orig_clock_gettime;
static sg_syscall_fn_t orig_clock_getres;

static u64 get_cryptographic_jitter(pid_t pid)
{
	// Use a deterministic but unpredictable jitter based on:
	// - Current time
	// - PID
	// - CPU ID
	// - Random seed
	u64 seed = ktime_get_ns() ^ ((u64)pid << 32) ^
		   ((u64)smp_processor_id() << 16) ^
		   g_timing_state.jitter_seed[smp_processor_id()];
	
	// Simple xorshift64*
	seed ^= seed >> 12;
	seed ^= seed << 25;
	seed ^= seed >> 27;
	seed *= 0x2545F4914F6CDD1DULL;
	
	g_timing_state.jitter_seed[smp_processor_id()] = seed;
	
	// Return jitter in range 0-100μs (enough to break timing attacks, not enough to break apps)
	return seed % 100000;
}

static asmlinkage long hooked_clock_gettime(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	long rc;
	clockid_t which_clock = (clockid_t)a0;
	struct timespec64 __user *tp = (struct timespec64 __user *)a1;
	struct timespec64 kts;

	if (!orig_clock_gettime)
		return -ENOSYS;

	rc = orig_clock_gettime(a0, a1, a2, a3, a4, a5);
	if (rc != 0)
		return rc;

	if (sg_forensic_is_ac_pid(current->tgid) &&
	    (which_clock == CLOCK_MONOTONIC ||
	     which_clock == CLOCK_BOOTTIME || which_clock == CLOCK_REALTIME ||
	     which_clock == CLOCK_MONOTONIC_COARSE || which_clock == CLOCK_REALTIME_COARSE)) {
		if (copy_from_user(&kts, tp, sizeof(kts)) == 0) {
			/*
			 * Floor to 100us.  Adding a fresh random offset on
			 * every call made successive reads run backwards and
			 * broke timers and timeouts; flooring is monotonic -
			 * a <= b implies floor(a) <= floor(b) - while still
			 * masking the low bits used for timing side channels.
			 */
			kts.tv_nsec -= kts.tv_nsec % 100000;
			if (copy_to_user(tp, &kts, sizeof(kts)) == 0) {
				sg_forensic_log(current->pid, "clock_gettime",
						"timing_quantized", 0);
			}
		}
	}

	return rc;
}

static asmlinkage long hooked_clock_getres(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	long rc;
	clockid_t which_clock = (clockid_t)a0;
	struct timespec64 __user *tp = (struct timespec64 __user *)a1;
	struct timespec64 kts;

	if (!orig_clock_getres)
		return -ENOSYS;

	rc = orig_clock_getres(a0, a1, a2, a3, a4, a5);
	if (rc != 0)
		return rc;

	if (sg_forensic_is_ac_pid(current->tgid) &&
	    (which_clock == CLOCK_MONOTONIC || which_clock == CLOCK_MONOTONIC_RAW ||
	     which_clock == CLOCK_BOOTTIME || which_clock == CLOCK_REALTIME)) {
		if (copy_from_user(&kts, tp, sizeof(kts)) == 0) {
			// Spoof resolution to 1μs instead of actual 1ns
			kts.tv_sec = 0;
			kts.tv_nsec = 1000;
			if (copy_to_user(tp, &kts, sizeof(kts)) == 0) {
				sg_forensic_log(current->pid, "clock_getres", "spoofed_resolution", 1000);
			}
		}
	}

	return rc;
}

// ============================================================================
// clock_nanosleep / nanosleep Hooks
// ============================================================================

static sg_syscall_fn_t orig_clock_nanosleep;
static sg_syscall_fn_t orig_nanosleep;

static asmlinkage long hooked_clock_nanosleep(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	clockid_t which_clock = (clockid_t)a0;
	int flags = (int)a1;
	struct timespec64 __user *rqtp = (struct timespec64 __user *)a2;
	struct timespec64 __user *rmtp = (struct timespec64 __user *)a3;

	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "clock_nanosleep", "timing_probed", (int)which_clock);
		(void)flags;
		(void)rqtp;
		(void)rmtp;
	}

	return orig_clock_nanosleep ? orig_clock_nanosleep(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_nanosleep(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	struct timespec64 __user *rqtp = (struct timespec64 __user *)a0;
	struct timespec64 __user *rmtp = (struct timespec64 __user *)a1;

	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "nanosleep", "timing_probed", 0);
	}

	return orig_nanosleep ? orig_nanosleep(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

// ============================================================================
// Timerfd Hooks
// ============================================================================

static sg_syscall_fn_t orig_timerfd_create;
static sg_syscall_fn_t orig_timerfd_settime;
static sg_syscall_fn_t orig_timerfd_gettime;

static asmlinkage long hooked_timerfd_create(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	int clockid = (int)a0;
	int flags = (int)a1;

	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "timerfd_create", "timer_created", clockid);
	}

	return orig_timerfd_create ? orig_timerfd_create(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_timerfd_settime(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	int ufd = (int)a0;
	int flags = (int)a1;

	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "timerfd_settime", "timer_armed", 0);
	}

	return orig_timerfd_settime ? orig_timerfd_settime(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_timerfd_gettime(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	int ufd = (int)a0;

	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "timerfd_gettime", "timer_read", ufd);
	}

	return orig_timerfd_gettime ? orig_timerfd_gettime(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

// ============================================================================
// Sched Clock Observation
// ============================================================================

/*
 * sched_clock has no stable function-pointer symbol across architectures, so
 * it cannot be wrapped with SG_HOOK_FNPTR.  Register a kprobe to observe
 * calls from adversary processes; userspace timing is already jittered at
 * clock_gettime.  Replacing sched_clock's return value would destabilize the
 * scheduler and is intentionally avoided.
 */
static int sched_clock_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid))
		sg_forensic_log(current->pid, "sched_clock", "probed", 0);
	return 0;
}

// ============================================================================
// PMU Cycle Counter (PMCCTR) Interception
// ============================================================================

static int kprobe_pmu_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "pmu", "access_attempt", 0);
	}
	return 0;
}

// ============================================================================
// Hrtimer Hooks
// ============================================================================

static int hrtimer_start_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "hrtimer", "start_probed", 0);
	}
	return 0;
}

static int hrtimer_cancel_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "hrtimer", "cancel_probed", 0);
	}
	return 0;
}

// ============================================================================
// Time Namespace Handling
// ============================================================================

static int time_ns_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "time_ns", "time_namespace_access", 0);
	}
	return 0;
}

// ============================================================================
// Initialization
// ============================================================================

int l1_timing_init(void)
{
	memset(&g_timing_state, 0, sizeof(g_timing_state));
	
	// Initialize per-CPU jitter seeds
	{
		int i;

		for (i = 0; i < NR_CPUS; i++) {
			g_timing_state.jitter_seed[i] =
				ktime_get_ns() ^ (i + 1) * 0x9E3779B97F4A7C15ULL;
		}
	}

	// Initialize timing offset for AC processes
	g_timing_state.cntvct_offset = 0;

	if (g_syms.sys_call_table) {
#ifdef __NR_perf_event_open
		sg_install_hook("l1_perf_event", SG_HOOK_SYSCALL,
				(void *)(long)__NR_perf_event_open,
				hooked_perf_event_open,
				(void **)&orig_perf_event_open);
#endif
#ifdef __NR_clock_gettime
		sg_install_hook("l1_clock_gettime", SG_HOOK_SYSCALL,
				(void *)(long)__NR_clock_gettime,
				hooked_clock_gettime,
				(void **)&orig_clock_gettime);
#endif
#ifdef __NR_clock_getres
		sg_install_hook("l1_clock_getres", SG_HOOK_SYSCALL,
				(void *)(long)__NR_clock_getres,
				hooked_clock_getres,
				(void **)&orig_clock_getres);
#endif
#ifdef __NR_clock_nanosleep
		sg_install_hook("l1_clock_nanosleep", SG_HOOK_SYSCALL,
				(void *)(long)__NR_clock_nanosleep,
				hooked_clock_nanosleep,
				(void **)&orig_clock_nanosleep);
#endif
#ifdef __NR_nanosleep
		sg_install_hook("l1_nanosleep", SG_HOOK_SYSCALL,
				(void *)(long)__NR_nanosleep,
				hooked_nanosleep,
				(void **)&orig_nanosleep);
#endif
#ifdef __NR_timerfd_create
		sg_install_hook("l1_timerfd_create", SG_HOOK_SYSCALL,
				(void *)(long)__NR_timerfd_create,
				hooked_timerfd_create,
				(void **)&orig_timerfd_create);
#endif
#ifdef __NR_timerfd_settime
		sg_install_hook("l1_timerfd_settime", SG_HOOK_SYSCALL,
				(void *)(long)__NR_timerfd_settime,
				hooked_timerfd_settime,
				(void **)&orig_timerfd_settime);
#endif
#ifdef __NR_timerfd_gettime
		sg_install_hook("l1_timerfd_gettime", SG_HOOK_SYSCALL,
				(void *)(long)__NR_timerfd_gettime,
				hooked_timerfd_gettime,
				(void **)&orig_timerfd_gettime);
#endif
	}

	// Install kprobes for timing sources
	sg_install_hook("l1_cntvct", SG_HOOK_KPROBE,
			"do_undefined_instruction",
			(void *)kprobe_cntvct_pre_handler, NULL);
	
	sg_install_hook("l1_pmu", SG_HOOK_KPROBE,
			"perf_event_open",
			(void *)kprobe_pmu_pre_handler, NULL);

	sg_install_hook("l1_hrtimer_start", SG_HOOK_KPROBE,
			"hrtimer_start",
			(void *)hrtimer_start_pre_handler, NULL);

	sg_install_hook("l1_hrtimer_cancel", SG_HOOK_KPROBE,
			"hrtimer_cancel",
			(void *)hrtimer_cancel_pre_handler, NULL);

	sg_install_hook("l1_time_ns", SG_HOOK_KPROBE,
			"time_namespace_init",
			(void *)time_ns_pre_handler, NULL);

	// Observe sched_clock; cannot safely wrap it.
	sg_install_hook("l1_sched_clock", SG_HOOK_KPROBE,
			"sched_clock", sched_clock_pre_handler, NULL);

	return 0;
}

void l1_timing_exit(void)
{
	sg_uninstall_hook("l1_sched_clock");
	sg_uninstall_hook("l1_time_ns");
	sg_uninstall_hook("l1_hrtimer_cancel");
	sg_uninstall_hook("l1_hrtimer_start");
	sg_uninstall_hook("l1_pmu");
	sg_uninstall_hook("l1_cntvct");
	sg_uninstall_hook("l1_timerfd_gettime");
	sg_uninstall_hook("l1_timerfd_settime");
	sg_uninstall_hook("l1_timerfd_create");
	sg_uninstall_hook("l1_nanosleep");
	sg_uninstall_hook("l1_clock_nanosleep");
	sg_uninstall_hook("l1_clock_getres");
	sg_uninstall_hook("l1_clock_gettime");
	sg_uninstall_hook("l1_perf_event");
}