// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: /proc/<pid>/syscall.
 *
 * The file is single_open() and either prints "running" or the current
 * syscall number, arguments, stack pointer and program counter.  A blocked
 * injected thread can therefore leak the syscall it is inside and the PC of
 * the calling code.  Collapse the numeric form to "running"; leave the file
 * untouched when the kernel already reports that state.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/sched.h>
#include <linux/string.h>
#include "singularity_core.h"

static void sg_syscall_filter(struct seq_file *m)
{
	if (!m || !m->buf || !m->count)
		return;
	if (sg_seq_has(m, "running"))
		return;

	sg_seq_set(m, "running\n");
	sg_forensic_log(current->pid, "proc_syscall", "masked_syscall", 0);
}

int l6_syscall_install(void)
{
	return sg_proc_single_register_flags(SG_SINGLE_SYSCALL,
					     HK_FLAG_SYSCALL, "syscall",
					     sg_syscall_filter);
}

void l6_syscall_uninstall(void)
{
	sg_proc_single_unregister(SG_SINGLE_SYSCALL, sg_syscall_filter);
}
