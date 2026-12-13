// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 5 aggregator.  Wires every injection-hiding vector and tears it down
 * in reverse order.
 */

#include <linux/kernel.h>
#include <linux/errno.h>
#include "singularity_core.h"

int l5_antidebug_init(void);
void l5_antidebug_exit(void);
int l5_dlopen_init(void);		/* dlopen_hide.c */
void l5_dlopen_exit(void);
int l5_linker_trace_init(void);		/* linker_trace.c */
void l5_linker_trace_exit(void);
int l5_ptrace_init(void);
void l5_ptrace_exit(void);
int l5_zygisk_init(void);
void l5_zygisk_exit(void);
int l5_fd_hide_init(void);
void l5_fd_hide_exit(void);
int l5_mmap_hide_init(void);
void l5_mmap_hide_exit(void);
int l5_socket_hide_init(void);
void l5_socket_hide_exit(void);

int l5_injection_init(void)
{
	int ret;

	ret = l5_antidebug_init();
	if (ret < 0)
		pr_warn(SG_LOG_TAG ": l5_antidebug degraded (%d)\n", ret);

	l5_dlopen_init();
	l5_linker_trace_init();
	l5_ptrace_init();
	l5_zygisk_init();
	l5_fd_hide_init();
	l5_mmap_hide_init();
	l5_socket_hide_init();

	return 0;
}

void l5_injection_exit(void)
{
	l5_socket_hide_exit();
	l5_mmap_hide_exit();
	l5_fd_hide_exit();
	l5_zygisk_exit();
	l5_ptrace_exit();
	l5_linker_trace_exit();
	l5_dlopen_exit();
	l5_antidebug_exit();
}

void l5_injection_on_inject(struct sg_entry *e)
{
	if (e)
		e->layer_state |= (1U << 5);
}

void l5_injection_on_exit(struct sg_entry *e)
{
	if (e)
		e->layer_state &= ~(1U << 5);
}
