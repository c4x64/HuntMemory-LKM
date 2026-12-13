// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/sched.h>
#include "singularity_core.h"

static struct task_struct *g_watchdog_task;
static bool g_watchdog_stopping;

bool sg_watchdog_is_running(void)
{
	return g_watchdog_task != NULL && !g_watchdog_stopping;
}

static int watchdog_thread_fn(void *data)
{
	while (!kthread_should_stop() && !READ_ONCE(g_watchdog_stopping)) {
		sg_hook_verify_all();
		msleep_interruptible(sg_get_watchdog_interval());
	}
	return 0;
}

static int do_exit_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (!READ_ONCE(g_watchdog_stopping) && g_watchdog_task &&
	    current == g_watchdog_task) {
		sg_forensic_log(current->pid, "watchdog", "do_exit_intercept", 1);
	}
	return 0;
}

int sg_watchdog_init(void)
{
	g_watchdog_stopping = false;

	g_watchdog_task = kthread_run(watchdog_thread_fn, NULL, "sg_watchdog");
	if (IS_ERR(g_watchdog_task)) {
		int ret = PTR_ERR(g_watchdog_task);

		g_watchdog_task = NULL;
		return ret;
	}

	if (g_syms.do_exit_fn)
		sg_install_hook("watchdog_do_exit", SG_HOOK_KPROBE,
				"do_exit", do_exit_pre_handler, NULL);

	return 0;
}

void sg_watchdog_exit(void)
{
	WRITE_ONCE(g_watchdog_stopping, true);
	sg_uninstall_hook("watchdog_do_exit");
	if (g_watchdog_task) {
		kthread_stop(g_watchdog_task);
		g_watchdog_task = NULL;
	}
}
