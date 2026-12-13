// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include "singularity_core.h"

static struct proc_dir_entry *g_proc_singularity_dir;
static struct proc_dir_entry *g_proc_singularity_control;
static struct proc_dir_entry *g_proc_singularity_status;
static struct proc_dir_entry *g_proc_singularity_injections;
static struct proc_dir_entry *g_proc_singularity_forensic;
static struct proc_dir_entry *g_proc_singularity_surfaces;

static int proc_control_show(struct seq_file *m, void *v)
{
	seq_puts(m, "Singularity Control Interface\n");
	seq_puts(m, "============================\n\n");
	seq_puts(m, "Commands (write to this file):\n");
	seq_puts(m, "  inject <pid> <so_path> [flags]\n");
	seq_puts(m, "  exit <pid> <so_path>\n");
	seq_puts(m, "  forensic_clear\n");
	seq_puts(m, "  ac_threshold <value>\n");
	seq_puts(m, "  verbose_logging <0|1>\n");
	seq_puts(m, "  watchdog_interval <ms>\n");
	seq_puts(m, "  disable_layer <1-6>\n");
	seq_puts(m, "  enable_layer <1-6>\n");
	return 0;
}

static ssize_t proc_control_write(struct file *file, const char __user *buffer,
				   size_t count, loff_t *pos)
{
	char kbuf[256];
	char cmd[32];
	pid_t pid;
	char so_path[SG_PATH_MAX];
	unsigned long long flags = 0;
	int val;
	int ret;

	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;

	if (copy_from_user(kbuf, buffer, count))
		return -EFAULT;
	kbuf[count] = '\0';

	if (sscanf(kbuf, "%31s", cmd) != 1)
		return -EINVAL;

	if (strcmp(cmd, "inject") == 0) {
		if (sscanf(kbuf, "%*s %d %255s %llu", &pid, so_path, &flags) < 2)
			return -EINVAL;
		flags &= HK_FLAG_ALL;
		ret = sg_orchestrator_inject(pid, so_path,
					     flags ? (uint64_t)flags : HK_FLAG_ALL);
		return ret ? ret : count;
	}

	if (strcmp(cmd, "exit") == 0) {
		if (sscanf(kbuf, "%*s %d %255s", &pid, so_path) != 2)
			return -EINVAL;
		ret = sg_orchestrator_exit_entry(pid, so_path);
		return ret ? ret : count;
	}

	if (strcmp(cmd, "forensic_clear") == 0) {
		sg_forensic_reset();
		return count;
	}

	if (strcmp(cmd, "ac_threshold") == 0) {
		if (sscanf(kbuf, "%*s %d", &val) != 1)
			return -EINVAL;
		sg_set_ac_threshold(val);
		return count;
	}

	if (strcmp(cmd, "verbose_logging") == 0) {
		if (sscanf(kbuf, "%*s %d", &val) != 1)
			return -EINVAL;
		sg_set_verbose_logging(val != 0);
		return count;
	}

	if (strcmp(cmd, "watchdog_interval") == 0) {
		if (sscanf(kbuf, "%*s %d", &val) != 1)
			return -EINVAL;
		sg_set_watchdog_interval(val);
		return count;
	}

	if (strcmp(cmd, "disable_layer") == 0 ||
	    strcmp(cmd, "enable_layer") == 0) {
		if (sscanf(kbuf, "%*s %d", &val) != 1 ||
		    val < 1 || val > 6)
			return -EINVAL;
		sg_set_layer_disabled(val, cmd[0] == 'd');
		return count;
	}

	return -EINVAL;
}

static int proc_control_open(struct inode *inode, struct file *file)
{
	return single_open(file, proc_control_show, NULL);
}

static const struct proc_ops proc_control_ops = {
	.proc_open = proc_control_open,
	.proc_read = seq_read,
	.proc_write = proc_control_write,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static int proc_status_show(struct seq_file *m, void *v)
{
	seq_printf(m, "Singularity Status\n");
	seq_printf(m, "==================\n\n");
	seq_printf(m, "Kernel Version: %d.%d.%d\n",
		(LINUX_VERSION_CODE >> 16) & 0xff,
		(LINUX_VERSION_CODE >> 8) & 0xff,
		LINUX_VERSION_CODE & 0xff);
	seq_printf(m, "Active Entries: %d / %d\n", sg_entry_count(),
		   SG_MAX_ENTRIES);
	seq_printf(m, "Active Hooks: %d / %d\n", sg_hook_count(),
		   SG_MAX_HOOKS);
	seq_printf(m, "Registered Filters: %u\n", sg_proc_single_registered());
	seq_printf(m, "Flags Covered: %u\n", sg_proc_single_flags());
	seq_printf(m, "Forensic Records: %u / %d\n", sg_forensic_count(),
		   SG_FORENSIC_MAX);
	seq_printf(m, "Watchdog: %s\n",
		   sg_watchdog_is_running() ? "Running" : "Stopped");
	seq_printf(m, "Watchdog Interval: %d ms\n", sg_get_watchdog_interval());
	seq_printf(m, "AC Threshold: %d\n", sg_get_ac_threshold());
	seq_printf(m, "Verbose Logging: %s\n",
		   sg_is_verbose_logging() ? "Enabled" : "Disabled");
	seq_printf(m, "\nLayer Status:\n");
	{
		int i;

		for (i = 1; i <= 6; i++)
			seq_printf(m, "  Layer %d: %s\n", i,
				   sg_is_layer_disabled(i) ?
				   "DISABLED" : "ENABLED");
	}
	return 0;
}

static int proc_injections_show(struct seq_file *m, void *v)
{
	sg_entry_show(m);
	return 0;
}

static int proc_forensic_show(struct seq_file *m, void *v)
{
	sg_forensic_show(m);
	return 0;
}

static int proc_surfaces_show(struct seq_file *m, void *v)
{
	sg_proc_single_show(m);
	return 0;
}

#define SG_PROC_SEQ_FILE(name, show_fn)					\
	static int name##_open(struct inode *inode, struct file *file)	\
	{								\
		return single_open(file, show_fn, NULL);		\
	}								\
	static const struct proc_ops name##_ops = {			\
		.proc_open = name##_open,				\
		.proc_read = seq_read,					\
		.proc_lseek = seq_lseek,				\
		.proc_release = single_release,				\
	}

SG_PROC_SEQ_FILE(proc_status, proc_status_show);
SG_PROC_SEQ_FILE(proc_injections, proc_injections_show);
SG_PROC_SEQ_FILE(proc_forensic, proc_forensic_show);
SG_PROC_SEQ_FILE(proc_surfaces, proc_surfaces_show);

int sg_procfs_init(void)
{
	g_proc_singularity_dir = proc_mkdir("singularity", NULL);
	if (!g_proc_singularity_dir)
		return -ENOMEM;

	g_proc_singularity_control = proc_create("control", 0600,
		g_proc_singularity_dir, &proc_control_ops);
	g_proc_singularity_status = proc_create("status", 0400,
		g_proc_singularity_dir, &proc_status_ops);
	g_proc_singularity_injections = proc_create("injections", 0400,
		g_proc_singularity_dir, &proc_injections_ops);
	g_proc_singularity_forensic = proc_create("forensic", 0400,
		g_proc_singularity_dir, &proc_forensic_ops);
	g_proc_singularity_surfaces = proc_create("surfaces", 0400,
		g_proc_singularity_dir, &proc_surfaces_ops);

	if (!g_proc_singularity_control || !g_proc_singularity_status ||
	    !g_proc_singularity_injections || !g_proc_singularity_forensic ||
	    !g_proc_singularity_surfaces) {
		sg_procfs_exit();
		return -ENOMEM;
	}

	return 0;
}

void sg_procfs_exit(void)
{
	if (g_proc_singularity_dir) {
		proc_remove(g_proc_singularity_dir);
		g_proc_singularity_dir = NULL;
	}
}
