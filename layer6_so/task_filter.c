// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: /proc/<pid>/task directory filtering.
 *
 * Thread names such as "magisk", "ksud" or "apatchd" identify the root
 * manager.  Hide thread entries whose comm matches a known token.  The
 * directory actor receives the tid as the entry name.
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/pid.h>
#include <linux/sched/task.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#include "singularity_core.h"

static bool sg_task_comm_suspicious(const char *comm)
{
	return strstr(comm, "magisk") || strstr(comm, "ksud") ||
	       strstr(comm, "apatch") || strstr(comm, "zygisk") ||
	       strstr(comm, "lsposed") || strstr(comm, "riru") ||
	       strstr(comm, "singularity");
}

static bool sg_task_skip(struct file *file, const char *name, int namelen,
			 u64 ino)
{
	struct task_struct *task;
	struct pid *pid;
	char tmp[16];
	char comm[TASK_COMM_LEN];
	pid_t tid;
	bool hide = false;

	if (!file || !name || namelen <= 0)
		return false;
	if (name[0] == '.')
		return false;
	if (!sg_gate_entry(sg_tgid_of_pid(sg_dir_pid_from_file(file)),
			   current->tgid, HK_FLAG_TASK))
		return false;

	if (namelen >= (int)sizeof(tmp))
		return false;
	memcpy(tmp, name, namelen);
	tmp[namelen] = '\0';
	if (kstrtoint(tmp, 10, &tid) < 0)
		return false;

	pid = find_get_pid(tid);
	if (!pid)
		return false;
	task = get_pid_task(pid, PIDTYPE_PID);
	put_pid(pid);
	if (!task)
		return false;

	task_lock(task);
	strscpy(comm, task->comm, sizeof(comm));
	task_unlock(task);

	if (sg_task_comm_suspicious(comm)) {
		sg_forensic_log(current->pid, "proc_task", "hidden_thread",
				tid);
		hide = true;
	}
	put_task_struct(task);
	return hide;
}

static int (*orig_task_iterate)(struct file *, struct dir_context *);

static int sg_task_iterate(struct file *file, struct dir_context *ctx)
{
	return sg_dir_filtered_iterate(file, ctx, orig_task_iterate,
				       sg_task_skip);
}

int l6_task_install(void)
{
	if (!g_syms.task_fops || !g_syms.task_fops->iterate_shared)
		return -ENOENT;

	return sg_install_hook("l6_task", SG_HOOK_FNPTR,
			       &g_syms.task_fops->iterate_shared,
			       sg_task_iterate,
			       (void **)&orig_task_iterate);
}

void l6_task_uninstall(void)
{
	sg_uninstall_hook("l6_task");
}
