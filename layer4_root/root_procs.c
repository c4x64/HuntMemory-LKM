// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 4: hide root-manager processes from the /proc pid listing.
 *
 * The listing is produced by proc_root_readdir() through the readdir actor in
 * dir_context, not by a seq_file.  Patching the function address itself is
 * useless (and the previous code patched its own pointer variable), so the
 * real file_operations slots are wrapped instead:
 *
 *   /proc                proc_root_operations.iterate_shared
 *   /proc/<pid>/task     proc_task_operations.iterate_shared
 *
 * The wrapper runs the original iterator with a copied dir_context whose
 * actor drops matching names, then writes the advanced position back.
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/string.h>
#include <linux/kprobes.h>
#include "singularity_core.h"

static const char *const g_hidden_root_procs[] = {
	"magiskd",
	"ksud",
	"apatchd",
	"su",
	"zygiskd",
	"cp32",
	"cp64",
	"magiskpolicy",
	"magiskhide",
	"magisklogd",
};

static bool comm_matches(const char *comm)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(g_hidden_root_procs); i++)
		if (strcmp(comm, g_hidden_root_procs[i]) == 0)
			return true;
	return false;
}

/*
 * Both /proc and /proc/<pid>/task emit numeric entry names.  Resolve the
 * entry to its task and match the thread name, which is what identifies a
 * root manager; comparing the numeric text against the name list never hit.
 */
static bool is_hidden_proc(const char *name, int namelen)
{
	struct task_struct *task;
	struct pid *pid;
	char tmp[16];
	char comm[TASK_COMM_LEN];
	int raw;
	int i;

	if (!name || namelen <= 0 || namelen >= (int)sizeof(tmp))
		return false;
	memcpy(tmp, name, namelen);
	tmp[namelen] = '\0';

	/* Some proc surfaces emit a comm directly. */
	for (i = 0; i < ARRAY_SIZE(g_hidden_root_procs); i++) {
		const char *cand = g_hidden_root_procs[i];
		size_t len = strlen(cand);

		if ((size_t)namelen == len && memcmp(name, cand, len) == 0)
			return true;
	}

	if (kstrtoint(tmp, 10, &raw) < 0 || raw <= 0)
		return false;

	pid = find_get_pid(raw);
	if (!pid)
		return false;
	task = get_pid_task(pid, PIDTYPE_PID);
	put_pid(pid);
	if (!task)
		return false;

	task_lock(task);
	strscpy(comm, task->comm, sizeof(comm));
	task_unlock(task);
	put_task_struct(task);

	return comm_matches(comm);
}

struct hidden_readdir_ctx {
	struct dir_context ctx;
	struct dir_context *orig;
};

static int hidden_actor(struct dir_context *ctx, const char *name, int namelen,
			loff_t offset, u64 ino, unsigned int d_type)
{
	struct hidden_readdir_ctx *hctx =
		container_of(ctx, struct hidden_readdir_ctx, ctx);

	if (sg_untrusted_caller() && name && is_hidden_proc(name, namelen)) {
		sg_forensic_log(current->pid, "proc_readdir", "hidden_proc", 0);
		return 0;
	}

	return hctx->orig->actor(hctx->orig, name, namelen, offset, ino,
				 d_type);
}

static int (*orig_root_readdir)(struct file *file, struct dir_context *ctx);
static int (*orig_task_readdir)(struct file *file, struct dir_context *ctx);

static int run_hidden_readdir(int (*orig)(struct file *,
					  struct dir_context *),
			      struct file *file, struct dir_context *ctx)
{
	struct hidden_readdir_ctx hctx = {
		.ctx = {
			.actor = hidden_actor,
			.pos = ctx->pos,
		},
		.orig = ctx,
	};
	int ret;

	if (!orig)
		return -ENOENT;

	ret = orig(file, &hctx.ctx);
	ctx->pos = hctx.ctx.pos;
	return ret;
}

static int hooked_root_readdir(struct file *file, struct dir_context *ctx)
{
	return run_hidden_readdir(orig_root_readdir, file, ctx);
}

static int hooked_task_readdir(struct file *file, struct dir_context *ctx)
{
	return run_hidden_readdir(orig_task_readdir, file, ctx);
}

static int proc_status_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid))
		sg_forensic_log(current->pid, "proc_status", "probed", 0);
	return 0;
}

static int proc_stat_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid))
		sg_forensic_log(current->pid, "proc_stat", "probed", 0);
	return 0;
}

int l4_root_procs_init(void)
{
	struct file_operations *root_fops;

	/* proc_root_operations and proc_task_operations are static const in
	 * v6.6; both need KALLSYMS_ALL.  A miss simply drops that listing.
	 */
	root_fops = g_syms.root_fops ? g_syms.root_fops
			    : sg_ksym("proc_root_operations");
	if (root_fops && root_fops->iterate_shared)
		sg_install_hook("l4_root_readdir", SG_HOOK_FNPTR,
				(void *)&root_fops->iterate_shared,
				hooked_root_readdir,
				(void **)&orig_root_readdir);

	if (g_syms.task_fops && g_syms.task_fops->iterate_shared)
		sg_install_hook("l4_task_readdir", SG_HOOK_FNPTR,
				(void *)&g_syms.task_fops->iterate_shared,
				hooked_task_readdir,
				(void **)&orig_task_readdir);

	sg_install_hook("l4_root_status", SG_HOOK_KPROBE,
			"proc_pid_status", proc_status_pre_handler, NULL);
	sg_install_hook("l4_root_stat", SG_HOOK_KPROBE,
			"proc_pid_stat", proc_stat_pre_handler, NULL);
	return 0;
}

void l4_root_procs_exit(void)
{
	sg_uninstall_hook("l4_root_stat");
	sg_uninstall_hook("l4_root_status");
	sg_uninstall_hook("l4_task_readdir");
	sg_uninstall_hook("l4_root_readdir");
}
