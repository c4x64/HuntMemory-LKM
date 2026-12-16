// SPDX-License-Identifier: GPL-2.0
/*
 * Directory-entry filtering for /proc/<pid>/{fd,fdinfo,task}.
 *
 * Those directories call proc_fill_cache() -> dir_emit() -> ctx->actor for
 * every entry.  The helper below swaps ctx->actor for a filtering actor for
 * the duration of the original iterate_shared() call.  Returning 0 from the
 * actor without invoking the original filldir skips the entry but keeps the
 * iteration alive (the proc readdir loops manage ctx->pos themselves).
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include "singularity_core.h"

#define SG_DIR_SLOTS 16

struct sg_dir_slot {
	struct dir_context *ctx;
	struct file *file;
	filldir_t orig;
	sg_dir_skip_fn skip;
};

static struct sg_dir_slot g_dir_slots[SG_DIR_SLOTS];
static DEFINE_SPINLOCK(g_dir_lock);

static struct sg_dir_slot *sg_dir_find_locked(struct dir_context *ctx)
{
	int i;

	for (i = 0; i < SG_DIR_SLOTS; i++)
		if (g_dir_slots[i].ctx == ctx)
			return &g_dir_slots[i];
	return NULL;
}

static int sg_dir_actor(struct dir_context *ctx, const char *name, int namelen,
			loff_t pos, u64 ino, unsigned type)
{
	struct sg_dir_slot *slot;
	filldir_t orig = NULL;
	sg_dir_skip_fn skip = NULL;
	struct file *file = NULL;
	unsigned long flags;
	bool hide = false;

	spin_lock_irqsave(&g_dir_lock, flags);
	slot = sg_dir_find_locked(ctx);
	if (slot) {
		orig = slot->orig;
		skip = slot->skip;
		file = slot->file;
	}
	spin_unlock_irqrestore(&g_dir_lock, flags);

	if (skip && file)
		hide = skip(file, name, namelen, ino);
	if (hide)
		return 0;

	return orig ? orig(ctx, name, namelen, pos, ino, type) : 0;
}

int sg_dir_filtered_iterate(struct file *file, struct dir_context *ctx,
			    int (*orig_iterate)(struct file *,
						struct dir_context *),
			    sg_dir_skip_fn skip)
{
	struct sg_dir_slot *slot = NULL;
	filldir_t orig_actor;
	unsigned long flags;
	int i, ret;

	if (!orig_iterate)
		return -EINVAL;

	orig_actor = ctx->actor;

	/*
	 * Always pass the caller's real dir_context.  Before 5.8 this built a
	 * stack-local struct dir_context and handed it to the original
	 * iterate.  getdents64's actor does container_of() on that pointer to
	 * reach struct getdents_callback, which sits on the caller's stack,
	 * so the callback wrote through a pointer into this unrelated frame:
	 * stack corruption or panic on any filtered /proc/<pid>/fd listing.
	 */
	struct dir_context *use_ctx = ctx;

	spin_lock_irqsave(&g_dir_lock, flags);
	for (i = 0; i < SG_DIR_SLOTS; i++) {
		if (!g_dir_slots[i].ctx) {
			slot = &g_dir_slots[i];
			slot->ctx = use_ctx;
			slot->file = file;
			slot->orig = orig_actor;
			slot->skip = skip;
			break;
		}
	}
	spin_unlock_irqrestore(&g_dir_lock, flags);

	if (!slot)
		return orig_iterate(file, ctx);

	ctx->actor = sg_dir_actor;
	ret = orig_iterate(file, ctx);
	ctx->actor = orig_actor;

	spin_lock_irqsave(&g_dir_lock, flags);
	slot->ctx = NULL;
	slot->file = NULL;
	slot->orig = NULL;
	slot->skip = NULL;
	spin_unlock_irqrestore(&g_dir_lock, flags);

	return ret;
}

pid_t sg_dir_pid_from_file(const struct file *file)
{
	struct dentry *dentry;
	struct dentry *parent;
	int pid = 0;

	if (!file || !file->f_path.dentry)
		return 0;

	dentry = file->f_path.dentry;
	parent = dentry->d_parent;
	if (!parent || !parent->d_name.name)
		return 0;
	if (kstrtoint(parent->d_name.name, 10, &pid) < 0)
		return 0;
	return (pid_t)pid;
}

pid_t sg_tgid_of_pid(pid_t pid)
{
	struct pid *p;
	struct task_struct *task;
	pid_t tgid;

	if (pid <= 0)
		return pid;

	p = find_get_pid(pid);
	if (!p)
		return pid;
	task = get_pid_task(p, PIDTYPE_PID);
	put_pid(p);
	if (!task)
		return pid;

	tgid = task_tgid_vnr(task);
	put_task_struct(task);
	return tgid > 0 ? tgid : pid;
}

pid_t sg_pid_from_proc_file(struct file *file)
{
	return sg_tgid_of_pid(sg_dir_pid_from_file(file));
}

/* ------------------------------------------------------------------------- */
/* Compact surface gate                                                       */
/* ------------------------------------------------------------------------- */

bool sg_gate_entry(pid_t owner, pid_t caller, uint64_t flag)
{
	uint64_t owned;

	if (owner <= 0)
		return false;
	owned = sg_entry_pid_flags(owner);
	if (!owned)
		return false;
	if (flag && (owned & flag) != flag)
		return false;
	if (flag && sg_is_layer_disabled(6))
		return false;

	/*
	 * Self-inspection is not an adversary signal.  Only a different
	 * thread-group poking at the file should feed the classifier.
	 */
	caller = caller > 0 ? caller : current->tgid;
	if (caller != owner && sg_untrusted_caller())
		sg_forensic_note(caller);
	return true;
}

bool sg_gate_proc_file(struct file *file, uint64_t flag)
{
	return sg_gate_entry(sg_pid_from_proc_file(file), current->tgid, flag);
}

bool sg_gate_seq(struct seq_file *m, uint64_t flag)
{
	return sg_gate_entry(sg_single_pid(m), current->tgid, flag);
}

bool sg_gate_global(pid_t caller, uint64_t flag)
{
	if (sg_is_layer_disabled(6))
		return false;
	if (!sg_entry_any_has_flags(flag))
		return false;

	if (sg_untrusted_caller())
		sg_forensic_note(caller > 0 ? caller : current->tgid);
	return true;
}
