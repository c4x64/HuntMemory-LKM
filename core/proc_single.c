// SPDX-License-Identifier: GPL-2.0
/*
 * Per-open seq_file post-processing.
 *
 * single_open() allocates a private struct seq_operations for every open and
 * stores it in seq_file->op.  A kretprobe on single_open() lets us patch that
 * private copy's ->show callback after the file has been set up.
 *
 * The original ->show pointer is NOT kept per file kind.  /proc/<pid>/stat and
 * /proc/<pid>/task/<tid>/stat share the same dentry name but use different
 * callbacks (proc_tgid_stat vs proc_tid_stat), so a per-kind cache would call
 * the wrong function.  Instead every open gets an entry in a small side table
 * keyed by the seq_file pointer; the universal wrapper looks up its own
 * original callback and its target pid there.  single_release() drops the
 * entry so the table cannot grow without bound.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/seq_file.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/errno.h>
#include <linux/spinlock.h>
#include "singularity_core.h"

#define SG_SINGLE_OPENS   512

struct sg_single_open {
	struct seq_file *m;
	int (*orig_show)(struct seq_file *m, void *v);
	pid_t tgid;
	u8 kind;
	bool used;
};

static struct sg_single_open g_opens[SG_SINGLE_OPENS];
static DEFINE_SPINLOCK(g_opens_lock);

/*
 * Surface descriptors replace the old fixed [kind][4] function table.  Each
 * one carries the vector flag it protects and a name for debugfs, so the
 * wrapper can decide whether to run it and the module can report utilisation
 * instead of silently registering dead filters.
 */
struct sg_surface_slot {
	enum sg_single_kind kind;
	uint64_t flag;
	const char *name;
	sg_single_filter_fn fn;
	atomic64_t hits;
	u8 layer;		/* 0 = always active, else runtime toggle */
	bool used;
};

static struct sg_surface_slot g_surfaces[SG_MAX_SURFACES];
static DEFINE_SPINLOCK(g_surfaces_lock);

static bool sg_surface_applies(const struct sg_surface_slot *slot, pid_t tgid)
{
	if (slot->layer && sg_is_layer_disabled(slot->layer))
		return false;
	if (!slot->flag)
		return tgid > 0 ? sg_entry_find_pid_any(tgid) : true;
	if (tgid <= 0)
		return false;
	return sg_entry_pid_has_flags(tgid, slot->flag);
}

/* ------------------------------------------------------------------------- */
/* Kind detection                                                            */
/* ------------------------------------------------------------------------- */

static bool sg_name_is_pid(const char *name)
{
	int pid;

	return name && kstrtoint(name, 10, &pid) == 0 && pid >= 0;
}

static bool sg_parent_is_pid(const struct dentry *dentry)
{
	const struct dentry *parent;

	if (!dentry)
		return false;
	parent = dentry->d_parent;
	return parent && sg_name_is_pid(parent->d_name.name);
}

static bool sg_is_proc_root(const struct dentry *dentry)
{
	if (!dentry || !dentry->d_sb)
		return false;
	return dentry->d_parent == dentry->d_sb->s_root;
}

static int sg_single_kind_of(struct file *file)
{
	struct dentry *dentry, *parent, *grandparent;
	const char *name;

	if (!file || !file->f_path.dentry)
		return -1;

	dentry = file->f_path.dentry;
	name = dentry->d_name.name;
	if (!name)
		return -1;
	parent = dentry->d_parent;

	if (strcmp(name, "version") == 0 && sg_is_proc_root(dentry))
		return SG_SINGLE_VERSION;

	if (!sg_parent_is_pid(dentry))
		goto fdinfo;

	if (strcmp(name, "status") == 0)
		return SG_SINGLE_STATUS;
	if (strcmp(name, "stat") == 0)
		return SG_SINGLE_STAT;
	if (strcmp(name, "statm") == 0)
		return SG_SINGLE_STATM;
	if (strcmp(name, "limits") == 0)
		return SG_SINGLE_LIMITS;
	if (strcmp(name, "personality") == 0)
		return SG_SINGLE_PERSONALITY;
	if (strcmp(name, "syscall") == 0)
		return SG_SINGLE_SYSCALL;
	if (strcmp(name, "cgroup") == 0)
		return SG_SINGLE_CGROUP;
	if (strcmp(name, "timerslack_ns") == 0)
		return SG_SINGLE_TIMERSLACK;
	if (strcmp(name, "sched") == 0)
		return SG_SINGLE_SCHED;
	if (strcmp(name, "comm") == 0)
		return SG_SINGLE_COMM;
	if (strcmp(name, "oom_score") == 0)
		return SG_SINGLE_OOM_SCORE;
	if (strcmp(name, "cpuset") == 0)
		return SG_SINGLE_CPUSET;
	if (strcmp(name, "io") == 0)
		return SG_SINGLE_IO;
	if (strcmp(name, "wchan") == 0)
		return SG_SINGLE_WCHAN;
	if (strcmp(name, "smaps_rollup") == 0)
		return SG_SINGLE_SMAPS_ROLLUP;

fdinfo:
	/* /proc/<pid>/fdinfo/<fd>: parent "fdinfo", grandparent is the pid. */
	if (parent && parent->d_name.name &&
	    strcmp(parent->d_name.name, "fdinfo") == 0) {
		grandparent = parent->d_parent;
		if (grandparent && sg_name_is_pid(grandparent->d_name.name) &&
		    sg_name_is_pid(name))
			return SG_SINGLE_FDINFO;
	}
	return -1;
}

/* Resolve a dentry pid to the thread-group id used by the entry registry. */
static pid_t sg_tgid_of(pid_t pid)
{
	return sg_tgid_of_pid(pid);
}

static pid_t sg_dentry_pid(struct dentry *dentry)
{
	const char *name;
	int pid;

	if (!dentry || !dentry->d_parent)
		return 0;
	name = dentry->d_parent->d_name.name;
	if (!name || kstrtoint(name, 10, &pid) < 0)
		return 0;
	return (pid_t)pid;
}

/* ------------------------------------------------------------------------- */
/* Side table                                                                */
/* ------------------------------------------------------------------------- */

static struct sg_single_open *sg_open_find_locked(struct seq_file *m)
{
	int i;

	for (i = 0; i < SG_SINGLE_OPENS; i++)
		if (g_opens[i].used && g_opens[i].m == m)
			return &g_opens[i];
	return NULL;
}

/*
 * Returns false when every slot is taken.  The caller must then leave the
 * file's original show callback in place: patching it without a side-table
 * entry would make the wrapper return an empty file.  Losing filtering for
 * one open is the safe failure mode.
 */
static bool sg_open_add(struct seq_file *m, int kind, pid_t tgid,
			int (*orig_show)(struct seq_file *, void *))
{
	struct sg_single_open *slot = NULL;
	unsigned long flags;
	int i;

	spin_lock_irqsave(&g_opens_lock, flags);
	slot = sg_open_find_locked(m);
	if (!slot) {
		for (i = 0; i < SG_SINGLE_OPENS; i++) {
			if (!g_opens[i].used) {
				slot = &g_opens[i];
				break;
			}
		}
	}
	if (!slot) {
		spin_unlock_irqrestore(&g_opens_lock, flags);
		return false;
	}
	slot->used = true;
	slot->m = m;
	slot->kind = (u8)kind;
	slot->tgid = tgid;
	slot->orig_show = orig_show;
	spin_unlock_irqrestore(&g_opens_lock, flags);
	return true;
}

static void sg_open_remove(struct seq_file *m)
{
	struct sg_single_open *slot;
	unsigned long flags;

	if (!m)
		return;
	spin_lock_irqsave(&g_opens_lock, flags);
	slot = sg_open_find_locked(m);
	if (slot) {
		slot->used = false;
		slot->m = NULL;
		slot->orig_show = NULL;
	}
	spin_unlock_irqrestore(&g_opens_lock, flags);
}

pid_t sg_single_pid(struct seq_file *m)
{
	struct sg_single_open *slot;
	unsigned long flags;
	pid_t tgid = 0;

	if (!m)
		return 0;
	spin_lock_irqsave(&g_opens_lock, flags);
	slot = sg_open_find_locked(m);
	if (slot)
		tgid = slot->tgid;
	spin_unlock_irqrestore(&g_opens_lock, flags);
	return tgid;
}

bool sg_single_pid_hidden(struct seq_file *m)
{
	pid_t tgid = sg_single_pid(m);

	return tgid > 0 && sg_entry_find_pid_any(tgid);
}

/* ------------------------------------------------------------------------- */
/* Show wrapper and filter registry                                          */
/* ------------------------------------------------------------------------- */

static int sg_single_show(struct seq_file *m, void *v)
{
	struct sg_single_open *slot;
	int (*orig_show)(struct seq_file *, void *);
	unsigned long flags;
	pid_t tgid;
	u8 kind;
	int rc, i;
	bool noted = false;

	if (!m)
		return 0;

	spin_lock_irqsave(&g_opens_lock, flags);
	slot = sg_open_find_locked(m);
	if (!slot) {
		spin_unlock_irqrestore(&g_opens_lock, flags);
		return 0;
	}
	orig_show = slot->orig_show;
	kind = slot->kind;
	tgid = slot->tgid;
	spin_unlock_irqrestore(&g_opens_lock, flags);

	rc = orig_show ? orig_show(m, v) : 0;
	if (rc != 0)
		return rc;

	if (kind >= SG_SINGLE_MAX)
		return 0;

	/* Never filter a per-pid proc view for root/system/shell or self. */
	if (tgid > 0 && (!sg_untrusted_caller() || current->tgid == tgid))
		return 0;

	for (i = 0; i < SG_MAX_SURFACES; i++) {
		struct sg_surface_slot *s = &g_surfaces[i];
		sg_single_filter_fn fn;

		if (!READ_ONCE(s->used) || s->kind != kind)
			continue;
		fn = READ_ONCE(s->fn);
		if (!fn || !sg_surface_applies(s, tgid))
			continue;

		if (!noted) {
			sg_forensic_note(current->tgid);
			noted = true;
		}
		atomic64_inc(&s->hits);
		fn(m);
	}
	return 0;
}

int sg_proc_single_register_layer(enum sg_single_kind kind, uint64_t flag,
				  const char *name, int layer,
				  sg_single_filter_fn fn)
{
	unsigned long flags;
	int i;

	if (kind < 0 || kind >= SG_SINGLE_MAX || !fn)
		return -EINVAL;
	if (layer < 0 || layer > 6)
		return -EINVAL;

	spin_lock_irqsave(&g_surfaces_lock, flags);
	for (i = 0; i < SG_MAX_SURFACES; i++) {
		if (g_surfaces[i].used && g_surfaces[i].fn == fn &&
		    g_surfaces[i].kind == kind) {
			spin_unlock_irqrestore(&g_surfaces_lock, flags);
			return 0;
		}
	}
	for (i = 0; i < SG_MAX_SURFACES; i++) {
		if (g_surfaces[i].used)
			continue;
		g_surfaces[i].kind = kind;
		g_surfaces[i].flag = flag;
		g_surfaces[i].name = name ? name : "unnamed";
		g_surfaces[i].layer = (u8)layer;
		g_surfaces[i].fn = fn;
		atomic64_set(&g_surfaces[i].hits, 0);
		g_surfaces[i].used = true;
		spin_unlock_irqrestore(&g_surfaces_lock, flags);
		return 0;
	}
	spin_unlock_irqrestore(&g_surfaces_lock, flags);
	return -ENOSPC;
}

int sg_proc_single_register_flags(enum sg_single_kind kind, uint64_t flag,
				  const char *name, sg_single_filter_fn fn)
{
	return sg_proc_single_register_layer(kind, flag, name, 6, fn);
}

int sg_proc_single_register(enum sg_single_kind kind, sg_single_filter_fn fn)
{
	return sg_proc_single_register_layer(kind, 0, "legacy", 0, fn);
}

void sg_proc_single_unregister(enum sg_single_kind kind, sg_single_filter_fn fn)
{
	unsigned long flags;
	int i;

	if (kind < 0 || kind >= SG_SINGLE_MAX || !fn)
		return;

	spin_lock_irqsave(&g_surfaces_lock, flags);
	for (i = 0; i < SG_MAX_SURFACES; i++) {
		if (g_surfaces[i].used && g_surfaces[i].kind == kind &&
		    g_surfaces[i].fn == fn) {
			g_surfaces[i].used = false;
			g_surfaces[i].fn = NULL;
			break;
		}
	}
	spin_unlock_irqrestore(&g_surfaces_lock, flags);
}

unsigned int sg_proc_single_registered(void)
{
	unsigned int n = 0;
	int i;

	for (i = 0; i < SG_MAX_SURFACES; i++)
		if (READ_ONCE(g_surfaces[i].used))
			n++;
	return n;
}

unsigned int sg_proc_single_flags(void)
{
	uint64_t seen = 0;
	unsigned int n = 0;
	int i;

	for (i = 0; i < SG_MAX_SURFACES; i++) {
		uint64_t flag;

		if (!READ_ONCE(g_surfaces[i].used))
			continue;
		flag = READ_ONCE(g_surfaces[i].flag);
		if (!flag || (seen & flag))
			continue;
		seen |= flag;
		n++;
	}
	return n;
}

void sg_proc_single_show(struct seq_file *m)
{
	int i;

	seq_printf(m, "%-24s %-6s %-8s %-8s %-12s %s\n",
		   "SURFACE", "KIND", "FLAG", "LAYER", "HITS", "STATE");
	for (i = 0; i < SG_MAX_SURFACES; i++) {
		struct sg_surface_slot *s = &g_surfaces[i];
		const char *name;
		uint64_t flag;
		u64 hits;

		if (!READ_ONCE(s->used))
			continue;
		name = READ_ONCE(s->name);
		flag = READ_ONCE(s->flag);
		hits = (u64)atomic64_read(&s->hits);
		seq_printf(m, "%-24s %-6d 0x%-6llx %-8u %-12llu %s\n",
			   name ? name : "unnamed", s->kind,
			   (unsigned long long)flag, (unsigned int)s->layer,
			   (unsigned long long)hits,
			   flag ? "flag" : "global");
	}
}

/* ------------------------------------------------------------------------- */
/* Kretprobe on single_open()                                                */
/* ------------------------------------------------------------------------- */

struct sg_single_probe_data {
	struct file *file;
	int kind;
};

static int sg_single_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct sg_single_probe_data *d = (struct sg_single_probe_data *)ri->data;

	d->file = (struct file *)PT_REGS_ARG0(regs);
	d->kind = d->file ? sg_single_kind_of(d->file) : -1;
	return 0;
}

static int sg_single_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct sg_single_probe_data *d = (struct sg_single_probe_data *)ri->data;
	struct seq_file *m;
	pid_t tgid;

	if (d->kind < 0 || regs_return_value(regs) != 0 || !d->file)
		return 0;

	m = (struct seq_file *)d->file->private_data;
	if (!m || !m->op)
		return 0;

	if (d->kind == SG_SINGLE_VERSION)
		tgid = 0;
	else if (d->kind == SG_SINGLE_FDINFO)
		tgid = sg_tgid_of(sg_dentry_pid(d->file->f_path.dentry->d_parent));
	else
		tgid = sg_tgid_of(sg_dentry_pid(d->file->f_path.dentry));

	if (m->op->show != sg_single_show &&
	    sg_open_add(m, d->kind, tgid, m->op->show))
		((struct seq_operations *)m->op)->show = sg_single_show;
	return 0;
}

static struct kretprobe sg_single_kretprobe = {
	.kp.symbol_name	= "single_open",
	.entry_handler	= sg_single_entry,
	.handler	= sg_single_return,
	.data_size	= sizeof(struct sg_single_probe_data),
	.maxactive	= 128,
};

/* Drop side-table entries when the seq_file is released. */
static int sg_release_entry(struct kprobe *p, struct pt_regs *regs)
{
	/*
	 * single_release(struct inode *inode, struct file *file): the file is
	 * ARG1.  ARG0 is the inode, so every call looked up a bogus pointer
	 * and the side table never drained.
	 */
	struct file *file = (struct file *)PT_REGS_ARG1(regs);

	if (file)
		sg_open_remove((struct seq_file *)file->private_data);
	return 0;
}

static struct kprobe sg_release_kprobe = {
	.symbol_name = "single_release",
	.pre_handler = sg_release_entry,
};

static bool g_single_probe_registered;
static bool g_release_probe_registered;

int sg_proc_single_init(void)
{
	int ret;

	ret = register_kretprobe(&sg_single_kretprobe);
	if (ret < 0) {
		pr_warn(SG_LOG_TAG ": single_open kretprobe unavailable (%d); "
			"per-file seq filters disabled\n", ret);
		return ret;
	}
	g_single_probe_registered = true;

	ret = register_kprobe(&sg_release_kprobe);
	if (ret < 0)
		pr_warn(SG_LOG_TAG ": single_release kprobe unavailable (%d); "
			"seq filter table may fill up\n", ret);
	else
		g_release_probe_registered = true;

	return 0;
}

void sg_proc_single_exit(void)
{
	int i;

	if (g_release_probe_registered) {
		unregister_kprobe(&sg_release_kprobe);
		g_release_probe_registered = false;
	}
	if (g_single_probe_registered) {
		unregister_kretprobe(&sg_single_kretprobe);
		g_single_probe_registered = false;
	}

	/*
	 * Live opens still point m->op->show at sg_single_show, which lives in
	 * module text.  Reading such a file after rmmod jumps into freed code.
	 * Put the original callback back before the module leaves.
	 */
	for (i = 0; i < SG_SINGLE_OPENS; i++) {
		struct sg_single_open *o = &g_opens[i];
		struct seq_file *m;
		int (*orig)(struct seq_file *, void *);

		if (!READ_ONCE(o->used))
			continue;
		m = READ_ONCE(o->m);
		orig = READ_ONCE(o->orig_show);
		if (m && m->op && orig && m->op->show == sg_single_show)
			((struct seq_operations *)m->op)->show = orig;
	}
	memset(g_opens, 0, sizeof(g_opens));
}
