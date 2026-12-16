// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/dcache.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/string.h>
#include "singularity_core.h"

LIST_HEAD(g_entries);
DEFINE_SPINLOCK(g_entries_lock);
static atomic_t g_count = ATOMIC_INIT(0);

/*
 * Hot-path flag snapshot.  Every guarded procfs read asks "does this pid own
 * an injection with vector X?".  Building that answer from g_entries_lock +
 * string compares per VMA line is wasteful.  The array below mirrors the
 * aggregated flags per pid; reads are seqlock-protected and lockless, writes
 * are rare (add/remove).  A 64-entry linear scan costs less than one seq
 * line format, and it keeps every read side-effect free.
 */
struct sg_pid_state {
	pid_t pid;
	uint64_t flags;
};

static struct sg_pid_state g_pid_states[SG_MAX_ENTRIES];
static unsigned int g_state_seq;

static void sg_state_begin_locked(void)
{
	WRITE_ONCE(g_state_seq, READ_ONCE(g_state_seq) + 1);
	smp_wmb();
}

static void sg_state_end_locked(void)
{
	smp_wmb();
	WRITE_ONCE(g_state_seq, READ_ONCE(g_state_seq) + 1);
}

static void sg_state_add_locked(pid_t pid, uint64_t flags)
{
	int i, free_slot = -1;

	for (i = 0; i < SG_MAX_ENTRIES; i++) {
		if (g_pid_states[i].pid == pid) {
			g_pid_states[i].flags |= flags;
			return;
		}
		if (g_pid_states[i].pid == 0 && free_slot < 0)
			free_slot = i;
	}
	if (free_slot >= 0) {
		g_pid_states[free_slot].pid = pid;
		g_pid_states[free_slot].flags = flags;
	}
}

static void sg_state_rebuild_locked(pid_t pid, uint64_t flags)
{
	int i;

	for (i = 0; i < SG_MAX_ENTRIES; i++) {
		if (g_pid_states[i].pid != pid)
			continue;
		g_pid_states[i].pid = flags ? pid : 0;
		g_pid_states[i].flags = flags;
		return;
	}
	if (flags && i == SG_MAX_ENTRIES) {
		for (i = 0; i < SG_MAX_ENTRIES; i++) {
			if (!g_pid_states[i].pid) {
				g_pid_states[i].pid = pid;
				g_pid_states[i].flags = flags;
				return;
			}
		}
	}
}

static uint64_t sg_state_lookup(pid_t pid)
{
	unsigned int seq;
	uint64_t flags;
	int i;

	if (pid <= 0)
		return 0;

	for (;;) {
		seq = READ_ONCE(g_state_seq);
		if (seq & 1) {
			cpu_relax();
			continue;
		}
		smp_rmb();
		flags = 0;
		for (i = 0; i < SG_MAX_ENTRIES; i++) {
			if (READ_ONCE(g_pid_states[i].pid) == pid) {
				flags = READ_ONCE(g_pid_states[i].flags);
				break;
			}
		}
		smp_rmb();
		if (seq == READ_ONCE(g_state_seq))
			return flags;
	}
}

void sg_entry_registry_init(void)
{
	INIT_LIST_HEAD(&g_entries);
	spin_lock_init(&g_entries_lock);
	atomic_set(&g_count, 0);
	memset(g_pid_states, 0, sizeof(g_pid_states));
	WRITE_ONCE(g_state_seq, 0);
}

void sg_entry_registry_cleanup(void)
{
	struct sg_entry *e, *tmp;
	unsigned long irq_flags;

	spin_lock_irqsave(&g_entries_lock, irq_flags);
	sg_state_begin_locked();
	list_for_each_entry_safe(e, tmp, &g_entries, list) {
		list_del(&e->list);
		kfree(e);
	}
	memset(g_pid_states, 0, sizeof(g_pid_states));
	atomic_set(&g_count, 0);
	sg_state_end_locked();
	spin_unlock_irqrestore(&g_entries_lock, irq_flags);
}

const char *sg_basename(const char *path)
{
	const char *slash = strrchr(path, '/');

	return slash ? slash + 1 : path;
}

static unsigned long resolve_inode(const char *so_path)
{
	struct path path;
	unsigned long ino = 0;

	if (kern_path(so_path, LOOKUP_FOLLOW, &path) != 0)
		return 0;

	if (d_inode(path.dentry))
		ino = d_inode(path.dentry)->i_ino;

	path_put(&path);
	return ino;
}

static void resolve_va(pid_t pid, unsigned long inode,
		       unsigned long *base_out, unsigned long *size_out)
{
	struct pid *p;
	struct task_struct *task;
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	unsigned long base = 0;
	unsigned long total_size = 0;
	bool found = false;

	*base_out = 0;
	*size_out = 0;

	if (!inode)
		return;

	p = find_get_pid(pid);
	if (!p)
		return;

	task = get_pid_task(p, PIDTYPE_PID);
	put_pid(p);
	if (!task)
		return;

	mm = get_task_mm(task);
	put_task_struct(task);
	if (!mm)
		return;

	sg_mmap_read_lock(mm);
#if SG_USE_VMA_ITERATOR
	{
		VMA_ITERATOR(vmi, mm, 0);

		for_each_vma(vmi, vma) {
			if (vma->vm_file && file_inode(vma->vm_file) &&
			    file_inode(vma->vm_file)->i_ino == inode) {
				if (!found) {
					base = vma->vm_start;
					found = true;
				}
				total_size += vma->vm_end - vma->vm_start;
			}
		}
	}
#else
	for (vma = mm->mmap; vma; vma = vma->vm_next) {
		if (vma->vm_file && file_inode(vma->vm_file) &&
		    file_inode(vma->vm_file)->i_ino == inode) {
			if (!found) {
				base = vma->vm_start;
				found = true;
			}
			total_size += vma->vm_end - vma->vm_start;
		}
	}
#endif
	sg_mmap_read_unlock(mm);
	mmput(mm);

	if (found) {
		*base_out = base;
		*size_out = total_size;
	}
}

void sg_entry_refresh_va(struct sg_entry *e)
{
	unsigned long ino, base = 0, size = 0;

	if (!e)
		return;
	ino = resolve_inode(e->so_path);
	if (ino)
		e->inode = ino;
	resolve_va(e->pid, e->inode, &base, &size);
	if (size > 0) {
		e->base = base;
		e->size = size;
	}
}

static bool exists_locked(pid_t pid, const char *so_path)
{
	struct sg_entry *e;

	list_for_each_entry(e, &g_entries, list) {
		if (e->pid == pid && strcmp(e->so_path, so_path) == 0)
			return true;
	}
	return false;
}

int sg_entry_add(pid_t pid, const char *so_path, uint64_t flags,
		 struct sg_entry **out_entry)
{
	struct pid *p;
	struct task_struct *task;
	struct sg_entry *e;
	unsigned long inode, base = 0, size = 0;
	unsigned long irq_flags;

	p = find_get_pid(pid);
	if (!p)
		return -ESRCH;
	task = get_pid_task(p, PIDTYPE_PID);
	put_pid(p);
	if (!task)
		return -ESRCH;
	put_task_struct(task);

	if (atomic_read(&g_count) >= SG_MAX_ENTRIES)
		return -ENOSPC;

	inode = resolve_inode(so_path);
	resolve_va(pid, inode, &base, &size);

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return -ENOMEM;

	e->pid = pid;
	strscpy(e->so_path, so_path, sizeof(e->so_path));
	e->inode = inode;
	if (base && size > (unsigned long)~0UL - base)
		size = (unsigned long)~0UL - base;
	e->base = base;
	e->size = size;
	e->flags = (flags ? flags : HK_FLAG_ALL) & HK_FLAG_ALL;

	spin_lock_irqsave(&g_entries_lock, irq_flags);
	if (exists_locked(pid, so_path)) {
		spin_unlock_irqrestore(&g_entries_lock, irq_flags);
		kfree(e);
		return -EEXIST;
	}
	if (atomic_read(&g_count) >= SG_MAX_ENTRIES) {
		spin_unlock_irqrestore(&g_entries_lock, irq_flags);
		kfree(e);
		return -ENOSPC;
	}
	sg_state_begin_locked();
	list_add_tail(&e->list, &g_entries);
	atomic_inc(&g_count);
	sg_state_add_locked(pid, e->flags);
	sg_state_end_locked();
	spin_unlock_irqrestore(&g_entries_lock, irq_flags);

	if (out_entry)
		*out_entry = e;
	return 0;
}

int sg_entry_remove(pid_t pid, const char *so_path)
{
	struct sg_entry *e, *tmp;
	struct sg_entry *victim = NULL;
	uint64_t flags = 0;
	unsigned long irq_flags;

	spin_lock_irqsave(&g_entries_lock, irq_flags);
	list_for_each_entry_safe(e, tmp, &g_entries, list) {
		if (e->pid == pid && strcmp(e->so_path, so_path) == 0) {
			sg_state_begin_locked();
			list_del(&e->list);
			atomic_dec(&g_count);
			victim = e;
			break;
		}
	}
	if (victim) {
		list_for_each_entry(e, &g_entries, list) {
			if (e->pid == pid)
				flags |= e->flags;
		}
		sg_state_rebuild_locked(pid, flags);
		sg_state_end_locked();
	}
	spin_unlock_irqrestore(&g_entries_lock, irq_flags);

	if (!victim)
		return -ENOENT;

	kfree(victim);
	return 0;
}

uint64_t sg_entry_pid_flags(pid_t pid)
{
	return sg_state_lookup(pid);
}

bool sg_entry_pid_has_flags(pid_t pid, uint64_t flags)
{
	uint64_t owned = sg_state_lookup(pid);

	if (!owned)
		return false;
	return flags ? ((owned & flags) == flags) : true;
}

bool sg_entry_find_pid_any(pid_t pid)
{
	return sg_state_lookup(pid) != 0;
}

/*
 * Used by global proc surfaces that cannot be attributed to one target pid.
 * The list walk is cold: those files are read rarely and the flag check is
 * exact, so a partially enabled injection does not arm every global filter.
 */
bool sg_entry_any_has_flags(uint64_t flags)
{
	struct sg_entry *e;
	unsigned long irq_flags;
	bool found = false;

	if (!flags)
		return false;

	spin_lock_irqsave(&g_entries_lock, irq_flags);
	list_for_each_entry(e, &g_entries, list) {
		if ((e->flags & flags) == flags) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&g_entries_lock, irq_flags);
	return found;
}

bool sg_entry_path_hidden(pid_t pid, const char *path)
{
	struct sg_entry *e;
	unsigned long irq_flags;
	bool found = false;

	if (!path)
		return false;

	spin_lock_irqsave(&g_entries_lock, irq_flags);
	list_for_each_entry(e, &g_entries, list) {
		if (e->pid != pid)
			continue;
		if (strcmp(path, e->so_path) == 0 ||
		    strcmp(sg_basename(path), sg_basename(e->so_path)) == 0 ||
		    strstr(path, e->so_path)) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&g_entries_lock, irq_flags);
	return found;
}

int sg_entry_count(void)
{
	return atomic_read(&g_count);
}

void sg_entry_show(struct seq_file *m)
{
	struct sg_entry *e;
	unsigned long irq_flags;

	seq_printf(m, "%-8s %-12s %-16s %-16s %-12s %-10s %s\n",
		   "PID", "INODE", "BASE", "SIZE", "FLAGS", "LAYER_ST",
		   "SO_PATH");
	spin_lock_irqsave(&g_entries_lock, irq_flags);
	list_for_each_entry(e, &g_entries, list) {
		seq_printf(m, "%-8d %-12lu %-16lx %-16lx 0x%-10llx 0x%-8x %s\n",
			   e->pid, e->inode, e->base, e->size,
			   (unsigned long long)e->flags, e->layer_state,
			   e->so_path);
	}
	spin_unlock_irqrestore(&g_entries_lock, irq_flags);
}

uint32_t sg_entry_checksum(void)
{
	struct sg_entry *e;
	unsigned long irq_flags;
	uint32_t csum = 0;

	spin_lock_irqsave(&g_entries_lock, irq_flags);
	list_for_each_entry(e, &g_entries, list) {
		csum ^= (uint32_t)e->pid;
		csum = (csum << 5) | (csum >> 27);
		csum ^= (uint32_t)(e->inode ^ e->base ^ e->size);
	}
	spin_unlock_irqrestore(&g_entries_lock, irq_flags);
	return csum;
}
