// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/seq_file.h>
#include "singularity_core.h"

struct ac_tracker {
	pid_t pid;
	uint32_t hits;
};

static struct sg_forensic_record g_ring[SG_FORENSIC_MAX];
static atomic_t g_ring_head = ATOMIC_INIT(0);
static struct ac_tracker g_ac_trackers[16];
static DEFINE_SPINLOCK(g_forensic_lock);

void sg_forensic_reset(void)
{
	memset(g_ring, 0, sizeof(g_ring));
	memset(g_ac_trackers, 0, sizeof(g_ac_trackers));
	atomic_set(&g_ring_head, 0);
}

void sg_forensic_init(void)
{
	sg_forensic_reset();
}

void sg_forensic_exit(void)
{
	/* Static ring buffer; nothing to free. */
}

uint32_t sg_forensic_count(void)
{
	return (uint32_t)atomic_read(&g_ring_head);
}

/*
 * Count a guarded-surface probe.  This is deliberately independent from
 * sg_forensic_log(): logging needs the probe count to decide whether a pid is
 * an adversary, so the count cannot depend on logging.  Before this split the
 * first read from a new pid was never counted and the classifier stayed empty
 * unless verbose mode was on.
 */
void sg_forensic_note(pid_t pid)
{
	unsigned long irq_flags;
	unsigned int lowest = UINT_MAX;
	int i, free_slot = -1, victim = -1;

	if (pid <= 0)
		pid = current->tgid;

	spin_lock_irqsave(&g_forensic_lock, irq_flags);
	for (i = 0; i < ARRAY_SIZE(g_ac_trackers); i++) {
		if (g_ac_trackers[i].pid == pid) {
			if (g_ac_trackers[i].hits != UINT_MAX)
				g_ac_trackers[i].hits++;
			goto out;
		}
		if (!g_ac_trackers[i].pid && free_slot < 0)
			free_slot = i;
		if (g_ac_trackers[i].hits < lowest) {
			lowest = g_ac_trackers[i].hits;
			victim = i;
		}
	}

	i = free_slot >= 0 ? free_slot : victim;
	if (i >= 0) {
		g_ac_trackers[i].pid = pid;
		g_ac_trackers[i].hits = 1;
	}
out:
	spin_unlock_irqrestore(&g_forensic_lock, irq_flags);
}

void sg_forensic_log(pid_t pid, const char *surface, const char *detail, int result)
{
	struct sg_forensic_record *rec;
	uint32_t idx;

	if (!sg_is_verbose_logging() &&
	    !sg_forensic_is_ac_pid(pid ? pid : current->tgid))
		return;

	idx = (uint32_t)atomic_fetch_inc(&g_ring_head) % SG_FORENSIC_MAX;
	rec = &g_ring[idx];

	rec->timestamp_ns = ktime_get_ns();
	rec->pid = pid ? pid : current->pid;
	strscpy(rec->comm, current->comm, sizeof(rec->comm));
	strscpy(rec->surface, surface ? surface : "unknown",
		sizeof(rec->surface));
	strscpy(rec->detail, detail ? detail : "", sizeof(rec->detail));
	rec->result = result;
	smp_wmb();
}

bool sg_forensic_is_ac_pid(pid_t pid)
{
	unsigned long irq_flags;
	bool is_ac = false;
	int i;

	if (pid <= 0)
		return false;

	spin_lock_irqsave(&g_forensic_lock, irq_flags);
	for (i = 0; i < ARRAY_SIZE(g_ac_trackers); i++) {
		if (g_ac_trackers[i].pid == pid &&
		    g_ac_trackers[i].hits >= (uint32_t)sg_get_ac_threshold()) {
			is_ac = true;
			break;
		}
	}
	spin_unlock_irqrestore(&g_forensic_lock, irq_flags);
	return is_ac;
}

int sg_forensic_dump(struct sg_forensic_dump_req *req)
{
	uint32_t total = sg_forensic_count();
	uint32_t available = min_t(uint32_t, total, SG_FORENSIC_MAX);
	uint32_t to_copy;
	struct sg_forensic_record *tmp;
	uint32_t i, start;
	int ret = 0;

	if (!req || req->max_records == 0 || !req->records_ptr)
		return -EINVAL;

	to_copy = min(available, req->max_records);
	if (to_copy == 0) {
		req->count_out = 0;
		return 0;
	}

	tmp = kmalloc_array(to_copy, sizeof(*tmp), GFP_KERNEL);
	if (!tmp)
		return -ENOMEM;

	start = total - to_copy;
	for (i = 0; i < to_copy; i++)
		tmp[i] = g_ring[(start + i) % SG_FORENSIC_MAX];

	if (copy_to_user((void __user *)(uintptr_t)req->records_ptr, tmp,
			 to_copy * sizeof(*tmp)))
		ret = -EFAULT;
	else
		req->count_out = to_copy;

	kfree(tmp);
	return ret;
}

void sg_forensic_show(struct seq_file *m)
{
	uint32_t total = sg_forensic_count();
	uint32_t available = min_t(uint32_t, total, SG_FORENSIC_MAX);
	uint32_t start = total - available;
	uint32_t i;

	seq_printf(m, "Total: %u, Available: %u\n", total, available);
	seq_printf(m, "%-12s %-8s %-16s %-24s %-40s %s\n",
		   "TIMESTAMP", "PID", "COMM", "SURFACE", "DETAIL", "RESULT");

	for (i = 0; i < available; i++) {
		struct sg_forensic_record *rec =
			&g_ring[(start + i) % SG_FORENSIC_MAX];

		seq_printf(m, "%-12llu %-8d %-16s %-24s %-40s %d\n",
			   (unsigned long long)rec->timestamp_ns, rec->pid,
			   rec->comm, rec->surface, rec->detail, rec->result);
	}
}
