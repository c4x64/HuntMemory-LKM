// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: process_vm_readv Filtering
 * 
 * CRITICAL LAYER - Remote process memory reading via process_vm_readv
 * is a powerful detection vector. Complete zeroing of injected regions
 * in remote memory reads required.
 */

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/uio.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <uapi/asm/unistd.h>
#include "singularity_core.h"

// ============================================================================
// Remote VM Read Filtering
// ============================================================================

static sg_syscall_fn_t orig_process_vm_readv;

static void zero_local_iov_range(const struct iovec *lvec, unsigned long liovcnt,
				 unsigned long stream_off, unsigned long len)
{
	unsigned long cur = 0, end = stream_off + len, i;

	for (i = 0; i < liovcnt && len > 0; i++) {
		unsigned long iov_start = cur;
		unsigned long iov_end = cur + lvec[i].iov_len;
		unsigned long ov_start = max(stream_off, iov_start);
		unsigned long ov_end = min(end, iov_end);

		if (ov_start < ov_end) {
			if (clear_user((char __user *)lvec[i].iov_base +
				       (ov_start - iov_start), ov_end - ov_start))
				;
		}
		cur = iov_end;
	}
}

// Enhanced remote VM read with full VMA validation
static asmlinkage long hooked_process_vm_readv(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	struct vm_snap {
		unsigned long base;
		unsigned long size;
		bool vma_validated;
	};
	pid_t target_pid;
	long rc;
	const struct iovec __user *lvec_user, *rvec_user;
	unsigned long liovcnt, riovcnt, r_stream_off = 0, ri;
	struct iovec *lvec = NULL, *rvec = NULL;
	struct vm_snap *snaps = NULL;
	size_t nr_snaps = 0, si;
	struct sg_entry *e;
	unsigned long irq_flags;
	struct mm_struct *mm;
	struct vm_area_struct *vma;

	if (!orig_process_vm_readv)
		return -ENOSYS;

	target_pid = (pid_t)a0;
	if (!sg_gate_entry(target_pid, current->tgid, HK_FLAG_VM_READV))
		return orig_process_vm_readv(a0, a1, a2, a3, a4, a5);

	rc = orig_process_vm_readv(a0, a1, a2, a3, a4, a5);
	if (rc <= 0)
		return rc;

	lvec_user = (const struct iovec __user *)a1;
	liovcnt = (unsigned long)a2;
	rvec_user = (const struct iovec __user *)a3;
	riovcnt = (unsigned long)a4;

	if (liovcnt == 0 || riovcnt == 0 ||
	    liovcnt > SG_IOV_MAX || riovcnt > SG_IOV_MAX)
		return rc;

	lvec = kmalloc_array(liovcnt, sizeof(struct iovec), GFP_KERNEL);
	rvec = kmalloc_array(riovcnt, sizeof(struct iovec), GFP_KERNEL);
	snaps = kmalloc_array(SG_MAX_ENTRIES, sizeof(*snaps), GFP_KERNEL);
	if (!lvec || !rvec || !snaps)
		goto out_free;

	if (copy_from_user(lvec, lvec_user, liovcnt * sizeof(struct iovec)) ||
	    copy_from_user(rvec, rvec_user, riovcnt * sizeof(struct iovec)))
		goto out_free;

	// Validate VMAs in target process
	{
		struct pid *pidp = find_get_pid(target_pid);
		struct task_struct *task = pidp ? get_pid_task(pidp, PIDTYPE_PID) : NULL;

		mm = task ? get_task_mm(task) : NULL;
		if (task)
			put_task_struct(task);
		if (pidp)
			put_pid(pidp);
	}
	if (!mm)
		goto out_free;

	spin_lock_irqsave(&g_entries_lock, irq_flags);
	list_for_each_entry(e, &g_entries, list) {
		if (e->pid != target_pid || !(e->flags & HK_FLAG_VM_READV) || e->size == 0)
			continue;

		// Verify against actual VMAs in target process
		bool vma_valid = false;
		sg_mmap_read_lock(mm);
		vma = mm->mmap;
		for (; vma; vma = vma->vm_next) {
			if (vma->vm_start >= e->base && vma->vm_end <= e->base + e->size) {
				vma_valid = true;
				break;
			}
		}
		sg_mmap_read_unlock(mm);

		if (!vma_valid)
			continue;

		if (nr_snaps < SG_MAX_ENTRIES) {
			snaps[nr_snaps].base = e->base;
			snaps[nr_snaps].size = e->size;
			snaps[nr_snaps].vma_validated = true;
			nr_snaps++;
		}
	}
	spin_unlock_irqrestore(&g_entries_lock, irq_flags);
	mmput(mm);

	for (ri = 0; ri < riovcnt && r_stream_off < (unsigned long)rc; ri++) {
		unsigned long r_base = (unsigned long)rvec[ri].iov_base;
		unsigned long r_len = min((unsigned long)rvec[ri].iov_len,
					  (unsigned long)rc - r_stream_off);
		unsigned long r_end = r_base + r_len;

		for (si = 0; si < nr_snaps; si++) {
			if (!snaps[si].vma_validated)
				continue;
			unsigned long ov_start = max(r_base, snaps[si].base);
			unsigned long ov_end = min(r_end, snaps[si].base + snaps[si].size);

			if (ov_start < ov_end) {
				zero_local_iov_range(lvec, liovcnt,
						     r_stream_off + (ov_start - r_base),
						     ov_end - ov_start);
				sg_forensic_log(current->pid, "vm_readv", "zeroed_remote", 0);
			}
		}
		r_stream_off += r_len;
	}

out_free:
	kfree(snaps);
	kfree(lvec);
	kfree(rvec);
	return rc;
}

int l6_vmreadv_install(void)
{
	if (!g_syms.sys_call_table)
		return -ENOENT;
	return sg_install_hook("l6_vmreadv", SG_HOOK_SYSCALL,
			       (void *)(long)__NR_process_vm_readv,
			       hooked_process_vm_readv,
			       (void **)&orig_process_vm_readv);
}

void l6_vmreadv_uninstall(void)
{
	sg_uninstall_hook("l6_vmreadv");
}