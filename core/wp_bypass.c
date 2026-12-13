// SPDX-License-Identifier: GPL-2.0
/*
 * Writable-window page patching.
 *
 * Kernel function-pointer and const-operations tables live in read-only
 * memory under CONFIG_STRICT_KERNEL_RWX.  Toggling a global WXN/CR0 flag is
 * not enough: the target page itself is mapped read-only.  This walks the
 * kernel page tables with apply_to_page_range(), makes the single target
 * page writable, stores the pointer, then restores the original PTE and
 * flushes the TLB entry.
 *
 * apply_to_page_range() can allocate page tables, so this must not run with
 * interrupts disabled or under a spinlock.  Hook install/uninstall run in
 * process context; nothing here is called from a probe handler.
 */
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
#include <linux/pgtable.h>
#else
#include <asm/pgtable.h>
#endif
#include <asm/tlbflush.h>
#include "singularity_core.h"

struct sg_pte_fix {
	pte_t saved;
	bool saved_valid;
};

/*
 * init_mm is not exported on every target tree.  The resolver already has a
 * kallsyms handle, so fetch the address once on first use instead of taking
 * a link-time dependency.
 */
static struct mm_struct *sg_kernel_mm(void)
{
	static struct mm_struct *mm;

	if (!mm)
		mm = sg_ksym("init_mm");
	return mm;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
static int sg_pte_make_rw(pte_t *ptep, unsigned long addr, void *data)
#else
static int sg_pte_make_rw(pte_t *ptep, struct page *pmd_page,
			  unsigned long addr, void *data)
#endif
{
	struct sg_pte_fix *fix = data;
	pte_t pte = READ_ONCE(*ptep);

	fix->saved = pte;
	fix->saved_valid = true;
	set_pte(ptep, pte_mkwrite(pte_mkdirty(pte)));
	return 0;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
static int sg_pte_restore(pte_t *ptep, unsigned long addr, void *data)
#else
static int sg_pte_restore(pte_t *ptep, struct page *pmd_page,
			  unsigned long addr, void *data)
#endif
{
	struct sg_pte_fix *fix = data;

	set_pte(ptep, fix->saved);
	return 0;
}

void sg_patch_ptr(void **slot, void *val)
{
	unsigned long addr = (unsigned long)slot;
	unsigned long start = addr & PAGE_MASK;
	unsigned long len = PAGE_SIZE;
	struct sg_pte_fix fix;
	struct mm_struct *mm = sg_kernel_mm();

	if (!mm) {
		pr_warn_once(SG_LOG_TAG ": init_mm unavailable; hook write skipped\n");
		return;
	}

	memset(&fix, 0, sizeof(fix));

	if (apply_to_page_range(mm, start, len, sg_pte_make_rw, &fix) != 0 ||
	    !fix.saved_valid) {
		/*
		 * The store below faults if the PTE is still read-only, so
		 * fail closed instead of taking the machine down.
		 */
		pr_warn_ratelimited(SG_LOG_TAG
				    ": no write window at %lx, hook skipped\n",
				    addr);
		return;
	}

	/*
	 * A writable PTE is not enough: every CPU still holds the read-only
	 * translation until it is invalidated, and the store would fault on
	 * a stale entry.  This is what the old code missed.
	 */
	flush_tlb_kernel_range(start, start + len);

	WRITE_ONCE(*slot, val);

	apply_to_page_range(mm, start, len, sg_pte_restore, &fix);
	flush_tlb_kernel_range(start, start + len);
}

/* Legacy interface retained for callers outside the hook engine. */
unsigned long sg_wp_disable(unsigned long *irq_flags)
{
	if (irq_flags)
		*irq_flags = 0;
	return 0;
}

void sg_wp_enable(unsigned long saved, unsigned long irq_flags)
{
}
