// SPDX-License-Identifier: GPL-2.0
/*
 * Patching read-only kernel-image memory.
 *
 * The image mapping is read-only under CONFIG_STRICT_KERNEL_RWX, and this
 * vendor tree maps .rodata with 2MB block descriptors: mark_rodata_ro()
 * calls update_mapping_prot() without NO_BLOCK_MAPPINGS.  Flipping the PTE
 * of the target address therefore does not work here.
 * apply_to_page_range() walks a block pmd as if it were a page table and
 * writes the edited PTE into the block's backing memory.  That memory is the
 * linear alias of .rodata, which mark_linear_text_alias_ro() has already
 * made read-only, so the store faults inside sg_patch_ptr():
 *
 *   Unable to handle kernel write to read-only memory at ffffffc001800160
 *   *pmd=...791                       (block descriptor, section base)
 *
 * Instead, keep one private vmalloc page and repoint its PTE at the target
 * page for the duration of the store.  The PTE edited here always belongs to
 * a 4K vmalloc mapping, so the target's page-table layout is irrelevant, and
 * the target mapping is never made writable - no other CPU can observe a
 * writable kernel text page at any point.
 *
 * Only kernel-image addresses are accepted.  A symbol that failed to
 * resolve, or resolved to heap/vmalloc, is refused rather than written.
 *
 * Callers run in process context (module init/exit, watchdog kthread);
 * vmalloc() and the TLB maintenance may sleep.
 */
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
#include <linux/pgtable.h>
#else
#include <asm/pgtable.h>
#endif
#include <asm/tlbflush.h>
#include "singularity_core.h"

struct sg_patch_window {
	void *addr;	/* private page, our writable view */
	pte_t *ptep;	/* its PTE, captured once */
	pte_t orig;	/* PTE that maps the private page */
	bool ready;
};

struct sg_patch_ctx {
	pte_t *ptep;
	pte_t orig;
	bool found;
};

static struct sg_patch_window g_win;
static DEFINE_MUTEX(g_patch_lock);

/*
 * init_mm is not exported on every target tree; fetch it once through the
 * same kallsyms handle the symbol resolver uses.
 */
static struct mm_struct *sg_kernel_mm(void)
{
	static struct mm_struct *mm;

	if (!mm)
		mm = sg_ksym("init_mm");
	return mm;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
static int sg_capture_pte(pte_t *ptep, unsigned long addr, void *data)
#else
static int sg_capture_pte(pte_t *ptep, struct page *pmd_page,
			  unsigned long addr, void *data)
#endif
{
	struct sg_patch_ctx *ctx = data;

	ctx->ptep = ptep;
	ctx->orig = READ_ONCE(*ptep);
	ctx->found = true;
	return 0;
}

static int sg_window_init(void)
{
	struct sg_patch_ctx ctx;
	struct mm_struct *mm;
	void *addr;
	int ret;

	if (g_win.ready)
		return 0;

	mm = sg_kernel_mm();
	if (!mm)
		return -ENOENT;

	addr = vmalloc(PAGE_SIZE);
	if (!addr)
		return -ENOMEM;

	/*
	 * vmalloc() installs the mapping; this only reads its PTE.  vmalloc
	 * areas are always mapped with 4K pages on this kernel, so no block
	 * descriptor can be mistaken for a page table here.
	 */
	memset(&ctx, 0, sizeof(ctx));
	ret = apply_to_page_range(mm, (unsigned long)addr, PAGE_SIZE,
				  sg_capture_pte, &ctx);
	if (ret || !ctx.found) {
		vfree(addr);
		return ret ? ret : -ENOENT;
	}

	g_win.addr = addr;
	g_win.ptep = ctx.ptep;
	g_win.orig = ctx.orig;
	g_win.ready = true;
	return 0;
}

/*
 * True only for the kernel's executable segment.  kprobes writes a BRK over
 * the first instruction of a symbol, so a data symbol must never be accepted:
 * the variable's contents would be replaced instead of trapped.
 */
bool sg_kaddr_is_text(unsigned long addr)
{
	unsigned long start = (unsigned long)sg_ksym("_stext");
	unsigned long end = (unsigned long)sg_ksym("_etext");

	if (!start || !end || end <= start)
		return false;
	return addr >= start && addr < end;
}

/*
 * Translate an address inside the kernel image to its physical page.
 *
 * __pa_symbol() is not usable from a module on every build (it either needs
 * kimage_voffset to be exported or CONFIG_DEBUG_VIRTUAL's helper), so the
 * offset is read from kallsyms.  Addresses outside [_text, _end) are refused.
 */
static bool sg_image_phys(unsigned long addr, phys_addr_t *phys)
{
	unsigned long start = (unsigned long)sg_ksym("_text");
	unsigned long end = (unsigned long)sg_ksym("_end");
	u64 *voffset = sg_ksym("kimage_voffset");
	u64 off;

	if (!start || !end || !voffset)
		return false;
	if (addr < start || addr >= end)
		return false;

	off = READ_ONCE(*voffset);
	if (!off || off > addr)
		return false;

	*phys = (phys_addr_t)(addr - off);
	return pfn_valid((unsigned long)(*phys >> PAGE_SHIFT));
}

int sg_patch_ptr(void **slot, void *val)
{
	unsigned long addr = (unsigned long)slot;
	unsigned long win;
	phys_addr_t phys;

	if (!slot)
		return -EINVAL;

	mutex_lock(&g_patch_lock);

	if (sg_window_init() != 0) {
		mutex_unlock(&g_patch_lock);
		pr_warn_ratelimited(SG_LOG_TAG ": no patch window, write skipped\n");
		return -ENOMEM;
	}

	if (!sg_image_phys(addr, &phys)) {
		mutex_unlock(&g_patch_lock);
		pr_warn_ratelimited(SG_LOG_TAG
				    ": %lx is outside the kernel image, write skipped\n",
				    (unsigned long)slot);
		return -EINVAL;
	}

	/*
	 * Point the private page at the target page, writable.  The target
	 * mapping keeps its read-only PTE the whole time.
	 */
	win = (unsigned long)g_win.addr;
	set_pte(g_win.ptep, pfn_pte(phys >> PAGE_SHIFT, PAGE_KERNEL));
	flush_tlb_kernel_range(win, win + PAGE_SIZE);

	memcpy((void *)(win + (addr & ~PAGE_MASK)), &val, sizeof(val));

	set_pte(g_win.ptep, g_win.orig);
	flush_tlb_kernel_range(win, win + PAGE_SIZE);

	mutex_unlock(&g_patch_lock);
	return 0;
}

void sg_patch_window_free(void)
{
	mutex_lock(&g_patch_lock);
	if (g_win.ready) {
		g_win.ready = false;
		g_win.ptep = NULL;
		vfree(g_win.addr);
		g_win.addr = NULL;
	}
	mutex_unlock(&g_patch_lock);
}
