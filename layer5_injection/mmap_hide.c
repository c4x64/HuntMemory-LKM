// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 5: mmap Hiding
 * 
 * CRITICAL LAYER - mmap/mprotect reveal injected library memory regions.
 * Complete hiding of suspicious memory mappings required.
 */

#include <linux/kernel.h>
#include <linux/file.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/sched.h>
#include "singularity_core.h"

// ============================================================================
// mmap/mprotect Hiding
// ============================================================================

static sg_syscall_fn_t orig_mmap;
static sg_syscall_fn_t orig_mprotect;

static asmlinkage long hooked_mmap(const struct pt_regs *regs)
{
	unsigned long addr = PT_REGS_ARG0(regs);
	unsigned long len = PT_REGS_ARG1(regs);
	unsigned long prot = PT_REGS_ARG2(regs);
	unsigned long flags = PT_REGS_ARG3(regs);
	unsigned long fd = PT_REGS_ARG4(regs);
	unsigned long off = PT_REGS_ARG5(regs);
	char path[256];

	if (sg_entry_find_pid_any(current->tgid) && fd != (unsigned long)-1) {
		struct file *file = fget(fd);
		if (file && file->f_path.dentry) {
			char *path = dentry_path_raw(file->f_path.dentry, path, sizeof(path));
			if (!IS_ERR(path)) {
				if (strstr(path, "magisk") || strstr(path, "kernelsu") ||
				    strstr(path, "apatch") || strstr(path, "zygisk") ||
				    strstr(path, "su")) {
					fput(file);
					sg_forensic_log(current->pid, "mmap", "blocked_suspicious_file", fd);
					return -EACCES;
				}
			}
			fput(file);
		}
	}
	return orig_mmap ? orig_mmap(regs) : -ENOSYS;
}

static asmlinkage long hooked_mprotect(const struct pt_regs *regs)
{
	unsigned long start = PT_REGS_ARG0(regs);
	size_t len = PT_REGS_ARG1(regs);
	unsigned long prot = PT_REGS_ARG2(regs);

	if (sg_entry_find_pid_any(current->tgid) && (prot & PROT_EXEC)) {
		// Check if this region overlaps with our hidden library
		struct sg_entry *e;
		unsigned long irq_flags;
		
		spin_lock_irqsave(&g_entries_lock, irq_flags);
		list_for_each_entry(e, &g_entries, list) {
			if (e->pid == current->tgid && e->size > 0) {
				if (start < e->base + e->size && start + len > e->base) {
					sg_forensic_log(current->pid, "mprotect", "exec_protection_change", (int)prot);
					break;
				}
			}
		}
		spin_unlock_irqrestore(&g_entries_lock, irq_flags);
	}
	return orig_mprotect ? orig_mprotect(regs) : -ENOSYS;
}

// ============================================================================
// mmap2 (32-bit) Hook
// ============================================================================

static sg_syscall_fn_t orig_mmap2;

static asmlinkage long hooked_mmap2(const struct pt_regs *regs)
{
	unsigned long addr = PT_REGS_ARG0(regs);
	unsigned long len = PT_REGS_ARG1(regs);
	unsigned long prot = PT_REGS_ARG2(regs);
	unsigned long flags = PT_REGS_ARG3(regs);
	unsigned long fd = PT_REGS_ARG4(regs);
	unsigned long pgoff = PT_REGS_ARG5(regs);
	char path[256];

	if (sg_entry_find_pid_any(current->tgid) && fd != (unsigned long)-1) {
		struct file *file = fget(fd);
		if (file && file->f_path.dentry) {
			char *path = dentry_path_raw(file->f_path.dentry, path, sizeof(path));
			if (!IS_ERR(path)) {
				if (strstr(path, "magisk") || strstr(path, "kernelsu") ||
				    strstr(path, "apatch") || strstr(path, "zygisk") ||
				    strstr(path, "su")) {
					fput(file);
					sg_forensic_log(current->pid, "mmap2", "blocked_suspicious_file", fd);
					return -EACCES;
				}
			}
			fput(file);
		}
	}
	return orig_mmap2 ? orig_mmap2(regs) : -ENOSYS;
}

// ============================================================================
// munmap Hook
// ============================================================================

static sg_syscall_fn_t orig_munmap;

static asmlinkage long hooked_munmap(const struct pt_regs *regs)
{
	unsigned long addr = PT_REGS_ARG0(regs);
	size_t len = PT_REGS_ARG1(regs);

	if (sg_entry_find_pid_any(current->tgid)) {
		// Check if this unmap affects our hidden library
		struct sg_entry *e;
		unsigned long irq_flags;
		
		spin_lock_irqsave(&g_entries_lock, irq_flags);
		list_for_each_entry(e, &g_entries, list) {
			if (e->pid == current->tgid && e->size > 0) {
				if (addr < e->base + e->size && addr + len > e->base) {
					sg_forensic_log(current->pid, "munmap", "unmap_hidden_region", 0);
					break;
				}
			}
		}
		spin_unlock_irqrestore(&g_entries_lock, irq_flags);
	}
	return orig_munmap ? orig_munmap(regs) : -ENOSYS;
}

// ============================================================================
// mremap Hook
// ============================================================================

static sg_syscall_fn_t orig_mremap;

static asmlinkage long hooked_mremap(const struct pt_regs *regs)
{
	unsigned long old_addr = PT_REGS_ARG0(regs);
	unsigned long old_len = PT_REGS_ARG1(regs);
	unsigned long new_len = PT_REGS_ARG2(regs);
	unsigned long flags = PT_REGS_ARG3(regs);
	unsigned long new_addr = PT_REGS_ARG4(regs);

	if (sg_entry_find_pid_any(current->tgid)) {
		struct sg_entry *e;
		unsigned long irq_flags;
		
		spin_lock_irqsave(&g_entries_lock, irq_flags);
		list_for_each_entry(e, &g_entries, list) {
			if (e->pid == current->tgid && e->size > 0) {
				if (old_addr < e->base + e->size && old_addr + old_len > e->base) {
					sg_forensic_log(current->pid, "mremap", "remap_hidden_region", 0);
					break;
				}
			}
		}
		spin_unlock_irqrestore(&g_entries_lock, irq_flags);
	}
	return orig_mremap ? orig_mremap(regs) : -ENOSYS;
}

// ============================================================================
// mincore Hook (already in layer6, but also relevant here)
// ============================================================================

// ============================================================================
// msync Hook
// ============================================================================

static sg_syscall_fn_t orig_msync;

static asmlinkage long hooked_msync(const struct pt_regs *regs)
{
	unsigned long start = PT_REGS_ARG0(regs);
	size_t len = PT_REGS_ARG1(regs);
	int flags = (int)PT_REGS_ARG2(regs);

	if (sg_entry_find_pid_any(current->tgid)) {
		struct sg_entry *e;
		unsigned long irq_flags;
		
		spin_lock_irqsave(&g_entries_lock, irq_flags);
		list_for_each_entry(e, &g_entries, list) {
			if (e->pid == current->tgid && e->size > 0) {
				if (start < e->base + e->size && start + len > e->base) {
					sg_forensic_log(current->pid, "msync", "sync_hidden_region", 0);
					break;
				}
			}
		}
		spin_unlock_irqrestore(&g_entries_lock, irq_flags);
	}
	return orig_msync ? orig_msync(regs) : -ENOSYS;
}

// ============================================================================
// madvise Hook
// ============================================================================

static sg_syscall_fn_t orig_madvise;

static asmlinkage long hooked_madvise(const struct pt_regs *regs)
{
	unsigned long addr = PT_REGS_ARG0(regs);
	size_t len = PT_REGS_ARG1(regs);
	int advice = (int)PT_REGS_ARG2(regs);

	if (sg_entry_find_pid_any(current->tgid)) {
		struct sg_entry *e;
		unsigned long irq_flags;
		
		spin_lock_irqsave(&g_entries_lock, irq_flags);
		list_for_each_entry(e, &g_entries, list) {
			if (e->pid == current->tgid && e->size > 0) {
				if (addr < e->base + e->size && addr + len > e->base) {
					sg_forensic_log(current->pid, "madvise", "advise_hidden_region", advice);
					break;
				}
			}
		}
		spin_unlock_irqrestore(&g_entries_lock, irq_flags);
	}
	return orig_madvise ? orig_madvise(regs) : -ENOSYS;
}

// ============================================================================
// remap_file_pages Hook
// ============================================================================

static sg_syscall_fn_t orig_remap_file_pages;

static asmlinkage long hooked_remap_file_pages(const struct pt_regs *regs)
{
	unsigned long start = PT_REGS_ARG0(regs);
	unsigned long size = PT_REGS_ARG1(regs);
	unsigned long prot = PT_REGS_ARG2(regs);
	unsigned long pgoff = PT_REGS_ARG3(regs);
	unsigned long flags = PT_REGS_ARG4(regs);

	if (sg_entry_find_pid_any(current->tgid)) {
		struct sg_entry *e;
		unsigned long irq_flags;
		
		spin_lock_irqsave(&g_entries_lock, irq_flags);
		list_for_each_entry(e, &g_entries, list) {
			if (e->pid == current->tgid && e->size > 0) {
				if (start < e->base + e->size && start + size > e->base) {
					sg_forensic_log(current->pid, "remap_file_pages", "remap_hidden_region", 0);
					break;
				}
			}
		}
		spin_unlock_irqrestore(&g_entries_lock, irq_flags);
	}
	return orig_remap_file_pages ? orig_remap_file_pages(regs) : -ENOSYS;
}

// ============================================================================
// Installation
// ============================================================================

int l5_mmap_hide_init(void)
{
	if (g_syms.sys_call_table) {
#ifdef __NR_mmap
		sg_install_hook("l5_mmap", SG_HOOK_SYSCALL,
				(void *)(long)__NR_mmap, hooked_mmap,
				(void **)&orig_mmap);
#endif
#ifdef __NR_mmap2
		sg_install_hook("l5_mmap2", SG_HOOK_SYSCALL,
				(void *)(long)__NR_mmap2, hooked_mmap2,
				(void **)&orig_mmap2);
#endif
#ifdef __NR_mprotect
		sg_install_hook("l5_mprotect", SG_HOOK_SYSCALL,
				(void *)(long)__NR_mprotect, hooked_mprotect,
				(void **)&orig_mprotect);
#endif
#ifdef __NR_munmap
		sg_install_hook("l5_munmap", SG_HOOK_SYSCALL,
				(void *)(long)__NR_munmap, hooked_munmap,
				(void **)&orig_munmap);
#endif
#ifdef __NR_mremap
		sg_install_hook("l5_mremap", SG_HOOK_SYSCALL,
				(void *)(long)__NR_mremap, hooked_mremap,
				(void **)&orig_mremap);
#endif
#ifdef __NR_msync
		sg_install_hook("l5_msync", SG_HOOK_SYSCALL,
				(void *)(long)__NR_msync, hooked_msync,
				(void **)&orig_msync);
#endif
#ifdef __NR_madvise
		sg_install_hook("l5_madvise", SG_HOOK_SYSCALL,
				(void *)(long)__NR_madvise, hooked_madvise,
				(void **)&orig_madvise);
#endif
#ifdef __NR_remap_file_pages
		sg_install_hook("l5_remap", SG_HOOK_SYSCALL,
				(void *)(long)__NR_remap_file_pages, hooked_remap_file_pages,
				(void **)&orig_remap_file_pages);
#endif
	}
	return 0;
}

void l5_mmap_hide_exit(void)
{
	sg_uninstall_hook("l5_madvise");
	sg_uninstall_hook("l5_msync");
	sg_uninstall_hook("l5_mremap");
	sg_uninstall_hook("l5_munmap");
	sg_uninstall_hook("l5_mprotect");
	sg_uninstall_hook("l5_mmap2");
	sg_uninstall_hook("l5_mmap");
}