// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/mutex.h>
#include <linux/seq_file.h>
#include <asm/unistd.h>
#include "singularity_core.h"

/*
 * Hook descriptors live in a fixed array so their addresses stay stable.
 * register_kprobe() stores the kprobe's list node, so it MUST be called on
 * the array element that is later passed to unregister_kprobe(); moving a
 * live descriptor with memmove() corrupts the kernel kprobe list.  Slots are
 * therefore never compacted: an empty name marks a free slot and every walk
 * scans the whole array.
 *
 * Table mutations happen in process context and can sleep (register_kprobe,
 * unregister_kprobe), so a mutex guards them instead of a spinlock.
 */
static struct sg_hook_desc g_hooks[SG_MAX_HOOKS];
static int g_hook_count;
static DEFINE_MUTEX(g_hooks_lock);

static int patch_slot(void **slot, void *val)
{
	return sg_patch_ptr(slot, val);
}

/*
 * Every kprobe pre-handler is wrapped in this trampoline.  On arm64 (and
 * everywhere else) returning nonzero from a kprobe pre_handler does not
 * "block" the function: it makes kprobes skip the probed instruction and
 * resume at the next one, chopping the function prologue off and jumping
 * into garbage.  Handlers that returned 1 to deny an operation were a panic
 * waiting to trigger.  The engine treats all of them as observers: run the
 * handler for its logging, always continue with the real function.
 */
static int sg_kprobe_trampoline(struct kprobe *p, struct pt_regs *regs)
{
	struct sg_hook_desc *d = container_of(p, struct sg_hook_desc, kp);

	if (d->user_pre)
		(void)d->user_pre(p, regs);
	return 0;
}

static void uninstall_slot(struct sg_hook_desc *d)
{
	if (!d->installed)
		return;

	switch (d->strategy) {
	case SG_HOOK_FNPTR:
		/* Restore even when the captured pointer was NULL. */
		patch_slot((void **)d->target, d->orig_val);
		break;
	case SG_HOOK_SYSCALL:
		if (g_syms.sys_call_table)
			patch_slot(&g_syms.sys_call_table[(long)d->target],
				   d->orig_val);
		break;
	case SG_HOOK_KPROBE:
	case SG_HOOK_FTRACE:
		unregister_kprobe(&d->kp);
		break;
	}
	d->installed = false;
}

static struct sg_hook_desc *find_free_locked(void)
{
	int i;

	for (i = 0; i < SG_MAX_HOOKS; i++)
		if (!g_hooks[i].name[0])
			return &g_hooks[i];
	return NULL;
}

static int find_locked(const char *name)
{
	int i;

	for (i = 0; i < SG_MAX_HOOKS; i++)
		if (g_hooks[i].name[0] && strcmp(g_hooks[i].name, name) == 0)
			return i;
	return -1;
}

static void remove_locked(int idx)
{
	struct sg_hook_desc *d;

	if (idx < 0 || idx >= SG_MAX_HOOKS || !g_hooks[idx].name[0])
		return;
	d = &g_hooks[idx];
	uninstall_slot(d);
	memset(d, 0, sizeof(*d));
	g_hook_count--;
}

int sg_install_hook(const char *name, enum sg_hook_strategy strategy,
		    void *target, void *new_fn, void **orig_out)
{
	struct sg_hook_desc *slot;
	int ret = 0;
	int idx;

	if (!name || !name[0] || strlen(name) >= SG_HOOK_NAME_MAX || !new_fn)
		return -EINVAL;
	if (strategy == SG_HOOK_FNPTR && !target)
		return -EINVAL;
	if (strategy == SG_HOOK_SYSCALL) {
		long nr = (long)target;

		/*
		 * The table has __NR_syscalls slots.  A stale or wrong index
		 * patch_slot()s whatever follows the table, so reject it here.
		 */
		if (!g_syms.sys_call_table || nr < 0 || nr >= __NR_syscalls)
			return -EINVAL;
		if (!READ_ONCE(g_syms.sys_call_table[nr]))
			return -EINVAL;
	}
	if ((strategy == SG_HOOK_KPROBE || strategy == SG_HOOK_FTRACE) &&
	    !target)
		return -EINVAL;

	mutex_lock(&g_hooks_lock);

	/* Re-install replaces the previous owner of this name. */
	idx = find_locked(name);
	if (idx >= 0)
		remove_locked(idx);

	slot = find_free_locked();
	if (!slot) {
		ret = -ENOSPC;
		goto out;
	}
	memset(slot, 0, sizeof(*slot));
	strscpy(slot->name, name, sizeof(slot->name));
	slot->strategy = strategy;
	slot->target = target;
	slot->new_fn = new_fn;
	slot->orig_out = orig_out;

	switch (strategy) {
	case SG_HOOK_FNPTR: {
		void **fn_slot = (void **)target;

		slot->orig_val = READ_ONCE(*fn_slot);
		ret = patch_slot(fn_slot, new_fn);
		if (ret) {
			/* Fail closed: leave the slot unowned and unusable. */
			memset(slot, 0, sizeof(*slot));
			break;
		}
		if (orig_out)
			*orig_out = slot->orig_val;
		slot->expected_val = new_fn;
		slot->installed = true;
		g_hook_count++;
		break;
	}
	case SG_HOOK_SYSCALL: {
		void **sys_slot = &g_syms.sys_call_table[(long)target];

		slot->orig_val = READ_ONCE(*sys_slot);
		ret = patch_slot(sys_slot, new_fn);
		if (ret) {
			memset(slot, 0, sizeof(*slot));
			break;
		}
		if (orig_out)
			*orig_out = slot->orig_val;
		slot->expected_val = new_fn;
		slot->installed = true;
		g_hook_count++;
		break;
	}
	case SG_HOOK_KPROBE:
	case SG_HOOK_FTRACE:
		/*
		 * register_kprobe() plants a BRK at the symbol address.  On a
		 * data symbol that overwrites the variable itself, so accept
		 * only executable-segment addresses.
		 */
		if (!sg_kaddr_is_text((unsigned long)sg_ksym(target))) {
			memset(slot, 0, sizeof(*slot));
			ret = -EINVAL;
			break;
		}
		slot->kp.symbol_name = (const char *)target;
		slot->user_pre = (kprobe_pre_handler_t)new_fn;
		slot->kp.pre_handler = sg_kprobe_trampoline;
		ret = register_kprobe(&slot->kp);
		if (ret < 0) {
			memset(slot, 0, sizeof(*slot));
			break;
		}
		slot->installed = true;
		g_hook_count++;
		break;
	default:
		memset(slot, 0, sizeof(*slot));
		ret = -EINVAL;
		break;
	}

out:
	mutex_unlock(&g_hooks_lock);
	return ret;
}

void sg_uninstall_hook(const char *name)
{
	int idx;

	if (!name)
		return;

	mutex_lock(&g_hooks_lock);
	idx = find_locked(name);
	if (idx >= 0)
		remove_locked(idx);
	mutex_unlock(&g_hooks_lock);
}

void sg_uninstall_all_hooks(void)
{
	int i;

	mutex_lock(&g_hooks_lock);
	for (i = 0; i < SG_MAX_HOOKS; i++)
		remove_locked(i);
	g_hook_count = 0;
	mutex_unlock(&g_hooks_lock);
}

void sg_hook_verify_all(void)
{
	bool repaired = false;
	int i;

	mutex_lock(&g_hooks_lock);
	for (i = 0; i < SG_MAX_HOOKS; i++) {
		struct sg_hook_desc *d = &g_hooks[i];
		void **slot;

		if (!d->name[0] || !d->installed || !d->expected_val)
			continue;
		if (d->strategy == SG_HOOK_FNPTR) {
			slot = (void **)d->target;
		} else if (d->strategy == SG_HOOK_SYSCALL) {
			if (!g_syms.sys_call_table ||
			    (long)d->target < 0 || (long)d->target >= 4096)
				continue;
			slot = &g_syms.sys_call_table[(long)d->target];
		} else {
			continue;
		}
		if (READ_ONCE(*slot) != d->expected_val) {
			if (patch_slot(slot, d->expected_val) != 0)
				continue;
			repaired = true;
		}
	}
	if (repaired)
		sg_forensic_log(0, "watchdog", "hook_repaired", 1);
	mutex_unlock(&g_hooks_lock);
}

int sg_hook_count(void)
{
	return READ_ONCE(g_hook_count);
}

void sg_hook_show(struct seq_file *m)
{
	static const char *const strat[] = { "FNPTR", "SYSCALL", "FTRACE",
					     "KPROBE" };
	int i;

	seq_printf(m, "%-32s %-10s %-24s %-16s %s\n",
		   "NAME", "STRATEGY", "TARGET", "EXPECTED", "INSTALLED");

	mutex_lock(&g_hooks_lock);
	for (i = 0; i < SG_MAX_HOOKS; i++) {
		struct sg_hook_desc *d = &g_hooks[i];

		if (!d->name[0])
			continue;
		seq_printf(m, "%-32s %-10s %-24s %-16p %s\n",
			   d->name, strat[d->strategy],
			   (d->strategy == SG_HOOK_KPROBE ||
			    d->strategy == SG_HOOK_FTRACE) ?
				(const char *)d->target : "-",
			   d->expected_val,
			   d->installed ? "YES" : "NO");
	}
	mutex_unlock(&g_hooks_lock);
}
