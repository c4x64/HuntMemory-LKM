// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: /proc/<pid>/ns directory.
 *
 * Namespace symlinks are fixed names and carry no library path, so there is
 * nothing to hide here.  The directory is still a useful adversary probe:
 * record access from a process already classified as anti-cheat.
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include "singularity_core.h"

static bool sg_ns_skip(struct file *file, const char *name, int namelen,
		       u64 ino)
{
	pid_t tgid;

	if (!file || !name || namelen <= 0 || name[0] == '.')
		return false;

	tgid = sg_tgid_of_pid(sg_dir_pid_from_file(file));
	if (sg_gate_entry(tgid, current->tgid, HK_FLAG_NS))
		sg_forensic_log(current->pid, "proc_ns", "probed", 0);
	return false;
}

static int (*orig_ns_iterate)(struct file *, struct dir_context *);

static int sg_ns_iterate(struct file *file, struct dir_context *ctx)
{
	return sg_dir_filtered_iterate(file, ctx, orig_ns_iterate,
				       sg_ns_skip);
}

int l6_ns_install(void)
{
	if (!g_syms.ns_fops || !g_syms.ns_fops->iterate_shared)
		return -ENOENT;

	return sg_install_hook("l6_ns", SG_HOOK_FNPTR,
			       &g_syms.ns_fops->iterate_shared,
			       sg_ns_iterate,
			       (void **)&orig_ns_iterate);
}

void l6_ns_uninstall(void)
{
	sg_uninstall_hook("l6_ns");
}
