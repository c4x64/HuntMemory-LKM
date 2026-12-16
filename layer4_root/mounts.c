// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include "singularity_core.h"

static int (*orig_mounts_show)(struct seq_file *m, void *v);
static int (*orig_mountinfo_show)(struct seq_file *m, void *v);

static bool should_hide_mount(const char *line, size_t len)
{
	/*
	 * "overlay" matched every overlayfs mount on the device, including
	 * container and system ones, and broke init/vold mount parsing.
	 */
	return strnstr(line, "magisk", len) ||
	       strnstr(line, "/data/adb", len) ||
	       strnstr(line, "apatch", len) ||
	       strnstr(line, "kernelsu", len);
}

static int hooked_mounts_show(struct seq_file *m, void *v)
{
	size_t before;
	int rc;

	if (!orig_mounts_show)
		return 0;
	before = m->count;
	rc = orig_mounts_show(m, v);
	if (sg_untrusted_caller() && rc == 0 && m->count > before && m->buf &&
	    should_hide_mount(m->buf + before, m->count - before)) {
		m->count = before;
		sg_forensic_log(current->pid, "proc_mounts", "hidden_mount", 0);
	}
	return rc;
}

static int hooked_mountinfo_show(struct seq_file *m, void *v)
{
	size_t before;
	int rc;

	if (!orig_mountinfo_show)
		return 0;
	before = m->count;
	rc = orig_mountinfo_show(m, v);
	if (sg_untrusted_caller() && rc == 0 && m->count > before && m->buf &&
	    should_hide_mount(m->buf + before, m->count - before)) {
		m->count = before;
		sg_forensic_log(current->pid, "proc_mountinfo", "hidden_mount", 0);
	}
	return rc;
}

int l4_mounts_init(void)
{
	if (g_syms.mounts_ops)
		sg_install_hook("l4_mounts", SG_HOOK_FNPTR,
				&g_syms.mounts_ops->show, hooked_mounts_show,
				(void **)&orig_mounts_show);
	if (g_syms.mountinfo_ops)
		sg_install_hook("l4_mountinfo", SG_HOOK_FNPTR,
				&g_syms.mountinfo_ops->show, hooked_mountinfo_show,
				(void **)&orig_mountinfo_show);
	return 0;
}

void l4_mounts_exit(void)
{
	sg_uninstall_hook("l4_mountinfo");
	sg_uninstall_hook("l4_mounts");
}
