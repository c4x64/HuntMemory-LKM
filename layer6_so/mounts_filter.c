// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: /proc/<pid>/mounts.  Root managers bind-mount /data/adb and
 * overlayfs paths into the target mount namespace.  show_vfsmnt() emits one
 * line per mount, so resetting m->count drops exactly that mount.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include "singularity_core.h"

static int (*orig_mounts_show)(struct seq_file *m, void *v);

static bool sg_mount_line_suspicious(const char *line, size_t len)
{
	static const char *const tokens[] = {
		"magisk", "kernelsu", "apatch", "zygisk", "lsposed",
		"riru", "/data/adb", "su_binary",
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(tokens); i++) {
		if (strnstr(line, tokens[i], len))
			return true;
	}
	return false;
}

static uint64_t sg_mounts_flag(struct seq_file *m)
{
	const char *name;

	if (!m || !m->file || !m->file->f_path.dentry)
		return HK_FLAG_MOUNTS;
	name = m->file->f_path.dentry->d_name.name;
	return name && strcmp(name, "mountinfo") == 0 ?
		HK_FLAG_MOUNTINFO : HK_FLAG_MOUNTS;
}

static int sg_mounts_show(struct seq_file *m, void *v)
{
	size_t before;
	pid_t tgid;
	int rc;

	if (!orig_mounts_show)
		return 0;

	before = m->count;
	rc = orig_mounts_show(m, v);
	if (rc != 0 || m->count <= before || !m->buf)
		return rc;

	tgid = sg_tgid_of_pid(sg_dir_pid_from_file(m->file));
	if (!sg_gate_entry(tgid, current->tgid, sg_mounts_flag(m)))
		return rc;

	if (sg_mount_line_suspicious(m->buf + before, m->count - before)) {
		m->count = before;
		sg_forensic_log(current->pid, "proc_mounts",
				"hidden_mount", 0);
	}
	return rc;
}

int l6_mounts_install(void)
{
	if (!g_syms.mounts_ops)
		return -ENOENT;

	return sg_install_hook("l6_mounts", SG_HOOK_FNPTR,
			       &g_syms.mounts_ops->show, sg_mounts_show,
			       (void **)&orig_mounts_show);
}

void l6_mounts_uninstall(void)
{
	sg_uninstall_hook("l6_mounts");
}
