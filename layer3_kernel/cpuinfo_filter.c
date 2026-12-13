// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include "singularity_core.h"

static int (*orig_cpuinfo_show)(struct seq_file *m, void *v);

static int hooked_cpuinfo_show(struct seq_file *m, void *v)
{
	size_t before;
	int rc;
	const char *line;
	size_t len;

	if (!orig_cpuinfo_show)
		return 0;

	before = m->count;
	rc = orig_cpuinfo_show(m, v);
	if (rc == 0 && m->count > before && m->buf) {
		line = m->buf + before;
		len = m->count - before;
		if (sg_forensic_is_ac_pid(current->tgid)) {
			if (strnstr(line, "Processor", len) ||
			    strnstr(line, "Hardware", len) ||
			    strnstr(line, "Revision", len) ||
			    strnstr(line, "Serial", len)) {
				sg_forensic_log(current->pid, "cpuinfo", "probed", 0);
			}
		}
	}
	return rc;
}

int l3_cpuinfo_install(void)
{
	if (g_syms.cpuinfo_ops)
		sg_install_hook("l3_cpuinfo", SG_HOOK_FNPTR,
				&g_syms.cpuinfo_ops->show, hooked_cpuinfo_show,
				(void **)&orig_cpuinfo_show);
	return 0;
}

void l3_cpuinfo_uninstall(void)
{
	sg_uninstall_hook("l3_cpuinfo");
}