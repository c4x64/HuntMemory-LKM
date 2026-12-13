// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/version is a single_open() surface.  The version string names the
 * exact kernel build, which can fingerprint a known-vulnerable image.  This
 * filter records adversary access; spoofing the string is a policy choice
 * left to higher layers.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/sched.h>
#include "singularity_core.h"

static void sg_version_filter(struct seq_file *m)
{
	if (!sg_forensic_is_ac_pid(current->tgid))
		return;

	if (sg_seq_has(m, "Linux version")) {
		sg_forensic_log(current->pid, "proc_version", "probed", 0);
	}
}

int l3_version_install(void)
{
	return sg_proc_single_register(SG_SINGLE_VERSION, sg_version_filter);
}

void l3_version_uninstall(void)
{
	sg_proc_single_unregister(SG_SINGLE_VERSION, sg_version_filter);
}
