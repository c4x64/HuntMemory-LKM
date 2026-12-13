// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: /proc/<pid>/mountinfo.
 *
 * On v6.6 mountinfo shares `mounts_op` with /proc/<pid>/mounts (the per-open
 * private->show selects show_mountinfo).  mounts_filter.c installs a single
 * hook on mounts_op->show that filters both formats, so this translation
 * unit only keeps the lifecycle entry points.
 */

#include <linux/kernel.h>
#include "singularity_core.h"

int l6_mountinfo_install(void)
{
	return 0;	/* covered by l6_mounts */
}

void l6_mountinfo_uninstall(void)
{
}
