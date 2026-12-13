// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 6: /proc/<pid>/root.
 *
 * On v6.6 /proc/<pid>/root shares `proc_pid_link_inode_operations` with
 * /proc/<pid>/cwd and /proc/<pid>/exe; cwd_filter.c installs a single
 * readlink wrapper that filters all three.  Keep lifecycle entry points.
 */

#include <linux/kernel.h>
#include "singularity_core.h"

int l6_root_install(void)
{
	return 0;	/* covered by l6_cwd readlink hook */
}

void l6_root_uninstall(void)
{
}
