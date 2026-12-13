/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _COMPAT_5_15_H
#define _COMPAT_5_15_H

#include "compat_5_10.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
#define SG_HAS_KPROBE_BLACKLIST 1
#endif

#define SG_MOUNTS_OPS_NAME    "mounts_op"
#define SG_MOUNTINFO_OPS_NAME "mountinfo_op"
#define SG_MODULES_OPS_NAME   "modules_op"
#define SG_CPUINFO_OPS_NAME   "cpuinfo_op"
#define SG_FD_OPS_NAME        "proc_fd_seq_operations"
#define SG_FDINFO_OPS_NAME    "proc_fdinfo_seq_operations"
#define SG_UNIX_SEQ_OPS       "unix_seq_ops"

#endif /* _COMPAT_5_15_H */
