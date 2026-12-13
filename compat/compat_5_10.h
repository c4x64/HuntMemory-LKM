/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _COMPAT_5_10_H
#define _COMPAT_5_10_H

#include "compat_4_19.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
#define SG_HAS_FTRACE_OPS_RECURSION 1
#endif

#define SG_MEM_FOPS_NAME      "proc_mem_operations"
#define SG_PAGEMAP_FOPS_NAME  "proc_pagemap_operations"
#define SG_AUXV_FOPS_NAME     "proc_pid_auxv_operations"
#define SG_PROC_STATUS_OPS    "proc_pid_status"
#define SG_PROC_STAT_OPS      "proc_pid_stat"

#endif /* _COMPAT_5_10_H */
