/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _COMPAT_6_6_H
#define _COMPAT_6_6_H

#include "compat_6_1.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
#define sg_class_create(name) class_create(name)
#else
#define sg_class_create(name) class_create(THIS_MODULE, name)
#endif

#ifdef CONFIG_ARM64
#define PT_REGS_ARG0(r) ((r)->regs[0])
#define PT_REGS_ARG1(r) ((r)->regs[1])
#define PT_REGS_ARG2(r) ((r)->regs[2])
#define PT_REGS_ARG3(r) ((r)->regs[3])
#define PT_REGS_ARG4(r) ((r)->regs[4])
#define PT_REGS_ARG5(r) ((r)->regs[5])
#elif defined(CONFIG_X86_64)
#define PT_REGS_ARG0(r) ((r)->di)
#define PT_REGS_ARG1(r) ((r)->si)
#define PT_REGS_ARG2(r) ((r)->dx)
#define PT_REGS_ARG3(r) ((r)->r10)
#define PT_REGS_ARG4(r) ((r)->r8)
#define PT_REGS_ARG5(r) ((r)->r9)
#endif

#endif /* _COMPAT_6_6_H */
