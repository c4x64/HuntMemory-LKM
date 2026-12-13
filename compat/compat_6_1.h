/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _COMPAT_6_1_H
#define _COMPAT_6_1_H

#include "compat_5_15.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define SG_USE_VMA_ITERATOR 1
#else
#define SG_USE_VMA_ITERATOR 0
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)
typedef const struct device sg_devnode_dev_t;
#else
typedef struct device sg_devnode_dev_t;
#endif

#define SG_DO_DLOPEN          "do_dlopen"
#define SG_AUDIT_LOG_DLOPEN   "audit_log_dlopen"
#define SG_SECURITY_COMPUTE_AV "security_compute_av"
#define SG_DO_UNDEF_INSTR     "do_undefined_instruction"
#define SG_SMC_CALL           "smc_call"
#define SG_BINDER_TX          "binder_transaction"
#define SG_KEYSTORE_GET       "keystore_get"
#define SG_KEYSTORE_SET       "keystore_set"
#define SG_KEYSTORE_DEL       "keystore_delete"
#define SG_PROP_GET           "__system_property_get"
#define SG_PROP_GET_BOOL      "__system_property_get_bool"
#define SG_PROP_GET_INT       "__system_property_get_int"
#define SG_PROP_AREA_INIT     "property_area_init"
#define SG_DM_VERITY_IOCTL    "dm_verity_ioctl"
#define SG_FSVERITY_IOCTL     "fsverity_ioctl"
#define SG_AVB_SLOT_VERIFY    "avb_slot_verify"
#define SG_GET_AUXVAL         "getauxval"
#define SG_ANDROID_GET_LD     "android_get_LD_LIBRARY_PATH"

#endif /* _COMPAT_6_1_H */
