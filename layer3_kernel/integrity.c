// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <uapi/asm/unistd.h>
#include "singularity_core.h"

#define FS_IOC_ENABLE_VERITY    0x4004660C
#define FS_IOC_GET_VERITY       0x8004660D
#define FS_IOC_MEASURE_VERITY   0xC004660E

struct fsverity_metadata {
	__u32 version;
	__u32 hash_algorithm;
	__u32 block_size;
	__u32 salt_size;
};

static sg_syscall_fn_t orig_ioctl;

static int dm_verity_status_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "dm_verity", "status_probed", 0);
	}
	return 0;
}

static int fsverity_ioctl_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	unsigned int cmd = (unsigned int)PT_REGS_ARG1(regs);

	if (sg_forensic_is_ac_pid(current->tgid)) {
		switch (cmd) {
		case FS_IOC_ENABLE_VERITY:
		case FS_IOC_GET_VERITY:
		case FS_IOC_MEASURE_VERITY:
			sg_forensic_log(current->pid, "fsverity", "ioctl_probed", (int)cmd);
			break;
		}
	}
	return 0;
}

static int avb_verify_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "avb", "verify_probed", 0);
	}
	return 0;
}

static asmlinkage long hooked_ioctl(const struct pt_regs *regs)
{
	int fd = (int)PT_REGS_ARG0(regs);
	unsigned int cmd = (unsigned int)PT_REGS_ARG1(regs);
	unsigned long arg = PT_REGS_ARG2(regs);
	struct file *file;
	long rc;

	if (!orig_ioctl)
		return -ENOSYS;

	if (sg_forensic_is_ac_pid(current->tgid) &&
	    (cmd == FS_IOC_ENABLE_VERITY || cmd == FS_IOC_GET_VERITY || cmd == FS_IOC_MEASURE_VERITY)) {
		file = fget(fd);
		if (file) {
			if (cmd == FS_IOC_GET_VERITY) {
				struct fsverity_metadata __user *meta = (struct fsverity_metadata __user *)arg;
				struct fsverity_metadata kmeta = {0};

				if (copy_from_user(&kmeta, meta, sizeof(kmeta)) == 0) {
					kmeta.version = 1;
					kmeta.hash_algorithm = 1;
					kmeta.block_size = 4096;
					kmeta.salt_size = 16;
					copy_to_user(meta, &kmeta, sizeof(kmeta));
					sg_forensic_log(current->pid, "fsverity", "get_verity_forged", 0);
				}
			}
			fput(file);
		}
	}

	rc = orig_ioctl(regs);

	if (sg_forensic_is_ac_pid(current->tgid) &&
	    (cmd == FS_IOC_ENABLE_VERITY || cmd == FS_IOC_MEASURE_VERITY)) {
		if (rc == 0) {
			sg_forensic_log(current->pid, "fsverity", "ioctl_forged_success", (int)cmd);
		}
	}

	return rc;
}

static struct kprobe dm_verity_kp = {
	.symbol_name = "dm_verity_ioctl",
	.pre_handler = dm_verity_status_pre_handler,
};

static struct kprobe fsverity_kp = {
	.symbol_name = "fsverity_ioctl",
	.pre_handler = fsverity_ioctl_pre_handler,
};

static struct kprobe avb_kp = {
	.symbol_name = "avb_slot_verify",
	.pre_handler = avb_verify_pre_handler,
};

int l3_integrity_init(void)
{
	if (g_syms.sys_call_table) {
#ifdef __NR_ioctl
		sg_install_hook("l3_ioctl_verity", SG_HOOK_SYSCALL,
				(void *)(long)__NR_ioctl, hooked_ioctl,
				(void **)&orig_ioctl);
#endif
		sg_install_hook("l3_dm_verity", SG_HOOK_KPROBE,
				"dm_verity_ioctl", dm_verity_status_pre_handler, NULL);
		sg_install_hook("l3_fsverity", SG_HOOK_KPROBE,
				"fsverity_ioctl", fsverity_ioctl_pre_handler, NULL);
		sg_install_hook("l3_avb", SG_HOOK_KPROBE,
				"avb_slot_verify", avb_verify_pre_handler, NULL);
	}
	return 0;
}

void l3_integrity_exit(void)
{
	sg_uninstall_hook("l3_avb");
	sg_uninstall_hook("l3_fsverity");
	sg_uninstall_hook("l3_dm_verity");
	sg_uninstall_hook("l3_ioctl_verity");
}