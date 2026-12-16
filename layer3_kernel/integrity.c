// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <uapi/asm/unistd.h>
#include "singularity_core.h"

#define FS_IOC_ENABLE_VERITY    0x4004660C
#define FS_IOC_GET_VERITY       0x8004660D
#define FS_IOC_MEASURE_VERITY   0xC004660E

/*
 * FS_IOC_GET_VERITY is _IOR('f', 13, struct fsverity_digest), and that
 * structure is a 4-byte header followed by a variable-length digest:
 *
 *	struct fsverity_digest {
 *		__u16 digest_algorithm;
 *		__u16 digest_size;
 *		__u8  digest[];
 *	};
 *
 * The old private 16-byte struct over-read the caller's buffer by 12 bytes and
 * its field names did not exist in the kernel ABI at all.
 */
#define SG_VERITY_DIGEST_MAX	64

struct fsverity_digest_hdr {
	__u16 digest_algorithm;
	__u16 digest_size;
	__u8 digest[SG_VERITY_DIGEST_MAX];
};

#define SG_VERITY_HDR_LEN	offsetof(struct fsverity_digest_hdr, digest)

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

static asmlinkage long hooked_ioctl(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	unsigned int cmd = (unsigned int)a1;
	unsigned long arg = a2;
	bool interesting;
	long rc;

	if (!orig_ioctl)
		return -ENOSYS;

	interesting = sg_forensic_is_ac_pid(current->tgid) &&
		      (cmd == FS_IOC_ENABLE_VERITY ||
		       cmd == FS_IOC_GET_VERITY ||
		       cmd == FS_IOC_MEASURE_VERITY);

	if (!interesting)
		return orig_ioctl(a0, a1, a2, a3, a4, a5);

	/*
	 * FS_IOC_ENABLE_VERITY and FS_IOC_MEASURE_VERITY carry no reply
	 * buffer, so there is nothing to rewrite.  Only the get ioctl returns
	 * data, and it must be touched after the real call - writing the forged
	 * digest first meant the kernel immediately replaced it.
	 */
	rc = orig_ioctl(a0, a1, a2, a3, a4, a5);
	if (rc < 0)
		return rc;

	if (cmd == FS_IOC_GET_VERITY) {
		struct fsverity_digest_hdr kd;
		size_t total;
		__u16 dsize;

		if (copy_from_user(&kd, (void __user *)arg, SG_VERITY_HDR_LEN))
			return -EFAULT;

		dsize = min_t(__u16, kd.digest_size, SG_VERITY_DIGEST_MAX);
		total = SG_VERITY_HDR_LEN + dsize;

		if (copy_from_user(&kd, (void __user *)arg, total))
			return -EFAULT;

		kd.digest_algorithm = 1;	/* FS_VERITY_HASH_ALG_SHA256 */
		kd.digest_size = dsize;
		memset(kd.digest, 0, dsize);

		if (copy_to_user((void __user *)arg, &kd, total))
			return -EFAULT;

		sg_forensic_log(current->pid, "fsverity", "get_verity_forged", 0);
	} else {
		sg_forensic_log(current->pid, "fsverity", "ioctl_forged_success",
				(int)cmd);
	}

	return rc;
}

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