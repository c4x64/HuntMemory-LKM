// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/ioctl.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <uapi/asm/unistd.h>
#include "singularity_core.h"

struct sg_binder_write_read {
	__u64 write_size;
	__u64 write_consumed;
	__u64 write_buffer;
	__u64 read_size;
	__u64 read_consumed;
	__u64 read_buffer;
};

/*
 * Derive the command from the structure the kernel actually copies.  The
 * previous value, 0xC0186201, encodes a 24-byte argument: that is the 32-bit
 * layout.  On arm64 binder_write_read is 48 bytes and the ioctl is
 * 0xC0306201, so the old constant never matched a single native call.
 */
#define BINDER_WRITE_READ \
	_IOWR('b', 1, struct sg_binder_write_read)

#define SG_BWR_MAX	4096

#define IFACE_KEYMASTER         "android.hardware.keymaster.IKeymasterDevice"
#define IFACE_KEYMINT           "android.hardware.security.keymint.IKeyMintDevice"
#define IFACE_GATEKEEPER        "android.hardware.gatekeeper.IGatekeeper"

static sg_syscall_fn_t orig_ioctl;

static bool is_attestation_interface(const char *data, size_t len)
{
	return (strnstr(data, IFACE_KEYMASTER, len) ||
		strnstr(data, IFACE_KEYMINT, len) ||
		strnstr(data, IFACE_GATEKEEPER, len));
}

/*
 * Overwrite one token in place.  The replacement is only written when the
 * remaining space can hold it whole; the old code clamped the memset but let
 * each strncpy() write its full literal length, so a match near the end of the
 * buffer ran off the allocation.
 */
static void replace_token(char *base, size_t len, const char *needle,
			  const char *replacement)
{
	size_t rlen = strlen(replacement);
	char *p = strnstr(base, needle, len);

	if (!p)
		return;

	if ((size_t)(p - base) + rlen > len)
		return;

	memcpy(p, replacement, rlen);
}

static void forge_attestation_response(char *data, size_t len)
{
	replace_token(data, len, "attestation", "attestation_ok");
	replace_token(data, len, "verifiedBoot", "verifiedBoot:green");
	replace_token(data, len, "deviceLocked", "deviceLocked:true");
}

/*
 * Read a user parcel, forge it if it belongs to an attestation interface and
 * write it back.  Returns 0 when the buffer was rewritten, 1 when nothing
 * matched, and a negative errno when the user copy failed.
 */
static int forge_user_parcel(__u64 user_ptr, __u64 size, const char *tag)
{
	char *kbuf;
	size_t copy_len;
	int ret;

	if (!user_ptr || !size)
		return 1;

	copy_len = min_t(__u64, size, SG_BWR_MAX);
	kbuf = kmalloc(copy_len, GFP_KERNEL);
	if (!kbuf)
		return 1;

	if (copy_from_user(kbuf, (void __user *)user_ptr, copy_len)) {
		kfree(kbuf);
		return -EFAULT;
	}

	if (!is_attestation_interface(kbuf, copy_len)) {
		kfree(kbuf);
		return 1;
	}

	forge_attestation_response(kbuf, copy_len);

	ret = copy_to_user((void __user *)user_ptr, kbuf, copy_len) ?
	      -EFAULT : 0;
	kfree(kbuf);

	if (ret == 0)
		sg_forensic_log(current->pid, "hwbinder", tag, 0);

	return ret;
}

static bool fd_is_hwbinder(int fd)
{
	struct file *file = fget(fd);
	bool match = false;

	if (!file)
		return false;

	if (file->f_path.dentry && file->f_path.dentry->d_name.name)
		match = strncmp(file->f_path.dentry->d_name.name,
				"hwbinder", 8) == 0;

	fput(file);
	return match;
}

static asmlinkage long hooked_ioctl(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	int fd = (int)a0;
	unsigned int cmd = (unsigned int)a1;
	unsigned long arg = a2;
	struct sg_binder_write_read bwr;
	long rc;

	if (!orig_ioctl)
		return -ENOSYS;

	if (cmd != BINDER_WRITE_READ || !sg_forensic_is_ac_pid(current->tgid))
		return orig_ioctl(a0, a1, a2, a3, a4, a5);

	if (!fd_is_hwbinder(fd))
		return orig_ioctl(a0, a1, a2, a3, a4, a5);

	if (copy_from_user(&bwr, (void __user *)arg, sizeof(bwr)))
		return orig_ioctl(a0, a1, a2, a3, a4, a5);

	/*
	 * write_buffer is the transmit parcel.  It is the caller's own memory
	 * and the driver reads it during the ioctl, so rewriting it before the
	 * call is the only order that survives.
	 */
	forge_user_parcel(bwr.write_buffer, bwr.write_size, "forged_tx");

	rc = orig_ioctl(a0, a1, a2, a3, a4, a5);
	if (rc < 0)
		return rc;

	/*
	 * read_buffer is filled by the driver during the ioctl.  Forging it
	 * before the call wrote into memory the kernel had not populated yet
	 * and the result was immediately overwritten.  Re-read the argument
	 * block because read_consumed is an output field.
	 */
	if (bwr.read_size && bwr.read_buffer &&
	    !copy_from_user(&bwr, (void __user *)arg, sizeof(bwr)))
		forge_user_parcel(bwr.read_buffer, bwr.read_consumed,
				  "forged_rx");

	return rc;
}

int l2_hwbinder_init(void)
{
	if (g_syms.sys_call_table) {
#ifdef __NR_ioctl
		sg_install_hook("l2_hwbinder", SG_HOOK_SYSCALL,
				(void *)(long)__NR_ioctl, hooked_ioctl,
				(void **)&orig_ioctl);
#endif
	}
	return 0;
}

void l2_hwbinder_exit(void)
{
	sg_uninstall_hook("l2_hwbinder");
}
