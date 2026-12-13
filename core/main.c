// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/uaccess.h>
#include <linux/capability.h>
#include <linux/string.h>
#include <linux/errno.h>
#include "singularity_core.h"

#define SG_DEV_NAME   "singularity"
#define SG_CLASS_NAME "singularity"

static dev_t g_dev_num;
static struct cdev g_cdev;
static struct class *g_class;
static struct device *g_device;

static int validate_path_buf(const char *path, size_t max_len)
{
	size_t len = strnlen(path, max_len);

	if (len == 0 || len >= max_len)
		return -EINVAL;
	return 0;
}

static long sg_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	switch (cmd) {
	case SINGULARITY_INJECT: {
		struct hk_inject_req req;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (req.pid <= 0 ||
		    validate_path_buf(req.so_path, sizeof(req.so_path)) < 0)
			return -EINVAL;
		req.flags &= HK_FLAG_ALL;
		return sg_orchestrator_inject((pid_t)req.pid, req.so_path,
					      req.flags);
	}
	case SINGULARITY_EXIT: {
		struct hk_exit_req req;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (req.pid <= 0 ||
		    validate_path_buf(req.so_path, sizeof(req.so_path)) < 0)
			return -EINVAL;
		return sg_orchestrator_exit_entry((pid_t)req.pid, req.so_path);
	}
	case SINGULARITY_FORENSIC_DUMP: {
		struct sg_forensic_dump_req req;
		int ret;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		ret = sg_forensic_dump(&req);
		if (ret == 0 && copy_to_user((void __user *)arg, &req, sizeof(req)))
			return -EFAULT;
		return ret;
	}
	default:
		return -EINVAL;
	}
}

static int sg_open(struct inode *inode, struct file *file)
{
	return 0;
}

static int sg_release(struct inode *inode, struct file *file)
{
	return 0;
}

static const struct file_operations sg_fops = {
	.owner          = THIS_MODULE,
	.open           = sg_open,
	.release        = sg_release,
	.unlocked_ioctl = sg_ioctl,
	.compat_ioctl   = sg_ioctl,
};

static char *sg_devnode(sg_devnode_dev_t *dev, umode_t *mode)
{
	if (mode)
		*mode = 0600;
	return NULL;
}

static int sg_cdev_create(void)
{
	int ret;

	ret = alloc_chrdev_region(&g_dev_num, 0, 1, SG_DEV_NAME);
	if (ret < 0)
		return ret;

	cdev_init(&g_cdev, &sg_fops);
	g_cdev.owner = THIS_MODULE;
	ret = cdev_add(&g_cdev, g_dev_num, 1);
	if (ret < 0)
		goto err_unreg;

	g_class = sg_class_create(SG_CLASS_NAME);
	if (IS_ERR(g_class)) {
		ret = PTR_ERR(g_class);
		g_class = NULL;
		goto err_cdev;
	}
	g_class->devnode = sg_devnode;

	g_device = device_create(g_class, NULL, g_dev_num, NULL, SG_DEV_NAME);
	if (IS_ERR(g_device)) {
		ret = PTR_ERR(g_device);
		g_device = NULL;
		goto err_class;
	}
	return 0;

err_class:
	class_destroy(g_class);
	g_class = NULL;
err_cdev:
	cdev_del(&g_cdev);
err_unreg:
	unregister_chrdev_region(g_dev_num, 1);
	return ret;
}

static void sg_cdev_destroy(void)
{
	if (g_device) {
		device_destroy(g_class, g_dev_num);
		g_device = NULL;
	}
	if (g_class) {
		class_destroy(g_class);
		g_class = NULL;
	}
	cdev_del(&g_cdev);
	unregister_chrdev_region(g_dev_num, 1);
}

static int __init singularity_init(void)
{
	int ret;

	ret = sg_orchestrator_init();
	if (ret < 0)
		return ret;

	ret = sg_debugfs_init();
	if (ret < 0)
		pr_warn(SG_LOG_TAG ": debugfs unavailable (%d), continuing\n",
			ret);

	ret = sg_cdev_create();
	if (ret < 0) {
		sg_debugfs_exit();
		sg_orchestrator_exit();
		return ret;
	}

	pr_info(SG_LOG_TAG ": loaded (kernel=%d.%d.%d)\n",
		(LINUX_VERSION_CODE >> 16) & 0xff,
		(LINUX_VERSION_CODE >> 8) & 0xff,
		LINUX_VERSION_CODE & 0xff);
	return 0;
}

static void __exit singularity_exit(void)
{
	sg_cdev_destroy();
	sg_debugfs_exit();
	sg_orchestrator_exit();
	pr_info(SG_LOG_TAG ": unloaded\n");
}

module_init(singularity_init);
module_exit(singularity_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Singularity");
MODULE_DESCRIPTION("Singularity layered kernel platform");
