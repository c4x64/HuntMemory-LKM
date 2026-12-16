// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/debugfs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include "singularity_core.h"

static struct dentry *sg_debugfs_root;
static struct dentry *sg_debugfs_entries;
static struct dentry *sg_debugfs_hooks;
static struct dentry *sg_debugfs_forensic;
static struct dentry *sg_debugfs_config;
static struct dentry *sg_debugfs_surfaces;

static int entries_show(struct seq_file *m, void *v)
{
	sg_entry_show(m);
	return 0;
}

static int hooks_show(struct seq_file *m, void *v)
{
	sg_hook_show(m);
	return 0;
}

static int forensic_show(struct seq_file *m, void *v)
{
	sg_forensic_show(m);
	return 0;
}

static int surfaces_show(struct seq_file *m, void *v)
{
	sg_proc_single_show(m);
	return 0;
}

static int config_show(struct seq_file *m, void *v)
{
	seq_printf(m, "SG_MAX_ENTRIES: %d\n", SG_MAX_ENTRIES);
	seq_printf(m, "SG_MAX_HOOKS: %d\n", SG_MAX_HOOKS);
	seq_printf(m, "SG_MAX_SURFACES: %d\n", SG_MAX_SURFACES);
	seq_printf(m, "SG_FORENSIC_MAX: %d\n", SG_FORENSIC_MAX);
	seq_printf(m, "Current entries: %d\n", sg_entry_count());
	seq_printf(m, "Current hooks: %d\n", sg_hook_count());
	seq_printf(m, "Registered filters: %u\n", sg_proc_single_registered());
	seq_printf(m, "Flags covered: %u\n", sg_proc_single_flags());
	seq_printf(m, "Watchdog running: %s\n",
		   sg_watchdog_is_running() ? "YES" : "NO");
	return 0;
}

#define SG_DEBUGFS_FILE(name, fn)					 \
	static int name##_open(struct inode *inode, struct file *file)	 \
	{								 \
		return single_open(file, fn, inode->i_private);		 \
	}								 \
	static const struct file_operations name##_fops = {		 \
		.owner = THIS_MODULE,					 \
		.open = name##_open,					 \
		.read = seq_read,					 \
		.llseek = seq_lseek,					 \
		.release = single_release,				 \
	}

SG_DEBUGFS_FILE(entries, entries_show);
SG_DEBUGFS_FILE(hooks, hooks_show);
SG_DEBUGFS_FILE(forensic, forensic_show);
SG_DEBUGFS_FILE(config, config_show);
SG_DEBUGFS_FILE(surfaces, surfaces_show);

int sg_debugfs_init(void)
{
	sg_debugfs_root = debugfs_create_dir("singularity", NULL);
	if (IS_ERR_OR_NULL(sg_debugfs_root)) {
		sg_debugfs_root = NULL;
		return -ENODEV;
	}

	sg_debugfs_entries = debugfs_create_file("entries", 0400,
						 sg_debugfs_root, NULL,
						 &entries_fops);
	sg_debugfs_hooks = debugfs_create_file("hooks", 0400, sg_debugfs_root,
					       NULL, &hooks_fops);
	sg_debugfs_forensic = debugfs_create_file("forensic", 0400,
						  sg_debugfs_root, NULL,
						  &forensic_fops);
	sg_debugfs_config = debugfs_create_file("config", 0400, sg_debugfs_root,
						NULL, &config_fops);
	sg_debugfs_surfaces = debugfs_create_file("surfaces", 0400,
						  sg_debugfs_root, NULL,
						  &surfaces_fops);

	if (IS_ERR_OR_NULL(sg_debugfs_entries) ||
	    IS_ERR_OR_NULL(sg_debugfs_hooks) ||
	    IS_ERR_OR_NULL(sg_debugfs_forensic) ||
	    IS_ERR_OR_NULL(sg_debugfs_config) ||
	    IS_ERR_OR_NULL(sg_debugfs_surfaces)) {
		debugfs_remove_recursive(sg_debugfs_root);
		sg_debugfs_root = NULL;
		return -ENOMEM;
	}

	return 0;
}

void sg_debugfs_exit(void)
{
	if (sg_debugfs_root)
		debugfs_remove_recursive(sg_debugfs_root);
	sg_debugfs_root = NULL;
}
