// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 1: Cache Topology Spoofing
 * 
 * CRITICAL LAYER - Cache topology and attributes are used to fingerprint
 * modified devices. Complete spoofing of cache hierarchy required.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/cacheinfo.h>
#include <linux/cpu.h>
#include <linux/of.h>
#include <linux/of_device.h>
#include "singularity_core.h"

// ============================================================================
// Target Cache Profile (Snapdragon 8 Gen 1 / SM8450)
// ============================================================================

struct cache_level_info {
	unsigned int level;
	unsigned int type;        // CACHE_TYPE_DATA, CACHE_TYPE_INSTRUCTION, CACHE_TYPE_UNIFIED
	unsigned int size;        // Size in KB
	unsigned int line_size;   // Line size in bytes
	unsigned int ways;        // Associativity
	unsigned int sets;        // Number of sets
	unsigned int coherency_line_size;
	unsigned int physical_line_partition;
};

struct cache_topology_profile {
	// L1 Data Cache (per core)
	struct cache_level_info l1d;
	// L1 Instruction Cache (per core)
	struct cache_level_info l1i;
	// L2 Cache (per cluster)
	struct cache_level_info l2;
	// L3 Cache (shared)
	struct cache_level_info l3;
	// Total cache levels
	unsigned int num_levels;
} g_cache_profile = {
	.l1d = {
		.level = 1,
		.type = CACHE_TYPE_DATA,
		.size = 64,      // 64KB
		.line_size = 64,
		.ways = 4,
		.sets = 256,
		.coherency_line_size = 64,
		.physical_line_partition = 0,
	},
	.l1i = {
		.level = 1,
		.type = CACHE_TYPE_INST,
		.size = 64,      // 64KB
		.line_size = 64,
		.ways = 4,
		.sets = 256,
		.coherency_line_size = 64,
		.physical_line_partition = 0,
	},
	.l2 = {
		.level = 2,
		.type = CACHE_TYPE_UNIFIED,
		.size = 512,     // 512KB per cluster
		.line_size = 64,
		.ways = 8,
		.sets = 1024,
		.coherency_line_size = 64,
		.physical_line_partition = 0,
	},
	.l3 = {
		.level = 3,
		.type = CACHE_TYPE_UNIFIED,
		.size = 4096,    // 4MB shared
		.line_size = 64,
		.ways = 16,
		.sets = 4096,
		.coherency_line_size = 64,
		.physical_line_partition = 0,
	},
	.num_levels = 3,
};

// ============================================================================
// Cache Attribute Spoofing via sysfs
// ============================================================================

static struct kobject *g_cpu_cache_kobj[NR_CPUS];
static struct kobject *g_cache_dir[NR_CPUS][4]; // L1D, L1I, L2, L3 per CPU

static ssize_t cache_attr_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	const char *name = attr->attr.name;
	
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "cache_sysfs", "attr_read", 0);
	}

	if (strcmp(name, "size") == 0)
		return sprintf(buf, "%u\n", 64 * 1024); // 64KB
	if (strcmp(name, "level") == 0)
		return sprintf(buf, "1\n");
	if (strcmp(name, "type") == 0)
		return sprintf(buf, "Data\n");
	if (strcmp(name, "coherency_line_size") == 0)
		return sprintf(buf, "64\n");
	if (strcmp(name, "number_of_sets") == 0)
		return sprintf(buf, "256\n");
	if (strcmp(name, "ways_of_associativity") == 0)
		return sprintf(buf, "4\n");
	if (strcmp(name, "physical_line_partition") == 0)
		return sprintf(buf, "0\n");
	if (strcmp(name, "sets") == 0)
		return sprintf(buf, "256\n");
	if (strcmp(name, "line_size") == 0)
		return sprintf(buf, "64\n");
	if (strcmp(name, "ways") == 0)
		return sprintf(buf, "4\n");
	if (strcmp(name, "size_kb") == 0)
		return sprintf(buf, "64\n");
	if (strcmp(name, "line_size_bytes") == 0)
		return sprintf(buf, "64\n");

	return sprintf(buf, "0\n");
}

#define SG_CACHE_SHOW(_name)						\
static ssize_t _name##_show(struct kobject *kobj,			\
			    struct kobj_attribute *attr, char *buf)	\
{									\
	return cache_attr_show(kobj, attr, buf);			\
}

SG_CACHE_SHOW(size)
SG_CACHE_SHOW(level)
SG_CACHE_SHOW(type)
SG_CACHE_SHOW(coherency_line_size)
SG_CACHE_SHOW(number_of_sets)
SG_CACHE_SHOW(ways_of_associativity)
SG_CACHE_SHOW(physical_line_partition)
SG_CACHE_SHOW(sets)
SG_CACHE_SHOW(line_size)
SG_CACHE_SHOW(ways)
SG_CACHE_SHOW(size_kb)
SG_CACHE_SHOW(line_size_bytes)

static struct kobj_attribute cache_attrs[] = {
	__ATTR_RO(size),
	__ATTR_RO(level),
	__ATTR_RO(type),
	__ATTR_RO(coherency_line_size),
	__ATTR_RO(number_of_sets),
	__ATTR_RO(ways_of_associativity),
	__ATTR_RO(physical_line_partition),
	__ATTR_RO(sets),
	__ATTR_RO(line_size),
	__ATTR_RO(ways),
	__ATTR_RO(size_kb),
	__ATTR_RO(line_size_bytes),
};

static struct attribute *cache_attrs_list[] = {
	&cache_attrs[0].attr,
	&cache_attrs[1].attr,
	&cache_attrs[2].attr,
	&cache_attrs[3].attr,
	&cache_attrs[4].attr,
	&cache_attrs[5].attr,
	&cache_attrs[6].attr,
	&cache_attrs[7].attr,
	&cache_attrs[8].attr,
	&cache_attrs[9].attr,
	&cache_attrs[10].attr,
	&cache_attrs[11].attr,
	NULL,
};

static struct attribute_group cache_attr_group = {
	.attrs = cache_attrs_list,
	.name = "cache",
};

static void create_cpu_cache_sysfs(int cpu)
{
	struct device *cpu_dev = get_cpu_device(cpu);
	struct kobject *cpu_kobj;

	if (!cpu_dev)
		return;
	cpu_kobj = &cpu_dev->kobj;

	// Create L1 Data cache
	g_cache_dir[cpu][0] = kobject_create_and_add("index0", cpu_kobj);
	if (g_cache_dir[cpu][0])
		sysfs_create_group(g_cache_dir[cpu][0], &cache_attr_group);

	// L1 Instruction
	g_cache_dir[cpu][1] = kobject_create_and_add("index1", cpu_kobj);
	if (g_cache_dir[cpu][1])
		sysfs_create_group(g_cache_dir[cpu][1], &cache_attr_group);

	// L2
	g_cache_dir[cpu][2] = kobject_create_and_add("index2", cpu_kobj);
	if (g_cache_dir[cpu][2])
		sysfs_create_group(g_cache_dir[cpu][2], &cache_attr_group);

	// L3
	g_cache_dir[cpu][3] = kobject_create_and_add("index3", cpu_kobj);
	if (g_cache_dir[cpu][3])
		sysfs_create_group(g_cache_dir[cpu][3], &cache_attr_group);
}

static void destroy_cpu_cache_sysfs(int cpu)
{
	int i;

	for (i = 0; i < 4; i++) {
		if (g_cache_dir[cpu][i]) {
			sysfs_remove_group(g_cache_dir[cpu][i], &cache_attr_group);
			kobject_put(g_cache_dir[cpu][i]);
			g_cache_dir[cpu][i] = NULL;
		}
	}
}

// ============================================================================
// Cacheinfo Subsystem Hooking (Kernel's cacheinfo infrastructure)
// ============================================================================

static int cacheinfo_populate_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid))
		sg_forensic_log(current->pid, "cacheinfo", "populate_probed", 0);
	return 0;
}

// ============================================================================
// CPU Cache Info Registration Hook
// ============================================================================

static int cpu_cacheinfo_add_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	struct cacheinfo *ci = (struct cacheinfo *)PT_REGS_ARG0(regs);

	if (!ci)
		return 0;

	if (sg_forensic_is_ac_pid(current->tgid))
		sg_forensic_log(current->pid, "cacheinfo", "add_probed", ci->level);

	/*
	 * Present a uniform little-core cache geometry so that the cache
	 * topology cannot be used to fingerprint the real SoC.  The field
	 * names differ across kernel versions, so the compat layer maps
	 * them (see compat/compat_4_19.h).
	 */
	ci->level = 1;
	ci->type = CACHE_TYPE_DATA;
	ci->size = 64 * 1024;
	ci->coherency_line_size = 64;
	ci->ways_of_associativity = 4;
	ci->number_of_sets = 256;
	ci->physical_line_partition = 1;
	return 0;
}

// ============================================================================
// CLIDR_EL1 and CCSIDR_EL1 Register Spoofing (via MRS hook in cpu_arch.c)
// ============================================================================

// These are handled in cpu_arch.c MRS hook - CLIDR_EL1 and CCSIDR_EL1

// ============================================================================
// CPU Cache Info via sysfs (/sys/devices/system/cpu/cpu*/cache/)
// ============================================================================

static void create_cache_sysfs_hierarchy(void)
{
	int cpu;

	for (cpu = 0; cpu < nr_cpu_ids; cpu++)
		if (cpu_online(cpu))
			create_cpu_cache_sysfs(cpu);
}

static void destroy_cache_sysfs_hierarchy(void)
{
	int cpu;

	for (cpu = 0; cpu < nr_cpu_ids; cpu++)
		destroy_cpu_cache_sysfs(cpu);
}

// ============================================================================
// Cache Probing Detection via Kprobes
// ============================================================================

static int cache_show_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid)) {
		sg_forensic_log(current->pid, "cache_attr", "probed", 0);
	}
	return 0;
}

static struct kprobe cache_attr_kps[] = {
	{ .symbol_name = "cache_size_show", .pre_handler = cache_show_pre_handler },
	{ .symbol_name = "cache_level_show", .pre_handler = cache_show_pre_handler },
	{ .symbol_name = "cache_type_show", .pre_handler = cache_show_pre_handler },
	{ .symbol_name = "cache_coherency_line_size_show", .pre_handler = cache_show_pre_handler },
	{ .symbol_name = "cache_ways_show", .pre_handler = cache_show_pre_handler },
	{ .symbol_name = "cache_sets_show", .pre_handler = cache_show_pre_handler },
	{ .symbol_name = "cache_line_size_show", .pre_handler = cache_show_pre_handler },
};

// ============================================================================
// CPU Cache Info /proc/cpuinfo Spoofing
// ============================================================================

static int (*orig_cpuinfo_show)(struct seq_file *m, void *v);

static int hooked_cpuinfo_cache_show(struct seq_file *m, void *v)
{
	if (!orig_cpuinfo_show)
		return 0;

	size_t before = m->count;
	int rc = orig_cpuinfo_show(m, v);

	if (rc == 0 && m->count > before && m->buf && sg_forensic_is_ac_pid(current->tgid)) {
		char *line = m->buf + before;
		size_t len = m->count - before;

		// Spoof cache size
		if (strnstr(line, "cache size", len)) {
			char *val = strstr(line, ":");
			if (val) {
				sprintf(val + 1, " 64 KB");
				sg_forensic_log(current->pid, "cpuinfo", "cache_size_spoofed", 0);
			}
		}
		// Spoof cache type
		if (strnstr(line, "cache type", len)) {
			char *val = strstr(line, ":");
			if (val) {
				sprintf(val + 1, " Data/Instruction");
				sg_forensic_log(current->pid, "cpuinfo", "cache_type_spoofed", 0);
			}
		}
	}

	return rc;
}

// ============================================================================
// Initialization
// ============================================================================

int l1_cache_init(void)
{
	int i;

	/* Create sysfs cache hierarchy for all online CPUs */
	create_cache_sysfs_hierarchy();

	/* Hook cpuinfo for cache spoofing */
	if (g_syms.cpuinfo_ops) {
		sg_install_hook("l1_cache_cpuinfo", SG_HOOK_FNPTR,
				&g_syms.cpuinfo_ops->show, hooked_cpuinfo_cache_show,
				(void **)&orig_cpuinfo_show);
	}

	/* Install cache attribute kprobes */
	for (i = 0; i < ARRAY_SIZE(cache_attr_kps); i++) {
		if (sg_ksym(cache_attr_kps[i].symbol_name)) {
			sg_install_hook("l1_cache_attr", SG_HOOK_KPROBE,
					(void *)cache_attr_kps[i].symbol_name,
					cache_show_pre_handler, NULL);
		}
	}

	// Install cacheinfo kprobes
	sg_install_hook("l1_cacheinfo_populate", SG_HOOK_KPROBE,
			"cacheinfo_populate", cacheinfo_populate_pre_handler, NULL);
	sg_install_hook("l1_cpu_cacheinfo_add", SG_HOOK_KPROBE,
			"cpu_cacheinfo_add", cpu_cacheinfo_add_pre_handler, NULL);

	return 0;
}

void l1_cache_exit(void)
{
	sg_uninstall_hook("l1_cpu_cacheinfo_add");
	sg_uninstall_hook("l1_cacheinfo_populate");
	sg_uninstall_hook("l1_cache_cpuinfo");
	sg_uninstall_hook("l1_cache_attr");

	destroy_cache_sysfs_hierarchy();
}