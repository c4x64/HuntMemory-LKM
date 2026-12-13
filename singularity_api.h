/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _SINGULARITY_API_H
#define _SINGULARITY_API_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#else
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#endif

#define SG_PATH_MAX       256
#define SG_FORENSIC_MAX   256
#define SG_DEV_PATH       "/dev/singularity"

/* Layer/vector bitmask flags.  The vector space is wider than 32 bits, so
 * every flag and the request field must be 64-bit.  Using 1U << 32+ is
 * undefined behaviour on a 32-bit int and silently wraps to bit 0.
 */
#define HK_FLAG_MAPS            (1ULL << 0)
#define HK_FLAG_SMAPS           (1ULL << 1)
#define HK_FLAG_MEM             (1ULL << 2)
#define HK_FLAG_VM_READV        (1ULL << 3)
#define HK_FLAG_GETDENTS        (1ULL << 4)
#define HK_FLAG_FD              (1ULL << 5)
#define HK_FLAG_PAGEMAP         (1ULL << 6)
#define HK_FLAG_MINCORE         (1ULL << 7)
#define HK_FLAG_AUXV            (1ULL << 8)
#define HK_FLAG_STATM           (1ULL << 9)
#define HK_FLAG_CGROUP          (1ULL << 10)
#define HK_FLAG_NS              (1ULL << 11)
#define HK_FLAG_ENVIRON         (1ULL << 12)
#define HK_FLAG_CMDLINE         (1ULL << 13)
#define HK_FLAG_STAT            (1ULL << 14)
#define HK_FLAG_WCHAN           (1ULL << 15)
#define HK_FLAG_OOM_SCORE       (1ULL << 16)
#define HK_FLAG_OOM_ADJ         (1ULL << 17)
#define HK_FLAG_LIMITS          (1ULL << 18)
#define HK_FLAG_IO              (1ULL << 19)
#define HK_FLAG_FSTAB           (1ULL << 20)
#define HK_FLAG_SMAPS_ROLLUP    (1ULL << 21)
#define HK_FLAG_KPAGEFLAGS      (1ULL << 22)
#define HK_FLAG_KPAGECOUNT      (1ULL << 23)
#define HK_FLAG_NUMA_MAPS       (1ULL << 24)
#define HK_FLAG_FDINFO          (1ULL << 25)
#define HK_FLAG_MOUNTINFO       (1ULL << 26)
#define HK_FLAG_MOUNTS          (1ULL << 27)
#define HK_FLAG_CWD             (1ULL << 28)
#define HK_FLAG_ROOT            (1ULL << 29)
#define HK_FLAG_SESSIONID       (1ULL << 30)
#define HK_FLAG_LOGINUID        (1ULL << 31)
#define HK_FLAG_COMM            (1ULL << 32)
#define HK_FLAG_COREDUMP_FILTER (1ULL << 33)
#define HK_FLAG_PERSONALITY     (1ULL << 34)
#define HK_FLAG_SCHED           (1ULL << 35)
#define HK_FLAG_CPUSET          (1ULL << 36)
#define HK_FLAG_ATTR            (1ULL << 37)
#define HK_FLAG_TASK            (1ULL << 38)
#define HK_FLAG_EXE             (1ULL << 39)
#define HK_FLAG_STATUS          (1ULL << 40)
#define HK_FLAG_SYSCALL         (1ULL << 41)
#define HK_FLAG_TIMERSLACK      (1ULL << 42)
#define HK_FLAG_ALL             ((1ULL << 43) - 1)

struct hk_inject_req {
	int32_t pid;
	char so_path[SG_PATH_MAX];
	uint64_t flags;
};

struct hk_exit_req {
	int32_t pid;
	char so_path[SG_PATH_MAX];
};

struct sg_forensic_record {
	uint64_t timestamp_ns;
	int32_t pid;
	char comm[16];
	char surface[32];
	char detail[64];
	int32_t result;
};

struct sg_forensic_dump_req {
	uint32_t max_records;
	uint32_t count_out;
	uint64_t records_ptr; /* userspace pointer to struct sg_forensic_record[] */
};

#define SINGULARITY_MAGIC         'S'
#define SINGULARITY_INJECT        _IOW(SINGULARITY_MAGIC, 0x01, struct hk_inject_req)
#define SINGULARITY_EXIT          _IOW(SINGULARITY_MAGIC, 0x02, struct hk_exit_req)
#define SINGULARITY_FORENSIC_DUMP _IOWR(SINGULARITY_MAGIC, 0x03, struct sg_forensic_dump_req)

#endif /* _SINGULARITY_API_H */
