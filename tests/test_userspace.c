// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <errno.h>
#include <stdint.h>
#include <stdbool.h>
#include <inttypes.h>
#include <pthread.h>

#include "../singularity_api.h"

#define DEV_PATH "/dev/singularity"

static int open_dev(void)
{
	int fd = open(DEV_PATH, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "Failed to open %s: %s\n", DEV_PATH, strerror(errno));
		return -1;
	}
	return fd;
}

static int test_ioctl_inject(pid_t pid, const char *path, uint64_t flags)
{
	int fd = open_dev();
	if (fd < 0)
		return -1;

	struct hk_inject_req req = {
		.pid = pid,
		.flags = flags,
	};
	strncpy(req.so_path, path, sizeof(req.so_path) - 1);

	int ret = ioctl(fd, SINGULARITY_INJECT, &req);
	close(fd);
	return ret;
}

static int test_ioctl_exit(pid_t pid, const char *path)
{
	int fd = open_dev();
	if (fd < 0)
		return -1;

	struct hk_exit_req req = {
		.pid = pid,
	};
	strncpy(req.so_path, path, sizeof(req.so_path) - 1);

	int ret = ioctl(fd, SINGULARITY_EXIT, &req);
	close(fd);
	return ret;
}

static int test_ioctl_forensic(struct sg_forensic_record *records, uint32_t max, uint32_t *count)
{
	int fd = open_dev();
	if (fd < 0)
		return -1;

	struct sg_forensic_dump_req req = {
		.max_records = max,
		.records_ptr = (uint64_t)(uintptr_t)records,
	};

	int ret = ioctl(fd, SINGULARITY_FORENSIC_DUMP, &req);
	if (ret == 0 && count)
		*count = req.count_out;
	close(fd);
	return ret;
}

static void test_basic_api(void)
{
	printf("Testing basic API...\n");

	// Test invalid pid
	int ret = test_ioctl_inject(-1, "/fake/path.so", HK_FLAG_ALL);
	if (ret != -EINVAL && ret != -ESRCH) {
		printf("  FAIL: Expected EINVAL/ESRCH for invalid pid, got %d\n", ret);
	} else {
		printf("  PASS: Invalid pid rejected\n");
	}

	// Test invalid path
	ret = test_ioctl_inject(getpid(), "", HK_FLAG_ALL);
	if (ret != -EINVAL) {
		printf("  FAIL: Expected EINVAL for empty path, got %d\n", ret);
	} else {
		printf("  PASS: Empty path rejected\n");
	}

	// Test forensic dump with NULL
	struct sg_forensic_record *records = calloc(10, sizeof(*records));
	uint32_t count;
	ret = test_ioctl_forensic(records, 10, &count);
	if (ret == 0) {
		printf("  PASS: Forensic dump works (count=%u)\n", count);
	} else {
		printf("  FAIL: Forensic dump failed: %d\n", ret);
	}
	free(records);

	// Test exit non-existent
	ret = test_ioctl_exit(99999, "/nonexistent.so");
	if (ret == -ENOENT) {
		printf("  PASS: Exit non-existent returns ENOENT\n");
	} else {
		printf("  FAIL: Expected ENOENT, got %d\n", ret);
	}
}

static void test_permissions(void)
{
	printf("Testing permissions...\n");

	// Drop capabilities if we have them
	if (geteuid() == 0) {
		printf("  Running as root, skipping permission test\n");
		return;
	}

	// Should fail without CAP_SYS_ADMIN
	int ret = test_ioctl_inject(getpid(), "/tmp/test.so", HK_FLAG_ALL);
	if (ret == -EPERM) {
		printf("  PASS: Non-privileged access rejected\n");
	} else {
		printf("  FAIL: Expected EPERM, got %d\n", ret);
	}
}

static void *forensic_thread(void *arg)
{
	(void)arg;
	struct sg_forensic_record *records = calloc(100, sizeof(*records));
	if (!records)
		return NULL;

	for (int i = 0; i < 5; i++) {
		uint32_t count;
		int ret = test_ioctl_forensic(records, 100, &count);
		if (ret == 0 && count > 0) {
			printf("  Forensic dump %d: %u records\n", i + 1, count);
		}
		sleep(1);
	}

	free(records);
	return NULL;
}

static void test_concurrent_access(void)
{
	printf("Testing concurrent access...\n");

	pthread_t threads[3];
	for (int i = 0; i < 3; i++) {
		pthread_create(&threads[i], NULL, forensic_thread, NULL);
	}

	for (int i = 0; i < 3; i++) {
		pthread_join(threads[i], NULL);
	}

	printf("  PASS: Concurrent forensic dumps completed\n");
}

int main(void)
{
	printf("=== Singularity Userspace API Tests ===\n\n");

	test_basic_api();
	test_permissions();
	test_concurrent_access();

	printf("\n=== All tests completed ===\n");
	return 0;
}