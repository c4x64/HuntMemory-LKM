// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <dlfcn.h>
#include <pthread.h>

#include "../userspace/libsingularity.h"

#define TEST_LIB_PATH "./libtest_singularity.so"

static void test_context_lifecycle(void)
{
	printf("Testing context lifecycle...\n");

	sg_context_t *ctx = sg_context_create();
	if (!ctx) {
		printf("  FAIL: Failed to create context\n");
		return;
	}
	printf("  ✓ Context created\n");

	sg_context_destroy(ctx);
	printf("  ✓ Context destroyed\n");
}

static void test_connect_disconnect(void)
{
	printf("Testing connect/disconnect...\n");

	sg_context_t *ctx = sg_context_create();
	if (!ctx) {
		printf("  FAIL: Failed to create context\n");
		return;
	}

	int ret = sg_context_connect(ctx);
	if (ret == -ENODEV) {
		printf("  ⚠ Device not available (module not loaded)\n");
	} else if (ret == 0) {
		printf("  ✓ Connected to device\n");
		sg_context_disconnect(ctx);
		printf("  ✓ Disconnected\n");
	} else {
		printf("  FAIL: Connect returned %d (%s)\n", ret, sg_strerror(ret));
	}

	sg_context_destroy(ctx);
}

static void test_inject_exit_flow(void)
{
	printf("Testing inject/exit flow...\n");

	// Start a test process
	pid_t pid = fork();
	if (pid == 0) {
		// Child - run test integration binary
		execl("./test_integration", "test_integration", NULL);
		_exit(1);
	}

	sleep(1);

	sg_context_t *ctx = sg_context_create();
	if (!ctx) {
		printf("  FAIL: Failed to create context\n");
		kill(pid, SIGTERM);
		waitpid(pid, NULL, 0);
		return;
	}

	int ret = sg_context_connect(ctx);
	if (ret < 0) {
		printf("  ⚠ Device not available, skipping injection test\n");
		sg_context_destroy(ctx);
		kill(pid, SIGTERM);
		waitpid(pid, NULL, 0);
		return;
	}

	// Test injection
	ret = sg_inject(ctx, pid, TEST_LIB_PATH, HK_FLAG_ALL);
	if (ret == 0) {
		printf("  ✓ Injection successful\n");

		// Wait a bit
		sleep(1);

		// Test exit
		ret = sg_exit(ctx, pid, TEST_LIB_PATH);
		if (ret == 0) {
			printf("  ✓ Exit successful\n");
		} else {
			printf("  FAIL: Exit failed: %s\n", sg_strerror(ret));
		}
	} else {
		printf("  FAIL: Injection failed: %s\n", sg_strerror(ret));
	}

	sg_context_disconnect(ctx);
	sg_context_destroy(ctx);

	kill(pid, SIGTERM);
	waitpid(pid, NULL, 0);
}

static void test_async_injection(void)
{
	printf("Testing async injection...\n");

	pid_t pid = fork();
	if (pid == 0) {
		execl("./test_integration", "test_integration", NULL);
		_exit(1);
	}

	sleep(1);

	sg_context_t *ctx = sg_context_create();
	if (!ctx) {
		kill(pid, SIGTERM);
		waitpid(pid, NULL, 0);
		return;
	}

	int ret = sg_context_connect(ctx);
	if (ret < 0) {
		printf("  ⚠ Device not available, skipping async test\n");
		sg_context_destroy(ctx);
		kill(pid, SIGTERM);
		waitpid(pid, NULL, 0);
		return;
	}

	sg_inject_async_t *async;
	ret = sg_inject_async(ctx, pid, TEST_LIB_PATH, HK_FLAG_ALL, &async);
	if (ret == 0) {
		printf("  ✓ Async injection started\n");

		ret = sg_inject_async_wait(async, 5000);
		if (ret == 0) {
			printf("  ✓ Async injection completed\n");
		} else {
			printf("  FAIL: Async wait failed: %s\n", sg_strerror(ret));
		}

		sg_inject_async_free(async);

		// Clean up
		sg_exit(ctx, pid, TEST_LIB_PATH);
	} else {
		printf("  FAIL: Async injection failed: %s\n", sg_strerror(ret));
	}

	sg_context_disconnect(ctx);
	sg_context_destroy(ctx);

	kill(pid, SIGTERM);
	waitpid(pid, NULL, 0);
}

static void test_forensic_dump(void)
{
	printf("Testing forensic dump...\n");

	sg_context_t *ctx = sg_context_create();
	if (!ctx)
		return;

	int ret = sg_context_connect(ctx);
	if (ret < 0) {
		printf("  ⚠ Device not available, skipping forensic test\n");
		sg_context_destroy(ctx);
		return;
	}

	struct sg_forensic_record *records;
	uint32_t count;

	ret = sg_forensic_dump_alloc(ctx, &records, &count);
	if (ret == 0) {
		printf("  ✓ Forensic dump: %u records\n", count);
		for (uint32_t i = 0; i < count && i < 10; i++) {
			printf("    [%llu] pid=%d surface=%s detail=%s\n",
			       records[i].timestamp_ns, records[i].pid,
			       records[i].surface, records[i].detail);
		}
		sg_forensic_free(records);
	} else {
		printf("  FAIL: Forensic dump failed: %s\n", sg_strerror(ret));
	}

	sg_context_disconnect(ctx);
	sg_context_destroy(ctx);
}

static void test_find_pid(void)
{
	printf("Testing find PID by name...\n");

	pid_t pid = sg_find_pid_by_name("systemd");
	if (pid > 0) {
		printf("  ✓ Found systemd at PID %d\n", pid);
	} else {
		// Try current process name
		char path[64];
		char comm[64];
		sprintf(path, "/proc/%d/comm", getpid());
		FILE *fp = fopen(path, "r");
		if (fp) {
			fgets(comm, sizeof(comm), fp);
			comm[strcspn(comm, "\n")] = 0;
			fclose(fp);

			pid = sg_find_pid_by_name(comm);
			if (pid == getpid()) {
				printf("  ✓ Found self (%s) at PID %d\n", comm, pid);
			} else {
				printf("  ⚠ PID lookup returned %d (expected %d)\n", pid, getpid());
			}
		}
	}
}

static void test_wait_for_process(void)
{
	printf("Testing wait for process...\n");

	pid_t pid = fork();
	if (pid == 0) {
		sleep(2);
		_exit(0);
	}

	int ret = sg_wait_for_process(pid, 5000);
	if (ret == 0) {
		printf("  ✓ Process found within timeout\n");
	} else {
		printf("  FAIL: Process not found: %s\n", sg_strerror(ret));
	}

	waitpid(pid, NULL, 0);
}

static void test_strerror(void)
{
	printf("Testing error strings...\n");

	const char *tests[] = {
		sg_strerror(-EPERM),
		sg_strerror(-EINVAL),
		sg_strerror(-ENOENT),
		sg_strerror(-ENOSPC),
		sg_strerror(-9999),
	};

	for (size_t i = 0; i < sizeof(tests)/sizeof(tests[0]); i++) {
		if (tests[i] && strlen(tests[i]) > 0) {
			printf("  ✓ Error %zu: %s\n", i, tests[i]);
		} else {
			printf("  FAIL: Error %zu returned empty string\n", i);
		}
	}
}

int main(void)
{
	printf("=== libsingularity Test Suite ===\n\n");

	test_strerror();
	test_context_lifecycle();
	test_connect_disconnect();
	test_find_pid();
	test_wait_for_process();
	test_forensic_dump();
	test_inject_exit_flow();
	test_async_injection();

	printf("\n=== Test Suite Complete ===\n");
	return 0;
}