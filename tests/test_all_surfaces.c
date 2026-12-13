// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include <dlfcn.h>

void test_proc_surface(const char *path, const char *description)
{
	char buf[4096];
	int fd = open(path, O_RDONLY);
	if (fd < 0) {
		printf("  %s (%s): %s (errno=%d)\n", description, path, strerror(errno), errno);
		return;
	}

	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);

	if (n > 0) {
		buf[n] = '\0';
		// Check for suspicious content
		if (strstr(buf, "singularity") || strstr(buf, "magisk") || 
		    strstr(buf, "kernelsu") || strstr(buf, "apatch") ||
		    strstr(buf, "zygisk") || strstr(buf, "su")) {
			printf("  %s (%s): FOUND SUSPICIOUS CONTENT!\n", description, path);
		} else {
			printf("  %s (%s): OK (%zd bytes)\n", description, path, n);
		}
	} else {
		printf("  %s (%s): EMPTY or ERROR\n", description, path);
	}
}

void test_all_proc_surfaces(pid_t pid)
{
	char path[256];

	printf("=== Testing /proc/%d surfaces ===\n", pid);

	// Basic surfaces
	snprintf(path, sizeof(path), "/proc/%d/maps", pid);
	test_proc_surface(path, "maps");

	snprintf(path, sizeof(path), "/proc/%d/smaps", pid);
	test_proc_surface(path, "smaps");

	snprintf(path, sizeof(path), "/proc/%d/smaps_rollup", pid);
	test_proc_surface(path, "smaps_rollup");

	snprintf(path, sizeof(path), "/proc/%d/mem", pid);
	test_proc_surface(path, "mem");

	snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
	test_proc_surface(path, "cmdline");

	snprintf(path, sizeof(path), "/proc/%d/environ", pid);
	test_proc_surface(path, "environ");

	snprintf(path, sizeof(path), "/proc/%d/stat", pid);
	test_proc_surface(path, "stat");

	snprintf(path, sizeof(path), "/proc/%d/status", pid);
	test_proc_surface(path, "status");

	snprintf(path, sizeof(path), "/proc/%d/statm", pid);
	test_proc_surface(path, "statm");

	snprintf(path, sizeof(path), "/proc/%d/auxv", pid);
	test_proc_surface(path, "auxv");

	snprintf(path, sizeof(path), "/proc/%d/pagemap", pid);
	test_proc_surface(path, "pagemap");

	snprintf(path, sizeof(path), "/proc/%d/wchan", pid);
	test_proc_surface(path, "wchan");

	snprintf(path, sizeof(path), "/proc/%d/oom_score", pid);
	test_proc_surface(path, "oom_score");

	snprintf(path, sizeof(path), "/proc/%d/oom_score_adj", pid);
	test_proc_surface(path, "oom_score_adj");

	snprintf(path, sizeof(path), "/proc/%d/limits", pid);
	test_proc_surface(path, "limits");

	snprintf(path, sizeof(path), "/proc/%d/io", pid);
	test_proc_surface(path, "io");

	snprintf(path, sizeof(path), "/proc/%d/cgroup", pid);
	test_proc_surface(path, "cgroup");

	snprintf(path, sizeof(path), "/proc/%d/ns", pid);
	test_proc_surface(path, "ns (directory)");

	snprintf(path, sizeof(path), "/proc/%d/fd", pid);
	test_proc_surface(path, "fd (directory)");

	snprintf(path, sizeof(path), "/proc/%d/fdinfo", pid);
	test_proc_surface(path, "fdinfo (directory)");

	snprintf(path, sizeof(path), "/proc/%d/task", pid);
	test_proc_surface(path, "task (directory)");

	snprintf(path, sizeof(path), "/proc/%d/exe", pid);
	test_proc_surface(path, "exe (symlink)");

	// System-wide surfaces
	printf("\n=== Testing system-wide surfaces ===\n");
	test_proc_surface("/proc/version", "version");
	test_proc_surface("/proc/cpuinfo", "cpuinfo");
	test_proc_surface("/proc/modules", "modules");
	test_proc_surface("/proc/mounts", "mounts");
	test_proc_surface("/proc/kpageflags", "kpageflags");
	test_proc_surface("/proc/kpagecount", "kpagecount");
	test_proc_surface("/proc/self/ns", "self/ns");
	test_proc_surface("/proc/self/cgroup", "self/cgroup");

	// Net surfaces
	test_proc_surface("/proc/net/tcp", "net/tcp");
	test_proc_surface("/proc/net/tcp6", "net/tcp6");
	test_proc_surface("/proc/net/udp", "net/udp");
	test_proc_surface("/proc/net/udp6", "net/udp6");
}

int main(int argc, char **argv)
{
	pid_t pid = getpid();
	if (argc > 1) {
		pid = atoi(argv[1]);
	}

	printf("Testing all /proc surfaces for PID %d\n\n", pid);
	test_all_proc_surfaces(pid);

	// Test dlerror
	void *handle = dlopen("/system/lib/libc.so", RTLD_NOW);
	if (handle) {
		printf("\ndlopen test: SUCCESS\n");
		dlclose(handle);
	} else {
		printf("\ndlopen test: %s\n", dlerror());
	}

	return 0;
}