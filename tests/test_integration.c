// SPDX-License-Identifier: GPL-2.0
// Test binary for Singularity integration testing
// This program can be used as an injection target

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <dlfcn.h>
#include <pthread.h>
#include <sys/prctl.h>

static volatile int g_running = 1;

void sig_handler(int sig)
{
	(void)sig;
	g_running = 0;
}

void *monitor_maps(void *arg)
{
	(void)arg;
	FILE *fp;
	char line[1024];

	while (g_running) {
		fp = fopen("/proc/self/maps", "r");
		if (fp) {
			while (fgets(line, sizeof(line), fp)) {
				if (strstr(line, "test_singularity") ||
				    strstr(line, "libtest")) {
					printf("[monitor] Found test library in maps: %s", line);
				}
			}
			fclose(fp);
		}
		sleep(2);
	}
	return NULL;
}

void *monitor_mem(void *arg)
{
	(void)arg;
	char path[64];
	sprintf(path, "/proc/%d/mem", getpid());

	while (g_running) {
		int fd = open(path, O_RDONLY);
		if (fd >= 0) {
			close(fd);
		}
		sleep(3);
	}
	return NULL;
}

int main(int argc, char **argv)
{
	printf("=== Singularity Integration Test Target ===\n");
	printf("PID: %d\n", getpid());

	signal(SIGTERM, sig_handler);
	signal(SIGINT, sig_handler);

	// Set process name for easier identification
	prctl(PR_SET_NAME, "singularity_target", 0, 0, 0);

	// Start monitoring threads
	pthread_t maps_thread, mem_thread;
	pthread_create(&maps_thread, NULL, monitor_maps, NULL);
	pthread_create(&mem_thread, NULL, monitor_mem, NULL);
	pthread_detach(maps_thread);
	pthread_detach(mem_thread);

	// Try to dlopen the test library if provided
	if (argc > 1) {
		void *handle = dlopen(argv[1], RTLD_NOW);
		if (handle) {
			printf("dlopen(%s) succeeded\n", argv[1]);
			int (*test_fn)(int, int) = dlsym(handle, "test_function");
			if (test_fn) {
				printf("test_function(2, 3) = %d\n", test_fn(2, 3));
			}
			dlclose(handle);
		} else {
			printf("dlopen(%s) failed: %s\n", argv[1], dlerror());
		}
	}

	printf("Running... (send SIGTERM to exit)\n");
	while (g_running) {
		sleep(1);
	}

	printf("Exiting...\n");
	return 0;
}