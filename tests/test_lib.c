// SPDX-License-Identifier: GPL-2.0
// Test shared library for Singularity injection testing

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>

static volatile int g_running = 1;

void sig_handler(int sig)
{
	(void)sig;
	g_running = 0;
}

__attribute__((constructor)) void lib_init(void)
{
	printf("[test_lib] Library loaded in PID %d\n", getpid());
	signal(SIGTERM, sig_handler);
	signal(SIGINT, sig_handler);
}

__attribute__((destructor)) void lib_fini(void)
{
	printf("[test_lib] Library unloaded from PID %d\n", getpid());
}

void *worker_thread(void *arg)
{
	(void)arg;
	while (g_running) {
		sleep(1);
	}
	return NULL;
}

void start_background_worker(void)
{
	pthread_t tid;
	pthread_create(&tid, NULL, worker_thread, NULL);
	pthread_detach(tid);
}

int test_function(int a, int b)
{
	return a + b;
}

const char *get_version(void)
{
	return "Singularity Test Library v1.0";
}