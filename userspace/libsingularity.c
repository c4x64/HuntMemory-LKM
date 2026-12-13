// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <errno.h>
#include <stdint.h>
#include <stdbool.h>
#include <inttypes.h>
#include <pthread.h>
#include <dlfcn.h>

#include "singularity_api.h"

#define DEV_PATH "/dev/singularity"

struct sg_context {
	int fd;
	pthread_mutex_t lock;
	bool connected;
};

sg_context_t *sg_context_create(void)
{
	sg_context_t *ctx = calloc(1, sizeof(*ctx));
	if (!ctx)
		return NULL;

	ctx->fd = -1;
	pthread_mutex_init(&ctx->lock, NULL);
	return ctx;
}

void sg_context_destroy(sg_context_t *ctx)
{
	if (!ctx)
		return;

	sg_context_disconnect(ctx);
	pthread_mutex_destroy(&ctx->lock);
	free(ctx);
}

int sg_context_connect(sg_context_t *ctx)
{
	if (!ctx)
		return -EINVAL;

	pthread_mutex_lock(&ctx->lock);

	if (ctx->connected) {
		pthread_mutex_unlock(&ctx->lock);
		return 0;
	}

	ctx->fd = open(DEV_PATH, O_RDWR);
	if (ctx->fd < 0) {
		pthread_mutex_unlock(&ctx->lock);
		return -errno;
	}

	ctx->connected = true;
	pthread_mutex_unlock(&ctx->lock);
	return 0;
}

void sg_context_disconnect(sg_context_t *ctx)
{
	if (!ctx)
		return;

	pthread_mutex_lock(&ctx->lock);

	if (ctx->fd >= 0) {
		close(ctx->fd);
		ctx->fd = -1;
	}
	ctx->connected = false;

	pthread_mutex_unlock(&ctx->lock);
}

int sg_inject(sg_context_t *ctx, pid_t pid, const char *so_path, uint64_t flags)
{
	struct hk_inject_req req;

	if (!ctx || !so_path)
		return -EINVAL;

	if (sg_context_connect(ctx) < 0)
		return -ENODEV;

	memset(&req, 0, sizeof(req));
	req.pid = pid;
	req.flags = flags ? flags : HK_FLAG_ALL;
	strncpy(req.so_path, so_path, sizeof(req.so_path) - 1);

	return ioctl(ctx->fd, SINGULARITY_INJECT, &req);
}

int sg_exit(sg_context_t *ctx, pid_t pid, const char *so_path)
{
	struct hk_exit_req req;

	if (!ctx || !so_path)
		return -EINVAL;

	if (sg_context_connect(ctx) < 0)
		return -ENODEV;

	memset(&req, 0, sizeof(req));
	req.pid = pid;
	strncpy(req.so_path, so_path, sizeof(req.so_path) - 1);

	return ioctl(ctx->fd, SINGULARITY_EXIT, &req);
}

int sg_forensic_dump(sg_context_t *ctx, struct sg_forensic_record *records,
		     uint32_t max_records, uint32_t *count_out)
{
	struct sg_forensic_dump_req req;

	if (!ctx || !records || max_records == 0)
		return -EINVAL;

	if (sg_context_connect(ctx) < 0)
		return -ENODEV;

	memset(&req, 0, sizeof(req));
	req.max_records = max_records;
	req.records_ptr = (uint64_t)(uintptr_t)records;

	int ret = ioctl(ctx->fd, SINGULARITY_FORENSIC_DUMP, &req);
	if (ret == 0 && count_out)
		*count_out = req.count_out;

	return ret;
}

int sg_forensic_dump_alloc(sg_context_t *ctx,
			   struct sg_forensic_record **records_out,
			   uint32_t *count_out)
{
	struct sg_forensic_record *records;
	uint32_t count;
	int ret;

	if (!ctx || !records_out || !count_out)
		return -EINVAL;

	records = calloc(SG_FORENSIC_MAX, sizeof(*records));
	if (!records)
		return -ENOMEM;

	ret = sg_forensic_dump(ctx, records, SG_FORENSIC_MAX, &count);
	if (ret < 0) {
		free(records);
		return ret;
	}

	*records_out = records;
	*count_out = count;
	return 0;
}

void sg_forensic_free(struct sg_forensic_record *records)
{
	free(records);
}

const char *sg_strerror(int err)
{
	switch (-err) {
	case EPERM: return "Permission denied (need CAP_SYS_ADMIN)";
	case EINVAL: return "Invalid argument";
	case EFAULT: return "Bad address";
	case ENODEV: return "Device not found";
	case ENOENT: return "Injection not found";
	case EEXIST: return "Injection already exists";
	case ENOSPC: return "Maximum injections reached";
	case ESRCH: return "Process not found";
	case ENOMEM: return "Out of memory";
	default: return strerror(-err);
	}
}

int sg_inject_and_wait(sg_context_t *ctx, pid_t pid, const char *so_path,
		       uint64_t flags, uint32_t timeout_ms)
{
	int ret;

	ret = sg_inject(ctx, pid, so_path, flags);
	if (ret < 0)
		return ret;

	if (timeout_ms > 0) {
		usleep(timeout_ms * 1000);
	}

	return 0;
}

int sg_wait_for_process(pid_t pid, uint32_t timeout_ms)
{
	char path[64];
	struct stat st;
	uint32_t elapsed = 0;
	uint32_t step = 10;

	while (elapsed < timeout_ms) {
		snprintf(path, sizeof(path), "/proc/%d", pid);
		if (stat(path, &st) == 0)
			return 0;
		usleep(step * 1000);
		elapsed += step;
	}
	return -ETIMEDOUT;
}

int sg_find_pid_by_name(const char *name)
{
	FILE *fp;
	char path[64], line[256];
	int pid = -1;

	fp = popen("ps -A -o pid,comm", "r");
	if (!fp)
		return -1;

	fgets(line, sizeof(line), fp); // skip header
	while (fgets(line, sizeof(line), fp)) {
		int found_pid;
		char comm[64];
		if (sscanf(line, "%d %63s", &found_pid, comm) == 2) {
			if (strcmp(comm, name) == 0) {
				pid = found_pid;
				break;
			}
		}
	}
	pclose(fp);
	return pid;
}

struct sg_inject_async {
	sg_context_t *ctx;
	pid_t pid;
	char *so_path;
	uint64_t flags;
	int result;
	pthread_t thread;
	bool done;
};

static void *inject_async_thread(void *arg)
{
	struct sg_inject_async *async = arg;
	async->result = sg_inject(async->ctx, async->pid, async->so_path, async->flags);
	async->done = true;
	return NULL;
}

int sg_inject_async(sg_context_t *ctx, pid_t pid, const char *so_path,
		    uint64_t flags, struct sg_inject_async **async_out)
{
	struct sg_inject_async *async = calloc(1, sizeof(*async));
	if (!async)
		return -ENOMEM;

	async->ctx = ctx;
	async->pid = pid;
	async->so_path = strdup(so_path);
	async->flags = flags;
	async->done = false;

	if (!async->so_path) {
		free(async);
		return -ENOMEM;
	}

	if (pthread_create(&async->thread, NULL, inject_async_thread, async) != 0) {
		free(async->so_path);
		free(async);
		return -errno;
	}

	if (async_out)
		*async_out = async;
	return 0;
}

int sg_inject_async_wait(struct sg_inject_async *async, uint32_t timeout_ms)
{
	if (!async)
		return -EINVAL;

	if (timeout_ms == 0) {
		pthread_join(async->thread, NULL);
		return async->result;
	}

	uint32_t elapsed = 0;
	while (!async->done && elapsed < timeout_ms) {
		usleep(1000);
		elapsed++;
	}

	if (!async->done)
		return -ETIMEDOUT;

	pthread_join(async->thread, NULL);
	return async->result;
}

void sg_inject_async_free(struct sg_inject_async *async)
{
	if (!async)
		return;

	if (!async->done) {
		pthread_cancel(async->thread);
		pthread_join(async->thread, NULL);
	}

	free(async->so_path);
	free(async);
}