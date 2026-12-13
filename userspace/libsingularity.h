// SPDX-License-Identifier: GPL-2.0
#ifndef _LIBSINGULARITY_H
#define _LIBSINGULARITY_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include "singularity_api.h"

typedef struct sg_context sg_context_t;
typedef struct sg_inject_async sg_inject_async_t;

sg_context_t *sg_context_create(void);
void sg_context_destroy(sg_context_t *ctx);

int sg_context_connect(sg_context_t *ctx);
void sg_context_disconnect(sg_context_t *ctx);

int sg_inject(sg_context_t *ctx, pid_t pid, const char *so_path, uint64_t flags);
int sg_exit(sg_context_t *ctx, pid_t pid, const char *so_path);

int sg_forensic_dump(sg_context_t *ctx, struct sg_forensic_record *records,
		     uint32_t max_records, uint32_t *count_out);

int sg_forensic_dump_alloc(sg_context_t *ctx,
			   struct sg_forensic_record **records_out,
			   uint32_t *count_out);

void sg_forensic_free(struct sg_forensic_record *records);

const char *sg_strerror(int err);

int sg_inject_and_wait(sg_context_t *ctx, pid_t pid, const char *so_path,
		       uint64_t flags, uint32_t timeout_ms);

int sg_wait_for_process(pid_t pid, uint32_t timeout_ms);

int sg_find_pid_by_name(const char *name);

int sg_inject_async(sg_context_t *ctx, pid_t pid, const char *so_path,
		    uint64_t flags, struct sg_inject_async **async_out);

int sg_inject_async_wait(struct sg_inject_async *async, uint32_t timeout_ms);

void sg_inject_async_free(struct sg_inject_async *async);

#ifdef __cplusplus
}
#endif

#endif /* _LIBSINGULARITY_H */