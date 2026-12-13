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
#include <dirent.h>

#include "../singularity_api.h"

#define DEV_PATH "/dev/singularity"
#define PROC_CTRL_PATH "/proc/singularity/control"
#define PROC_STATUS_PATH "/proc/singularity/status"
#define PROC_INJECTIONS_PATH "/proc/singularity/injections"
#define PROC_FORENSIC_PATH "/proc/singularity/forensic"

static int open_dev(void)
{
	int fd = open(DEV_PATH, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "Failed to open %s: %s (need CAP_SYS_ADMIN?)\n",
			DEV_PATH, strerror(errno));
		return -1;
	}
	return fd;
}

int sg_inject(pid_t pid, const char *so_path, uint64_t flags)
{
	int fd = open_dev();
	if (fd < 0)
		return -1;

	struct hk_inject_req req = {
		.pid = pid,
		.flags = flags ? flags : HK_FLAG_ALL,
	};
	strncpy(req.so_path, so_path, sizeof(req.so_path) - 1);

	int ret = ioctl(fd, SINGULARITY_INJECT, &req);
	if (ret < 0)
		fprintf(stderr, "SINGULARITY_INJECT failed: %s\n", strerror(errno));

	close(fd);
	return ret;
}

int sg_exit(pid_t pid, const char *so_path)
{
	int fd = open_dev();
	if (fd < 0)
		return -1;

	struct hk_exit_req req = {
		.pid = pid,
	};
	strncpy(req.so_path, so_path, sizeof(req.so_path) - 1);

	int ret = ioctl(fd, SINGULARITY_EXIT, &req);
	if (ret < 0)
		fprintf(stderr, "SINGULARITY_EXIT failed: %s\n", strerror(errno));

	close(fd);
	return ret;
}

int sg_forensic_dump(struct sg_forensic_record *records, uint32_t max_records, uint32_t *count_out)
{
	int fd = open_dev();
	if (fd < 0)
		return -1;

	struct sg_forensic_dump_req req = {
		.max_records = max_records,
		.records_ptr = (uint64_t)(uintptr_t)records,
	};

	int ret = ioctl(fd, SINGULARITY_FORENSIC_DUMP, &req);
	if (ret < 0)
		fprintf(stderr, "SINGULARITY_FORENSIC_DUMP failed: %s\n", strerror(errno));
	else if (count_out)
		*count_out = req.count_out;

	close(fd);
	return ret;
}

void print_forensic_record(const struct sg_forensic_record *rec)
{
	char ts_buf[32];
	time_t sec = rec->timestamp_ns / 1000000000;
	strftime(ts_buf, sizeof(ts_buf), "%H:%M:%S", localtime(&sec));

	printf("[%s.%09lu] pid=%-6d comm=%-16s surface=%-20s detail=%-32s result=%d\n",
		ts_buf, rec->timestamp_ns % 1000000000,
		rec->pid, rec->comm, rec->surface, rec->detail, rec->result);
}

int sg_proc_inject(pid_t pid, const char *so_path, uint64_t flags)
{
	FILE *fp = fopen(PROC_CTRL_PATH, "w");
	if (!fp) {
		fprintf(stderr, "Failed to open %s: %s\n", PROC_CTRL_PATH, strerror(errno));
		return -1;
	}

	char cmd[512];
	snprintf(cmd, sizeof(cmd), "inject %d %s %llu\n", pid, so_path,
		 flags ? (unsigned long long)flags : HK_FLAG_ALL);

	if (fprintf(fp, "%s", cmd) < 0) {
		fclose(fp);
		return -1;
	}

	fclose(fp);
	return 0;
}

int sg_proc_exit(pid_t pid, const char *so_path)
{
	FILE *fp = fopen(PROC_CTRL_PATH, "w");
	if (!fp) {
		fprintf(stderr, "Failed to open %s: %s\n", PROC_CTRL_PATH, strerror(errno));
		return -1;
	}

	char cmd[512];
	snprintf(cmd, sizeof(cmd), "exit %d %s\n", pid, so_path);

	if (fprintf(fp, "%s", cmd) < 0) {
		fclose(fp);
		return -1;
	}

	fclose(fp);
	return 0;
}

void sg_proc_status(void)
{
	FILE *fp = fopen(PROC_STATUS_PATH, "r");
	if (!fp) {
		fprintf(stderr, "Failed to open %s: %s\n", PROC_STATUS_PATH, strerror(errno));
		return;
	}

	char line[1024];
	while (fgets(line, sizeof(line), fp)) {
		fputs(line, stdout);
	}
	fclose(fp);
}

void sg_proc_injections(void)
{
	FILE *fp = fopen(PROC_INJECTIONS_PATH, "r");
	if (!fp) {
		fprintf(stderr, "Failed to open %s: %s\n", PROC_INJECTIONS_PATH, strerror(errno));
		return;
	}

	char line[1024];
	while (fgets(line, sizeof(line), fp)) {
		fputs(line, stdout);
	}
	fclose(fp);
}

void sg_proc_forensic(void)
{
	FILE *fp = fopen(PROC_FORENSIC_PATH, "r");
	if (!fp) {
		fprintf(stderr, "Failed to open %s: %s\n", PROC_FORENSIC_PATH, strerror(errno));
		return;
	}

	char line[1024];
	while (fgets(line, sizeof(line), fp)) {
		fputs(line, stdout);
	}
	fclose(fp);
}

int sg_proc_command(const char *cmd)
{
	FILE *fp = fopen(PROC_CTRL_PATH, "w");
	if (!fp) {
		fprintf(stderr, "Failed to open %s: %s\n", PROC_CTRL_PATH, strerror(errno));
		return -1;
	}

	if (fprintf(fp, "%s\n", cmd) < 0) {
		fclose(fp);
		return -1;
	}

	fclose(fp);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "Usage:\n");
		fprintf(stderr, "  %s inject <pid> <so_path> [flags]\n", argv[0]);
		fprintf(stderr, "  %s exit <pid> <so_path>\n", argv[0]);
		fprintf(stderr, "  %s forensic\n", argv[0]);
		fprintf(stderr, "  %s status\n", argv[0]);
		fprintf(stderr, "  %s injections\n", argv[0]);
		fprintf(stderr, "  %s proc-inject <pid> <so_path> [flags]\n", argv[0]);
		fprintf(stderr, "  %s proc-exit <pid> <so_path>\n", argv[0]);
		fprintf(stderr, "  %s proc-status\n", argv[0]);
		fprintf(stderr, "  %s proc-injections\n", argv[0]);
		fprintf(stderr, "  %s proc-forensic\n", argv[0]);
		fprintf(stderr, "  %s proc-cmd <command>\n", argv[0]);
		return 1;
	}

	if (strcmp(argv[1], "inject") == 0) {
		if (argc < 4) {
			fprintf(stderr, "inject requires pid and so_path\n");
			return 1;
		}
		pid_t pid = atoi(argv[2]);
		const char *so_path = argv[3];
		uint64_t flags = argc > 4 ? strtoull(argv[4], NULL, 0) : HK_FLAG_ALL;

		printf("Injecting %s into pid %d (flags=0x%llx)\n", so_path, pid,
		       (unsigned long long)flags);
		int ret = sg_inject(pid, so_path, flags);
		if (ret == 0)
			printf("Injection registered successfully\n");
		return ret == 0 ? 0 : 1;
	}

	if (strcmp(argv[1], "exit") == 0) {
		if (argc < 4) {
			fprintf(stderr, "exit requires pid and so_path\n");
			return 1;
		}
		pid_t pid = atoi(argv[2]);
		const char *so_path = argv[3];

		printf("Removing injection of %s from pid %d\n", so_path, pid);
		int ret = sg_exit(pid, so_path);
		if (ret == 0)
			printf("Injection removed successfully\n");
		return ret == 0 ? 0 : 1;
	}

	if (strcmp(argv[1], "forensic") == 0) {
		struct sg_forensic_record *records = calloc(SG_FORENSIC_MAX, sizeof(*records));
		if (!records) {
			perror("calloc");
			return 1;
		}

		uint32_t count;
		int ret = sg_forensic_dump(records, SG_FORENSIC_MAX, &count);
		if (ret == 0) {
			printf("Dumped %u forensic records:\n", count);
			for (uint32_t i = 0; i < count; i++)
				print_forensic_record(&records[i]);
		}
		free(records);
		return ret == 0 ? 0 : 1;
	}

	if (strcmp(argv[1], "status") == 0) {
		sg_proc_status();
		return 0;
	}

	if (strcmp(argv[1], "injections") == 0) {
		sg_proc_injections();
		return 0;
	}

	if (strcmp(argv[1], "proc-inject") == 0) {
		if (argc < 4) {
			fprintf(stderr, "proc-inject requires pid and so_path\n");
			return 1;
		}
		pid_t pid = atoi(argv[2]);
		const char *so_path = argv[3];
		uint64_t flags = argc > 4 ? strtoull(argv[4], NULL, 0) : HK_FLAG_ALL;

		printf("Proc-injecting %s into pid %d (flags=0x%llx)\n", so_path, pid,
		       (unsigned long long)flags);
		int ret = sg_proc_inject(pid, so_path, flags);
		if (ret == 0)
			printf("Injection registered successfully via procfs\n");
		return ret == 0 ? 0 : 1;
	}

	if (strcmp(argv[1], "proc-exit") == 0) {
		if (argc < 4) {
			fprintf(stderr, "proc-exit requires pid and so_path\n");
			return 1;
		}
		pid_t pid = atoi(argv[2]);
		const char *so_path = argv[3];

		printf("Proc-removing injection of %s from pid %d\n", so_path, pid);
		int ret = sg_proc_exit(pid, so_path);
		if (ret == 0)
			printf("Injection removed successfully via procfs\n");
		return ret == 0 ? 0 : 1;
	}

	if (strcmp(argv[1], "proc-status") == 0) {
		sg_proc_status();
		return 0;
	}

	if (strcmp(argv[1], "proc-injections") == 0) {
		sg_proc_injections();
		return 0;
	}

	if (strcmp(argv[1], "proc-forensic") == 0) {
		sg_proc_forensic();
		return 0;
	}

	if (strcmp(argv[1], "proc-cmd") == 0) {
		if (argc < 3) {
			fprintf(stderr, "proc-cmd requires command\n");
			return 1;
		}
		char cmd[512] = {0};
		for (int i = 2; i < argc; i++) {
			strcat(cmd, argv[i]);
			if (i < argc - 1)
				strcat(cmd, " ");
		}
		printf("Sending command: %s\n", cmd);
		return sg_proc_command(cmd);
	}

	fprintf(stderr, "Unknown command: %s\n", argv[1]);
	return 1;
}