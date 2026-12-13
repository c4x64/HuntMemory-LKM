obj-m += singularity.o

singularity-y := \
	core/main.o \
	core/orchestrator.o \
	core/entry_registry.o \
	core/symbol_resolver.o \
	core/hook_engine.o \
	core/wp_bypass.o \
	core/watchdog.o \
	core/forensic.o \
	core/debugfs.o \
	core/module_params.o \
	core/antitamper.o \
	core/proc_hide.o \
	core/proc_single.o \
	core/proc_dir.o \
	core/seq_util.o \
	layer1_cpu/cpu_arch.o \
	layer1_cpu/cpu_timing.o \
	layer1_cpu/cpu_cache.o \
	layer1_cpu/cpu_features.o \
	layer2_attestation/trustzone_smc.o \
	layer2_attestation/hwbinder.o \
	layer2_attestation/keystore.o \
	layer2_attestation/play_integrity.o \
	layer2_attestation/safetynet.o \
	layer2_attestation/strongbox.o \
	layer2_attestation/identity_credential.o \
	layer2_attestation/keymaster.o \
	layer2_attestation/gatekeeper.o \
	layer2_attestation/weave.o \
	layer2_attestation/biometric.o \
	layer2_attestation/avb.o \
	layer2_attestation/rot.o \
	layer2_attestation/dice.o \
	layer3_kernel/kaudit.o \
	layer3_kernel/dmesg.o \
	layer3_kernel/kmod.o \
	layer3_kernel/integrity.o \
	layer3_kernel/selinux.o \
	layer3_kernel/sysctl.o \
	layer3_kernel/cpuinfo_filter.o \
	layer3_kernel/version_filter.o \
	layer3_kernel/utsname_filter.o \
	layer3_kernel/kallsyms_filter.o \
	layer3_kernel/ptrace_filter.o \
	layer4_root/su_paths.o \
	layer4_root/mounts.o \
	layer4_root/data_adb.o \
	layer4_root/uid_spoof.o \
	layer4_root/build_props.o \
	layer4_root/root_procs.o \
	layer4_root/fstab_filter.o \
	layer4_root/exe_filter.o \
	layer4_root/property_filter.o \
	layer4_root/package_filter.o \
	layer5_injection/linker_trace.o \
	layer5_injection/dlopen_hide.o \
	layer5_injection/ptrace_inject.o \
	layer5_injection/zygisk_hide.o \
	layer5_injection/antidebug.o \
	layer5_injection/fd_hide.o \
	layer5_injection/mmap_hide.o \
	layer5_injection/socket_hide.o \
	layer5_injection/injection_main.o \
	layer6_so/maps_filter.o \
	layer6_so/mem_filter.o \
	layer6_so/vmreadv_filter.o \
	layer6_so/getdents_filter.o \
	layer6_so/fd_filter.o \
	layer6_so/pagemap_filter.o \
	layer6_so/mincore_filter.o \
	layer6_so/auxv_filter.o \
	layer6_so/net_filter.o \
	layer6_so/statm_filter.o \
	layer6_so/cgroup_filter.o \
	layer6_so/ns_filter.o \
	layer6_so/environ_filter.o \
	layer6_so/cmdline_filter.o \
	layer6_so/stat_filter.o \
	layer6_so/wchan_filter.o \
	layer6_so/oom_filter.o \
	layer6_so/limits_filter.o \
	layer6_so/io_filter.o \
	layer6_so/fdinfo_filter.o \
	layer6_so/kpageflags_filter.o \
	layer6_so/kpagecount_filter.o \
	layer6_so/mountinfo_filter.o \
	layer6_so/mounts_filter.o \
	layer6_so/cwd_filter.o \
	layer6_so/root_filter.o \
	layer6_so/sessionid_filter.o \
	layer6_so/loginuid_filter.o \
	layer6_so/comm_filter.o \
	layer6_so/coredump_filter.o \
	layer6_so/oom_adj_filter.o \
	layer6_so/personality_filter.o \
	layer6_so/attr_filter.o \
	layer6_so/task_filter.o \
	layer6_so/syscall_filter.o \
	layer6_so/timerslack_filter.o \
	layer6_so/sched_filter.o \
	layer6_so/cpuset_filter.o

ccflags-y += -I$(src) -I$(src)/core -I$(src)/compat

# The resolver finds verified v6.6 symbols via kallsyms.  Several targets are
# `static` and are only visible with CONFIG_KALLSYMS_ALL=y, e.g. proc_pid_maps_op,
# proc_pid_smaps_op, proc_pid_numa_maps_op, proc_task_operations, proc_ns_dir_operations,
# proc_pid_link_inode_operations, kmsg_proc_ops, kpageflags_proc_ops, kpagecount_proc_ops,
# sel_enforce_ops, sel_checkreqprot_ops, mounts_op, tcp4_seq_ops, task_lookup_fd_rcu.
# `sys_call_table` is the only hard requirement; missing symbols disable that vector.

KDIR  ?= /path/to/android/kernel
ARCH  ?= arm64
CC    ?= clang
CROSS ?= aarch64-linux-android-

all:
	$(MAKE) -C $(KDIR) M=$(PWD) \
		ARCH=$(ARCH) \
		CROSS_COMPILE=$(CROSS) \
		CC=$(CC) \
		modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
