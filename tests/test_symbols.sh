#!/bin/bash
# Symbol verification script for Singularity kernel module
# Run after building: ./test_symbols.sh singularity.ko

set -euo pipefail

KO_FILE="${1:-singularity.ko}"

if [[ ! -f "$KO_FILE" ]]; then
    echo "Usage: $0 <path/to/singularity.ko>"
    exit 1
fi

echo "=== Singularity Kernel Module Symbol Verification ==="
echo "Module: $KO_FILE"
echo

# Check required symbols are present
REQUIRED_SYMBOLS=(
    # Core
    "sg_symbol_resolver_init"
    "sg_ksym"
    "sg_wp_disable"
    "sg_wp_enable"
    "sg_install_hook"
    "sg_uninstall_hook"
    "sg_uninstall_all_hooks"
    "sg_hook_verify_all"
    "sg_entry_registry_init"
    "sg_entry_registry_cleanup"
    "sg_entry_add"
    "sg_entry_remove"
    "sg_entry_find_pid_any"
    "sg_entry_count"
    "sg_entry_checksum"
    "sg_basename"
    "sg_entry_refresh_va"
    "sg_forensic_init"
    "sg_forensic_exit"
    "sg_forensic_log"
    "sg_forensic_dump"
    "sg_forensic_is_ac_pid"
    "sg_watchdog_init"
    "sg_watchdog_exit"
    "sg_orchestrator_init"
    "sg_orchestrator_exit"
    "sg_orchestrator_inject"
    "sg_orchestrator_exit_entry"

    # Layer 1
    "l1_cpu_init"
    "l1_cpu_exit"
    "l1_cpu_on_inject"
    "l1_cpu_on_exit"
    "l1_timing_init"
    "l1_timing_exit"
    "l1_cache_init"
    "l1_cache_exit"
    "l1_features_init"
    "l1_features_exit"

    # Layer 2
    "l2_attestation_init"
    "l2_attestation_exit"
    "l2_attestation_on_inject"
    "l2_attestation_on_exit"
    "l2_hwbinder_init"
    "l2_hwbinder_exit"
    "l2_keystore_init"
    "l2_keystore_exit"
    "l2_play_integrity_init"
    "l2_play_integrity_exit"
    "l2_safetynet_init"
    "l2_safetynet_exit"

    # Layer 3
    "l3_kernel_init"
    "l3_kernel_exit"
    "l3_kernel_on_inject"
    "l3_kernel_on_exit"
    "l3_dmesg_init"
    "l3_dmesg_exit"
    "l3_kmod_init"
    "l3_kmod_exit"
    "l3_integrity_init"
    "l3_integrity_exit"
    "l3_selinux_init"
    "l3_selinux_exit"

    # Layer 4
    "l4_root_init"
    "l4_root_exit"
    "l4_root_on_inject"
    "l4_root_on_exit"
    "l4_mounts_init"
    "l4_mounts_exit"
    "l4_data_adb_init"
    "l4_data_adb_exit"
    "l4_uid_spoof_init"
    "l4_uid_spoof_exit"
    "l4_build_props_init"
    "l4_build_props_exit"
    "l4_root_procs_init"
    "l4_root_procs_exit"

    # Layer 5
    "l5_injection_init"
    "l5_injection_exit"
    "l5_injection_on_inject"
    "l5_injection_on_exit"
    "l5_dlopen_init"
    "l5_dlopen_exit"
    "l5_ptrace_init"
    "l5_ptrace_exit"
    "l5_zygisk_init"
    "l5_zygisk_exit"

    # Layer 6
    "l6_so_init"
    "l6_so_exit"
    "l6_so_on_inject"
    "l6_so_on_exit"
    "l6_mem_install"
    "l6_mem_uninstall"
    "l6_vmreadv_install"
    "l6_vmreadv_uninstall"
    "l6_getdents_install"
    "l6_getdents_uninstall"
    "l6_fd_install"
    "l6_fd_uninstall"
    "l6_pagemap_install"
    "l6_pagemap_uninstall"
    "l6_mincore_install"
    "l6_mincore_uninstall"
    "l6_auxv_install"
    "l6_auxv_uninstall"
)

echo "Checking required symbols..."
MISSING=0
for sym in "${REQUIRED_SYMBOLS[@]}"; do
    if nm "$KO_FILE" 2>/dev/null | grep -q " [TtWw] $sym$"; then
        echo "  ✓ $sym"
    else
        echo "  ✗ $sym (MISSING)"
        ((MISSING++))
    fi
done

echo
if [[ $MISSING -eq 0 ]]; then
    echo "All required symbols present!"
else
    echo "ERROR: $MISSING symbols missing"
    exit 1
fi

# Check module license
echo
echo "Module info:"
modinfo "$KO_FILE" | grep -E '(license|author|description|vermagic|depends)'

# Check for GPL-only symbols usage
echo
echo "Checking for GPL-only symbol dependencies..."
GPL_DEPS=$(modinfo -F depends "$KO_FILE" 2>/dev/null || echo "")
if [[ -n "$GPL_DEPS" ]]; then
    echo "Module depends on: $GPL_DEPS"
fi

echo
echo "=== Verification Complete ==="