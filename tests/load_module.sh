#!/bin/bash
# Load/unload script for Singularity kernel module

set -euo pipefail

KO_FILE="${1:-../singularity.ko}"
ACTION="${2:-load}"

if [[ ! -f "$KO_FILE" ]]; then
    echo "Usage: $0 <path/to/singularity.ko> [load|unload|reload]"
    exit 1
fi

DEV_NODE="/dev/singularity"

load_module() {
    echo "Loading Singularity module..."
    insmod "$KO_FILE"
    if [[ $? -ne 0 ]]; then
        echo "Failed to load module"
        dmesg -T | tail -20
        exit 1
    fi

    echo "Waiting for device node..."
    for i in {1..10}; do
        if [[ -c "$DEV_NODE" ]]; then
            break
        fi
        sleep 0.5
    done

    if [[ ! -c "$DEV_NODE" ]]; then
        echo "Device node not created"
        exit 1
    fi

    echo "Setting permissions on $DEV_NODE..."
    chmod 600 "$DEV_NODE"

    echo "Module loaded successfully"
    dmesg -T | grep -i singularity | tail -10
}

unload_module() {
    echo "Unloading Singularity module..."
    rmmod singularity
    if [[ $? -ne 0 ]]; then
        echo "Failed to unload module"
        dmesg -T | tail -20
        exit 1
    fi

    echo "Module unloaded successfully"
}

case "$ACTION" in
    load)
        load_module
        ;;
    unload)
        unload_module
        ;;
    reload)
        unload_module 2>/dev/null || true
        sleep 1
        load_module
        ;;
    *)
        echo "Unknown action: $ACTION"
        echo "Usage: $0 <path/to/singularity.ko> [load|unload|reload]"
        exit 1
        ;;
esac