#!/bin/bash
# Build script for Singularity - builds kernel module and userspace tools

set -euo pipefail

KDIR="${KDIR:-/lib/modules/$(uname -r)/build}"
ARCH="${ARCH:-arm64}"
CC="${CC:-clang}"
CROSS="${CROSS:-aarch64-linux-android-}"

echo "=== Singularity Build System ==="
echo "KDIR: $KDIR"
echo "ARCH: $ARCH"
echo "CC: $CC"
echo "CROSS: $CROSS"
echo

# Build kernel module
echo "Building kernel module..."
make -C "$(dirname "$0")" KDIR="$KDIR" ARCH="$ARCH" CC="$CC" CROSS_COMPILE="$CROSS" clean
make -C "$(dirname "$0")" KDIR="$KDIR" ARCH="$ARCH" CC="$CC" CROSS_COMPILE="$CROSS" -j$(nproc)

if [[ ! -f singularity.ko ]]; then
    echo "ERROR: Module build failed"
    exit 1
fi

echo "Module built: singularity.ko"
ls -lh singularity.ko

# Build userspace tools
echo
echo "Building userspace tools..."
make -C userspace clean
make -C userspace

echo "Userspace tool: userspace/singularity_ctl"
ls -lh userspace/singularity_ctl

# Build tests
echo
echo "Building tests..."
make -C tests clean
make -C tests

echo "Test library: tests/libtest_singularity.so"
echo "Test binary: tests/test_integration"
ls -lh tests/libtest_singularity.so tests/test_integration

# Verify symbols
echo
echo "Verifying symbols..."
./tests/test_symbols.sh singularity.ko

echo
echo "=== Build Complete ==="
echo
echo "To load the module:"
echo "  sudo insmod singularity.ko"
echo "  sudo chmod 600 /dev/singularity"
echo
echo "To test injection:"
echo "  ./tests/integration_test.sh singularity.ko tests/libtest_singularity.so tests/test_integration"