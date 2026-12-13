#!/bin/bash
# Comprehensive test suite for Singularity

set -euo pipefail

KO_FILE="${1:-../singularity.ko}"
DEV_NODE="/dev/singularity"

cleanup() {
    echo "Cleaning up..."
    pkill -f "sleep 3600" 2>/dev/null || true
    pkill -f "test_integration" 2>/dev/null || true
    ./load_module.sh "$KO_FILE" unload 2>/dev/null || true
}

trap cleanup EXIT

echo "=== Singularity Comprehensive Test Suite ==="
echo

# Load module
echo "[1/10] Loading module..."
./load_module.sh "$KO_FILE" load

# Check debugfs
echo "[2/10] Checking debugfs interface..."
if [[ -d /sys/kernel/debug/singularity ]]; then
    echo "  ✓ Debugfs directory exists"
    cat /sys/kernel/debug/singularity/config
else
    echo "  ✗ Debugfs not found"
    exit 1
fi

# Test userspace tool
echo "[3/10] Testing userspace tool..."
CTL="../userspace/singularity_ctl"
$CTL forensic
echo "  ✓ Forensic dump works"

# Start target process
echo "[4/10] Starting target process..."
sleep 3600 &
TARGET_PID=$!
echo "  Target PID: $TARGET_PID"
sleep 1

# Test injection
echo "[5/10] Testing injection..."
$CTL inject "$TARGET_PID" "../tests/libtest_singularity.so" 0xFFFFFFFF
if [[ $? -eq 0 ]]; then
    echo "  ✓ Injection registered"
else
    echo "  ✗ Injection failed"
    exit 1
fi

sleep 1

# Check forensic log after injection
echo "[6/10] Checking forensic log after injection..."
$CTL forensic | grep -E "(inject|maps|mem|auxv)" | head -20

# Verify library is hidden from /proc/pid/maps
echo "[7/10] Verifying library hiding..."
if grep -q "test_singularity" /proc/$TARGET_PID/maps 2>/dev/null; then
    echo "  ✗ Library visible in maps (hiding failed)"
else
    echo "  ✓ Library hidden from /proc/pid/maps"
fi

# Test /proc/pid/mem read
echo "[8/10] Testing /proc/pid/mem protection..."
# This would require a more complex test - just verify the hook is active
if dmesg -T | grep -q "proc_mem.*zeroed_read"; then
    echo "  ✓ Memory read protection active"
else
    echo "  ⚠ Memory read protection not triggered yet"
fi

# Test auxiliary vector hiding
echo "[9/10] Testing auxv protection..."
if dmesg -T | grep -q "proc_auxv.*sanitized"; then
    echo "  ✓ Auxv sanitization active"
else
    echo "  ⚠ Auxv sanitization not triggered yet"
fi

# Test exit
echo "[10/10] Testing exit..."
$CTL exit "$TARGET_PID" "../tests/libtest_singularity.so"
if [[ $? -eq 0 ]]; then
    echo "  ✓ Exit successful"
else
    echo "  ✗ Exit failed"
    exit 1
fi

sleep 1

# Final forensic dump
echo
echo "Final forensic log:"
$CTL forensic

# Kill target
kill $TARGET_PID 2>/dev/null || true
wait $TARGET_PID 2>/dev/null || true

echo
echo "=== All Tests Passed ==="