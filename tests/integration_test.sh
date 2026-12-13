#!/bin/bash
# Integration test for Singularity - tests full injection flow

set -euo pipefail

KO_FILE="${1:-../singularity.ko}"
TEST_LIB="${2:-./libtest_singularity.so}"
TEST_BIN="${3:-./test_integration}"

if [[ ! -f "$KO_FILE" ]]; then
    echo "Usage: $0 <path/to/singularity.ko> [test_lib.so] [test_binary]"
    exit 1
fi

if [[ ! -f "$TEST_LIB" ]]; then
    echo "Test library not found: $TEST_LIB"
    echo "Build it first: make -C tests"
    exit 1
fi

DEV_NODE="/dev/singularity"

cleanup() {
    echo "Cleaning up..."
    pkill -f "sleep 3600" 2>/dev/null || true
    ./load_module.sh "$KO_FILE" unload 2>/dev/null || true
}

trap cleanup EXIT

echo "=== Singularity Integration Test ==="
echo

# Load module
echo "1. Loading module..."
./load_module.sh "$KO_FILE" load

# Start a target process that loads the test library
echo "2. Starting target process..."
# We'll use a simple sleep process and inject into it
sleep 3600 &
TARGET_PID=$!
echo "   Target PID: $TARGET_PID"

sleep 1

# Test injection
echo "3. Testing injection..."
INJECT_CMD="../userspace/singularity_ctl"
if [[ ! -f "$INJECT_CMD" ]]; then
    echo "   Building userspace tool..."
    make -C ../userspace
fi

$INJECT_CMD inject "$TARGET_PID" "$TEST_LIB" 0xFFFFFFFF
if [[ $? -eq 0 ]]; then
    echo "   ✓ Injection registered"
else
    echo "   ✗ Injection failed"
    exit 1
fi

sleep 1

# Check forensic log
echo "4. Checking forensic log..."
$INJECT_CMD forensic

sleep 1

# Test exit
echo "5. Testing exit..."
$INJECT_CMD exit "$TARGET_PID" "$TEST_LIB"
if [[ $? -eq 0 ]]; then
    echo "   ✓ Exit successful"
else
    echo "   ✗ Exit failed"
    exit 1
fi

sleep 1

# Check forensic log again
echo "6. Final forensic log..."
$INJECT_CMD forensic

# Kill target
kill $TARGET_PID 2>/dev/null || true
wait $TARGET_PID 2>/dev/null || true

echo
echo "=== Integration Test Passed ==="