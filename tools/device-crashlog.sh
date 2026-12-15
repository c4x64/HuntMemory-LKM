#!/usr/bin/env bash
# Pull the previous boot's crash evidence off the device.
#
#   tools/device-crashlog.sh [outdir]
#
# Everything that can hold a kernel fault is copied to outdir (default
# /tmp/singularity-crash-<epoch>): pstore ramoops, last_kmsg, the live ring,
# and the module's own /proc/singularity/forensic ring when root is available.
# Nothing is interpreted here; the goal is to get the trace off the device
# before the next reboot overwrites it.
set -uo pipefail

ADB=${ADB:-adb}
OUT=${1:-/tmp/singularity-crash-$(date +%s)}

"$ADB" devices | grep -qE 'device$' || { echo "no adb device" >&2; exit 1; }
mkdir -p "$OUT" || exit 1

# Root is optional: a crash can leave su unusable, and pstore is world-readable.
as_root() { "$ADB" shell "su -c '$1'" 2>/dev/null; }

echo "collecting into $OUT"

# 1. pstore: the authoritative panic record when ramoops is enabled.
"$ADB" shell 'ls -l /sys/fs/pstore' >"$OUT/pstore-list.txt" 2>&1
for f in console-ramoops-0 console-ramoops dmesg-ramoops-0 dmesg-ramoops-1 \
	 console-ramoops-1 pmsg-ramoops-0; do
	"$ADB" exec-out "cat /sys/fs/pstore/$f" >"$OUT/$f.txt" 2>/dev/null
	if [ -s "$OUT/$f.txt" ]; then
		echo "  got $f ($(wc -c <"$OUT/$f.txt") bytes)"
	else
		rm -f "$OUT/$f.txt"
	fi
done

# 2. Vendor last-kmsg copies.
for p in /proc/last_kmsg /sys/fs/pstore/console-ramoops /proc/kmsg; do
	name=$(echo "$p" | tr '/' '_')
	"$ADB" exec-out "cat $p" >"$OUT/$name.txt" 2>/dev/null
	[ -s "$OUT/$name.txt" ] || rm -f "$OUT/$name.txt"
done

# 3. Live ring and module state.
"$ADB" shell 'dmesg' >"$OUT/dmesg.txt" 2>&1
"$ADB" shell 'cat /proc/uptime; getprop sys.boot_completed; getprop ro.boot.bootreason' \
	>"$OUT/state.txt" 2>&1
"$ADB" shell 'cat /proc/modules' >"$OUT/modules.txt" 2>&1
"$ADB" shell 'ls /data/local/tmp/singularity.ko /data/adb/modules 2>&1' \
	>"$OUT/artifacts.txt" 2>&1
as_root 'cat /proc/singularity/forensic' >"$OUT/forensic.txt" 2>/dev/null
as_root 'cat /proc/singularity/status' >"$OUT/status.txt" 2>/dev/null

# 4. Filter for the parts that matter.
grep -nE 'Unable to handle|Internal error|kernel BUG at|Bad mode|SError|kernel panic|Call trace|PC is at|LR is at|WnR|sec_debug_set_extra_info' \
	"$OUT"/*.txt 2>/dev/null >"$OUT/faults.txt"

echo
if [ -s "$OUT/faults.txt" ]; then
	echo "fault lines:"
	head -60 "$OUT/faults.txt"
else
	echo "no fault signature in any captured buffer"
fi
echo
echo "files: $(ls -1 "$OUT" | tr '\n' ' ')"
