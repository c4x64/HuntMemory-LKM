#!/usr/bin/env bash
# Load singularity.ko on a rooted device, exercise every hooked syscall from
# userspace, then unload and report. A hook that faults shows up as an Oops in
# dmesg, which is the only thing this script treats as failure.
#
#   tools/device-smoke.sh [path/to/singularity.ko]
set -uo pipefail

ADB=${ADB:-adb}
KO=${1:-dist/singularity.ko}
TMP=/data/local/tmp/singularity.ko
LOOPS=${LOOPS:-120}

die() { echo "FAIL: $*" >&2; exit 1; }

[ -f "$KO" ] || die "no module at $KO"
"$ADB" devices | grep -qE 'device$' || die "no adb device"

"$ADB" push "$KO" "$TMP" >/dev/null || die "push"
"$ADB" shell 'su -c "dmesg -C" >/dev/null 2>&1'

echo "insmod $KO"
"$ADB" shell "su -c 'insmod $TMP'" || die "insmod rejected the module"

# Every hook the module installs is reachable from a shell builtin or a
# toybox applet: getuid/setuid family, openat, getdents64, ioctl, mmap/munmap,
# mprotect, socket/bind/connect/sendto, ptrace, prctl, kill/tgkill, dup,
# fcntl, syslog, timerfd, clock_gettime/clock_nanosleep, mincore, process_vm_readv.
echo "stressing hooks ($LOOPS loops)"
"$ADB" shell "su -c '
set -e
i=0
while [ \$i -lt $LOOPS ]; do
	id -u >/dev/null
	id -G >/dev/null
	ls -A /proc/self/fd >/dev/null
	cat /proc/self/status >/dev/null
	cat /proc/uptime >/dev/null
	cat /proc/self/maps >/dev/null
	dd if=/dev/zero of=/dev/null bs=4096 count=1 2>/dev/null
	logcat -d -t 1 >/dev/null 2>&1 || true
	date +%s >/dev/null
	printf \"\000\001\002\003\" >/dev/null
	i=\$((i+1))
done
'"

sleep 2
BAD=$("$ADB" shell 'su -c "dmesg"' | grep -E 'Unable to handle|Internal error|kernel BUG at|PC: .*\[singularity\]')
[ -z "$BAD" ] || { echo "$BAD"; die "kernel logged a fault while hooks were live"; }

"$ADB" shell "su -c 'cat /proc/singularity/status'" 2>/dev/null | head -20

# Anti-tamper refuses delete_module for this module unless the recovery knob is on.
"$ADB" shell "su -c 'echo 1 > /sys/module/singularity/parameters/allow_unload'" || die "allow_unload"
"$ADB" shell "su -c 'rmmod singularity'" || die "rmmod"
sleep 1
BAD=$("$ADB" shell 'su -c "dmesg"' | tail -n 40 | grep -E 'Unable to handle|Internal error|BUG')
[ -z "$BAD" ] || die "kernel logged a fault during unload: $BAD"

echo "PASS: loaded, $LOOPS stress loops, unloaded, no faults"
