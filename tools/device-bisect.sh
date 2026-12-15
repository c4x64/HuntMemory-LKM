#!/usr/bin/env bash
# Load the module one layer at a time and check that the device still works.
#
#   tools/device-bisect.sh [path/to/singularity.ko]
#
# Each step loads with every layer disabled except the ones accumulated so far,
# runs a liveness probe that exercises root, proc, exec, mmap and socket, then
# unloads.  The first step whose probe fails identifies the culprit layer.
# A failure normally leaves su unusable, so the script reboots the device and
# waits for it to come back before continuing (--no-reboot to skip).
set -uo pipefail

ADB=${ADB:-adb}
KO=${1:-dist/singularity.ko}
REBOOT=1
[ "${2:-}" = "--no-reboot" ] && REBOOT=0
TMP=/data/local/tmp/singularity.ko

die() { echo "FAIL: $*" >&2; exit 1; }

[ -f "$KO" ] || die "no module at $KO"
"$ADB" devices | grep -qE 'device$' || die "no adb device"

wait_boot() {
	"$ADB" wait-for-device >/dev/null 2>&1
	for _ in $(seq 1 120); do
		[ "$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && return 0
		sleep 3
	done
	return 1
}

# Everything that must survive a load.  Any failure here is a broken device.
liveness() {
	"$ADB" shell '
		set -u
		su -c id >/dev/null 2>&1 || exit 10
		[ "$(su -c "id -u" 2>/dev/null)" = "0" ] || exit 11
		cat /proc/uptime >/dev/null 2>&1 || exit 12
		[ "$(id -u)" = "2000" ] || exit 13
		ls -A /proc/self/fd >/dev/null 2>&1 || exit 14
		cat /proc/self/status >/dev/null 2>&1 || exit 15
		cat /proc/self/maps >/dev/null 2>&1 || exit 16
		su -c "cat /proc/singularity/status" >/dev/null 2>&1 || exit 17
		exit 0
	' >/dev/null 2>&1
}

flags_for() {
	local keep=$1 out=""
	for l in 1 2 3 4 5 6; do
		[ "$l" = "$keep" ] || out="$out disable_l${l}=1"
	done
	echo "$out"
}

"$ADB" push "$KO" "$TMP" >/dev/null || die "push"

for keep in 0 1 2 3 4 5 6; do
	if [ "$keep" = 0 ]; then
		FLAGS="disable_l1=1 disable_l2=1 disable_l3=1 disable_l4=1 disable_l5=1 disable_l6=1"
		LABEL="baseline (all layers off)"
	else
		FLAGS=$(flags_for "$keep")
		LABEL="layer $keep only"
	fi

	echo "== $LABEL =="
	"$ADB" shell "su -c 'dmesg -C'" >/dev/null 2>&1
	"$ADB" shell "su -c 'insmod $TMP allow_unload=1 $FLAGS'" >/dev/null 2>&1
	RC=$?
	if [ $RC -ne 0 ]; then
		echo "   insmod failed (rc=$RC)"
		"$ADB" shell 'su -c "dmesg | tail -30"' 2>/dev/null
		continue
	fi

	sleep 1
	if liveness; then
		echo "   ok"
		"$ADB" shell "su -c 'rmmod singularity'" >/dev/null 2>&1
		sleep 1
	else
		CODE=$?
		echo "   BROKEN (probe exit $CODE)"
		"$ADB" shell 'su -c "dmesg | tail -40"' 2>/dev/null | tail -40
		"$ADB" exec-out 'cat /sys/fs/pstore/console-ramoops' 2>/dev/null | tail -40
		[ "$REBOOT" = 1 ] || die "$LABEL broke the device"
		echo "   rebooting to recover"
		"$ADB" reboot >/dev/null 2>&1
		wait_boot || die "device did not come back"
		echo "   back"
	fi
done

echo "DONE"
