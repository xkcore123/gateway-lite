#!/system/bin/sh
set -eu
cd "$(dirname "$0")"
state=/data/adb/qingdu-mobile
umask 077
[ ! -e disable ] && [ ! -e remove ] && [ -s "$state/mobile.conf" ] || exit 0
# Android mksh closes explicitly numbered private descriptors on exec.
# The forwarder doesn't read stdin, so it can hold this lock for its lifetime.
exec 0<>"$state/service.lock"
flock -n 0 || exit 0
rm -f "$state/reload.status"
echo "$$" >"$state/pid"
exec ./qingdu-mobile -config "$state/mobile.conf" -physical -status-file "$state/reload.status" >"$state/service.log" 2>&1
