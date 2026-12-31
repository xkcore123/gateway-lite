#!/data/data/com.termux/files/usr/bin/sh
set -eu
cd "$(dirname "$0")"
config=${1:-mobile.conf}
if [ "$#" -gt 0 ]; then shift; fi
exec ./qingdu-mobile -config "$config" "$@"
