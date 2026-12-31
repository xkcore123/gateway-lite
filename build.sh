#!/bin/sh
set -eu
cd "$(dirname "$0")"
export APK="${APK:-apk}"
export ARCH="${ARCH:-aarch64_cortex-a53}"
export QINGDU_VERSION="$(awk -F '"' '/^const version = / { v=$2 } /^const revision = / { print v "-" $2 }' main.go)"
mkdir -p dist
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/usr/sbin"
for edition in lite coraza; do
    tags=netgo,osusergo
    if [ "$edition" = coraza ]; then tags="$tags,coraza"; fi
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false \
        -ldflags='-s -w -buildid=' -tags "$tags" -o "$stage/usr/sbin/qingdu" .
    sh pack/apk.sh "$stage" "dist/luci-app-qingdu-$QINGDU_VERSION-$ARCH-$edition.apk" "$edition"
done

mobile="$stage/mobile"
mkdir -p "$mobile"
# Set ANDROID_CC to an NDK aarch64-linux-android29-clang for system DNS.
mobile_cgo=0
if [ -n "${ANDROID_CC:-}" ]; then
    mobile_cgo=1
else
    echo 'Android 未指定 ANDROID_CC，手机端需显式配置 dns。' >&2
fi
CC="${ANDROID_CC:-cc}" CGO_ENABLED="$mobile_cgo" GOOS=android GOARCH=arm64 go build -tags netgo -trimpath -buildvcs=false \
    -ldflags='-s -w -buildid=' -o "$mobile/qingdu-mobile" ./cmd/qingdu-mobile
cp cmd/qingdu-mobile/termux.sh cmd/qingdu-mobile/mobile.conf.example "$mobile/"
chmod 700 "$mobile/qingdu-mobile" "$mobile/termux.sh"
tar -czf "dist/qingdu-mobile-$QINGDU_VERSION-android-arm64.tar.gz" -C "$mobile" .
if [ "$mobile_cgo" = 1 ]; then
    python3 pack/ksu.py "$mobile/qingdu-mobile" "$QINGDU_VERSION"
fi
