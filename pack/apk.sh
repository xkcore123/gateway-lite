#!/bin/sh
# Run from the source directory, using a host apk-tools v3 build with mkpkg.
set -eu
stage="$1"
out="$2"
edition="${3:-}"
case "${edition:-$out}" in
    lite|*lite.apk) edition=lite ;;
    coraza|*coraza.apk) edition=coraza ;;
    *) echo 'Specify lite or coraza as the third argument' >&2; exit 1 ;;
esac
version="${QINGDU_VERSION:-$(awk -F '"' '/^const version = / { v=$2 } /^const revision = / { print v "-" $2 }' main.go)}"
mkdir -p "$stage/usr/sbin" "$stage/usr/share/qingdu" "$stage/etc/qingdu/secrets" "$stage/etc/qingdu/jobs" "$stage/etc/qingdu/lookup"
echo "$edition" > "$stage/usr/share/qingdu/edition"
cp -R files/. "$stage/"
# Place DNAT before the WAN zone can handle it with Full Cone NAT. An empty
# glob contributes no rules while the service or an address family is disabled.
nftdir="$stage/usr/share/nftables.d"
mkdir -p "$nftdir/table-pre" "$nftdir/chain-pre/dstnat" "$nftdir/chain-pre/srcnat" "$nftdir/chain-pre/qd_flow_offload"
echo 'include "/tmp/run/qingdu/fw4-*/qd_flow_offload.nft"' > "$nftdir/chain-pre/qd_flow_offload/90-qingdu.nft"
echo 'include "/tmp/run/qingdu/fw4-*/srcnat-pre.nft"' > "$nftdir/chain-pre/srcnat/90-qingdu.nft"
echo 'include "/tmp/run/qingdu/fw4-*/table.nft"' > "$nftdir/table-pre/90-qingdu.nft"
echo 'include "/tmp/run/qingdu/fw4-*/dstnat.nft"' > "$nftdir/chain-pre/dstnat/90-qingdu.nft"
for chain in forward_wan input_wan forward srcnat mangle_forward mangle_prerouting raw_prerouting; do
    mkdir -p "$nftdir/chain-post/$chain"
    printf 'include "/tmp/run/qingdu/fw4-*/%s.nft"\n' "$chain" > "$nftdir/chain-post/$chain/90-qingdu.nft"
done
find "$stage" -type d -exec chmod 755 {} +
find "$stage" -type f -exec chmod 644 {} +
chmod 755 "$stage/etc/init.d/qingdu" "$stage/usr/sbin/qingdu" pack/post-install pack/pre-deinstall
chmod 755 "$stage/usr/libexec/rpcd/qingdu.credentials"
chmod 700 "$stage/etc/qingdu" "$stage/etc/qingdu/secrets" "$stage/etc/qingdu/jobs" "$stage/etc/qingdu/lookup"
chmod 600 "$stage/etc/config/qingdu"
"$APK" mkpkg \
    --info 'name:luci-app-qingdu' --info "version:$version" \
    --info 'description:Qingdu gateway for OpenWrt' --info "arch:${ARCH:-aarch64_cortex-a53}" \
    --info 'depends:libc luci-base rpcd-mod-file firewall4 nftables ca-bundle' \
    --script post-install:pack/post-install --script pre-deinstall:pack/pre-deinstall \
    --script post-upgrade:pack/post-install \
    --files "$stage" --output "$out"
