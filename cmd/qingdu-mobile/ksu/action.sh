#!/system/bin/sh
set -eu
cd "$(dirname "$0")"
state=/data/adb/qingdu-mobile
umask 077
if [ ! -s "$state/mobile.conf" ]; then
    echo "请先填写 $state/mobile.conf"
    exit 1
fi
if [ -e disable ] || [ -e remove ]; then
    echo '模块已停用或待卸载'
    exit 1
fi
running() {
    pid=$(cat "$state/pid" 2>/dev/null) || return 1
    case "$pid" in ''|*[!0-9]*) return 1 ;; esac
    [ "$(readlink "/proc/$pid/exe")" = "$PWD/qingdu-mobile" ]
}
exec 0<>"$state/action.lock"
flock -n 0 || { echo '轻渡正在应用配置，请稍后再试'; exit 1; }
rm -f "$state/reload.status"
if running; then
    if ! tr '\0' '\n' < "/proc/$pid/cmdline" | grep -qx -- '-status-file'; then
        echo '运行中的旧版需要先重启模块，再应用配置'
        exit 1
    fi
    kill -HUP "$pid"
else
    nohup sh ./service.sh </dev/null >/dev/null 2>&1 &
fi
tries=0
while [ ! -s "$state/reload.status" ] && [ "$tries" -lt 50 ]; do
    sleep 0.1
    tries=$((tries+1))
done
if [ ! -s "$state/reload.status" ]; then
    echo '等待轻渡应答超时，请检查服务日志'
    exit 1
fi
result=$(cat "$state/reload.status")
echo "$result"
case "$result" in *失败*) exit 1 ;; esac
running || { echo '轻渡进程已退出'; exit 1; }
tail -n 40 "$state/service.log" | grep -E '新连接使用( |指定)|TCP 拨号失败|无可用端点' | tail -n 2
exec ./qingdu-mobile -config "$state/mobile.conf" -physical -check 2>&1
