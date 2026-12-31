#!/system/bin/sh
state=/data/adb/qingdu-mobile
pid=$(cat "$state/pid" 2>/dev/null)
case "$pid" in
    ''|*[!0-9]*) ;;
    *)
        case "$(readlink "/proc/$pid/exe")" in
            /data/adb/modules/qingdu_mobile/qingdu-mobile|/data/adb/modules_update/qingdu_mobile/qingdu-mobile)
                kill "$pid" ;;
        esac ;;
esac
rm -f "$state/pid" "$state/service.lock" "$state/service.log" "$state/mobile.conf"
rm -f "$state/action.lock" "$state/reload.status" "$state/reload.status.new"
rmdir "$state" 2>/dev/null || true
