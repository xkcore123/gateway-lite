#!/system/bin/sh
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/qingdu-mobile" 0 0 0700
for script in service.sh action.sh uninstall.sh termux.sh; do
    set_perm "$MODPATH/$script" 0 0 0700
done
umask 077
mkdir -p /data/adb/qingdu-mobile
chmod 0700 /data/adb/qingdu-mobile
if [ ! -f /data/adb/qingdu-mobile/mobile.conf ]; then
    ui_print '请将 mobile.conf.example 按当前 DDNS 修改，保存到 /data/adb/qingdu-mobile/mobile.conf 后点「操作」。'
fi
