#!/system/bin/sh
case "$0" in */*) MODDIR=${0%/*} ;; *) MODDIR=. ;; esac
if [ -x "$MODDIR/bin/zygiskd64" ]; then
  exec "$MODDIR/bin/zygiskd64" stage soft-reboot "$@"
elif [ -x "$MODDIR/bin/zygiskd32" ]; then
  exec "$MODDIR/bin/zygiskd32" stage soft-reboot "$@"
fi
log -p e -t "zygisk-sh" "soft-reboot: zygiskd binary not found or not executable in $MODDIR/bin"
exit 1
