#!/system/bin/sh
case "$0" in */*) MODDIR=${0%/*} ;; *) MODDIR=. ;; esac
if [ -x "$MODDIR/bin/zygiskd64" ]; then
  exec "$MODDIR/bin/zygiskd64" stage late-load "$@"
elif [ -x "$MODDIR/bin/zygiskd32" ]; then
  exec "$MODDIR/bin/zygiskd32" stage late-load "$@"
fi
log -p e -t "zygisk-sh" "late-load: zygiskd binary not found or not executable in $MODDIR/bin"
exit 1
