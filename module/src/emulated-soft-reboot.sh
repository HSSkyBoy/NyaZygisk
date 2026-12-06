#!/system/bin/sh
MODDIR=${0%/*}
if [ -x "$MODDIR/bin/zygiskd64" ]; then
  exec "$MODDIR/bin/zygiskd64" stage soft-reboot "$@"
elif [ -x "$MODDIR/bin/zygiskd32" ]; then
  exec "$MODDIR/bin/zygiskd32" stage soft-reboot "$@"
fi
exit 0
