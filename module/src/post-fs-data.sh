#!/system/bin/sh
MODDIR=${0%/*}
if [ -x "$MODDIR/bin/zygiskd64" ]; then
  exec "$MODDIR/bin/zygiskd64" stage post-fs-data "$@"
elif [ -x "$MODDIR/bin/zygiskd32" ]; then
  exec "$MODDIR/bin/zygiskd32" stage post-fs-data "$@"
fi
exit 0
