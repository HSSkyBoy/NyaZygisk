#!/system/bin/sh
MODDIR=${0%/*}
if [ -x "$MODDIR/bin/zygiskd64" ]; then
  exec "$MODDIR/bin/zygiskd64" stage hotinstall "$@"
elif [ -x "$MODDIR/bin/zygiskd32" ]; then
  exec "$MODDIR/bin/zygiskd32" stage hotinstall "$@"
fi
exit 0
