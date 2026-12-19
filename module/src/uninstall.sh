#!/system/bin/sh

MODDIR=${0%/*}
export TMP_PATH="@WORK_DIRECTORY@"

[ -n "$TMP_PATH" ] && rm -rf -- "$TMP_PATH"
if [ -f "$MODDIR/cleanup.sh" ]; then
  sh "$MODDIR/cleanup.sh"
else
  rm -rf -- /data/system/nyazygisk /data/system_de/nyazygisk
fi
