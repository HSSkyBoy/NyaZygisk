#!/system/bin/sh

case "$0" in */*) MODDIR=${0%/*} ;; *) MODDIR=. ;; esac
export TMP_PATH="@WORK_DIRECTORY@"

case "$TMP_PATH" in
  /data/*/*) rm -rf -- "$TMP_PATH" ;;
esac
rm -f -- /data/adb/service.d/.nz_cleanup.sh
if [ -f "$MODDIR/cleanup.sh" ]; then
  sh "$MODDIR/cleanup.sh"
else
  rm -rf -- /data/system/nyazygisk /data/system_de/nyazygisk
fi
