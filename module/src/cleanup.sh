#!/system/bin/sh
# Remove runtime directories left by older NyaZygisk versions.
rm -rf -- /data/system/nyazygisk
rm -rf -- /data/system_de/nyazygisk

# Restore clean module.prop description when disabled or uninstalled.
MODDIR="/data/adb/modules/zygisksu"
if [ ! -d "$MODDIR" ] || [ -f "$MODDIR/disable" ]; then
  if [ -f "$MODDIR/module.prop.orig" ]; then
    cp -af "$MODDIR/module.prop.orig" "$MODDIR/module.prop" 2>/dev/null || true
  fi
  rm -f -- /data/adb/service.d/.nz_cleanup.sh
fi
