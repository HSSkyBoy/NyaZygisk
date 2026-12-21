# shellcheck disable=SC2034
SKIPUNZIP=1

DEBUG=@DEBUG@
MIN_APATCH_VERSION=@MIN_APATCH_VERSION@
MIN_KSU_VERSION=@MIN_KSU_VERSION@
MIN_KSUD_VERSION=@MIN_KSUD_VERSION@
MAX_KSU_VERSION=@MAX_KSU_VERSION@
MIN_MAGISK_VERSION=@MIN_MAGISK_VERSION@

if [ "$BOOTMODE" ] && [ "$APATCH" ]; then
  ui_print "- Installing from APatch app"
  if ! [ "$APATCH_VER_CODE" -ge "$MIN_APATCH_VERSION" ] 2>/dev/null; then
    ui_print "*********************************************************"
    ui_print "! APatch version is too old!"
    ui_print "! Please update APatch to latest version"
    abort    "*********************************************************"
  fi
  if [ "$(which magisk)" ]; then
    ui_print "*********************************************************"
    ui_print "! Multiple root implementation is NOT supported!"
    ui_print "! Please uninstall Magisk before installing NyaZygisk"
    abort    "*********************************************************"
  fi
elif [ "$BOOTMODE" ] && [ "$KSU" ]; then
  ui_print "- Installing from KernelSU app"
  ui_print "- KernelSU version: $KSU_KERNEL_VER_CODE (kernel) + $KSU_VER_CODE (ksud)"
  if ! [ "$KSU_KERNEL_VER_CODE" -ge "$MIN_KSU_VERSION" ] 2>/dev/null; then
    ui_print "*********************************************************"
    ui_print "! KernelSU version is too old!"
    ui_print "! Please update KernelSU to latest version"
    abort    "*********************************************************"
  elif [ "$KSU_KERNEL_VER_CODE" -ge "$MAX_KSU_VERSION" ] 2>/dev/null; then
    ui_print "*********************************************************"
    ui_print "! KernelSU version too large!"
    ui_print "! Support for KernelSU (variant) could be incomplete"
    ui_print "*********************************************************"
  fi
  if ! [ "$KSU_VER_CODE" -ge "$MIN_KSUD_VERSION" ] 2>/dev/null; then
    ui_print "*********************************************************"
    ui_print "! ksud version is too old!"
    ui_print "! Please update KernelSU Manager to latest version"
    abort    "*********************************************************"
  fi
  if [ "$(which magisk)" ]; then
    ui_print "*********************************************************"
    ui_print "! Multiple root implementation is NOT supported!"
    ui_print "! Please uninstall Magisk before installing NyaZygisk"
    abort    "*********************************************************"
  fi
elif [ "$BOOTMODE" ] && [ "$MAGISK_VER_CODE" ]; then
  ui_print "- Installing from Magisk app"
  if ! [ "$MAGISK_VER_CODE" -ge "$MIN_MAGISK_VERSION" ] 2>/dev/null; then
    ui_print "*********************************************************"
    ui_print "! Magisk version is too old!"
    ui_print "! Please update Magisk to latest version"
    abort    "*********************************************************"
  fi
else
  ui_print "*********************************************************"
  ui_print "! Install from recovery is not supported"
  ui_print "! Please install from APatch, KernelSU or Magisk app"
  abort    "*********************************************************"
fi

VERSION=$(grep_prop version "${TMPDIR}/module.prop")
ui_print "- Installing NyaZygisk $VERSION"

# check android
if ! [ "$API" -ge 25 ] 2>/dev/null; then
  ui_print "! Unsupported sdk: $API"
  abort "! Minimal supported sdk is 25 (Android 7.1)"
else
  ui_print "- Device sdk: $API"
fi

# check architecture
if [ "$ARCH" != "arm" ] && [ "$ARCH" != "arm64" ] && [ "$ARCH" != "x64" ] && [ "$ARCH" != "riscv64" ]; then
  abort "! Unsupported platform: $ARCH"
else
  ui_print "- Device platform: $ARCH"
fi

ui_print "- Extracting verify.sh"
unzip -o "$ZIPFILE" 'verify.sh' -d "$TMPDIR" >&2
if [ ! -f "$TMPDIR/verify.sh" ]; then
  ui_print "*********************************************************"
  ui_print "! Unable to extract verify.sh!"
  ui_print "! This zip may be corrupted, please try downloading again"
  abort    "*********************************************************"
fi
. "$TMPDIR/verify.sh"
extract "$ZIPFILE" 'customize.sh'  "$TMPDIR/.vunzip"
extract "$ZIPFILE" 'verify.sh'     "$TMPDIR/.vunzip"
extract "$ZIPFILE" 'sepolicy.rule' "$TMPDIR"

if [ "$KSU" ]; then
  ui_print "- Checking SELinux patches"
  if ! check_sepolicy "$TMPDIR/sepolicy.rule"; then
    ui_print "*********************************************************"
    ui_print "! ksud rejected our SELinux rules!"
    ui_print "! Please report this along with your ksud version"
    abort    "*********************************************************"
  fi
fi

ui_print "- Extracting module files"
extract "$ZIPFILE" 'module.prop'               "$MODPATH"
cp -af "$MODPATH/module.prop" "$MODPATH/module.prop.orig"
extract "$ZIPFILE" 'spoof.prop'                "$MODPATH"
extract "$ZIPFILE" 'spoof-props.sh'            "$MODPATH"
extract "$ZIPFILE" 'post-fs-data.sh'           "$MODPATH"
extract "$ZIPFILE" 'late-load.sh'              "$MODPATH"
extract "$ZIPFILE" 'post-mount.sh'             "$MODPATH"
extract "$ZIPFILE" 'hotinstall.sh'            "$MODPATH"
extract "$ZIPFILE" 'service.sh'                "$MODPATH"
extract "$ZIPFILE" 'uninstall.sh'              "$MODPATH"
extract "$ZIPFILE" 'emulated-soft-reboot.sh'   "$MODPATH"
extract "$ZIPFILE" 'cleanup.sh'               "$MODPATH"
ui_print "- Extracting WebUI files"
unzip -o "$ZIPFILE" "webroot/*" -x "*.sha256" -d "$MODPATH" >&2
mv "$TMPDIR/sepolicy.rule" "$MODPATH"

WORK_DIR="@WORK_DIRECTORY@"

mkdir -p "$WORK_DIR"
chmod 0700 "$WORK_DIR"
chown root:root "$WORK_DIR"
chcon u:object_r:system_file:s0 "$WORK_DIR" 2>/dev/null || true

if [ -f "$WORK_DIR/config.prop" ]; then
  chmod 0600 "$WORK_DIR/config.prop"
  chcon u:object_r:system_file:s0 "$WORK_DIR/config.prop" 2>/dev/null || true
  chown root:root "$WORK_DIR/config.prop"
fi

if [ ! -f "$WORK_DIR/spoof.prop" ] && [ -f "$MODPATH/spoof.prop" ]; then
  cp -af "$MODPATH/spoof.prop" "$WORK_DIR/spoof.prop"
fi

if [ -f "$WORK_DIR/spoof.prop" ]; then
  chmod 0600 "$WORK_DIR/spoof.prop"
  chcon u:object_r:system_file:s0 "$WORK_DIR/spoof.prop" 2>/dev/null || true
  chown root:root "$WORK_DIR/spoof.prop"
fi

# Remove runtime directories left by older NyaZygisk versions.
if [ -f "$MODPATH/cleanup.sh" ]; then
  sh "$MODPATH/cleanup.sh"
fi

mkdir "$MODPATH/bin"
mkdir "$MODPATH/lib"
mkdir "$MODPATH/lib64"

if [ "$ARCH" = "x64" ]; then
  ui_print "- Extracting x64 libraries"
  extract "$ZIPFILE" 'bin/x86_64/zygiskd' "$MODPATH/bin" true
  mv "$MODPATH/bin/zygiskd" "$MODPATH/bin/zygiskd64"
  extract "$ZIPFILE" 'lib/x86_64/libzygisk.so' "$MODPATH/lib64" true
  extract "$ZIPFILE" 'lib/x86_64/libsys_bridge.so' "$MODPATH/lib64" true
  extract "$ZIPFILE" 'lib/x86_64/libzygisk_ptrace.so' "$MODPATH/bin" true
  mv "$MODPATH/bin/libzygisk_ptrace.so" "$MODPATH/bin/zygisk-ptrace64"
elif [ "$ARCH" = "arm" ]; then
  ui_print "- Extracting arm libraries"
  extract "$ZIPFILE" 'bin/armeabi-v7a/zygiskd' "$MODPATH/bin" true
  mv "$MODPATH/bin/zygiskd" "$MODPATH/bin/zygiskd32"
  extract "$ZIPFILE" 'lib/armeabi-v7a/libzygisk.so' "$MODPATH/lib" true
  extract "$ZIPFILE" 'lib/armeabi-v7a/libsys_bridge.so' "$MODPATH/lib" true
  extract "$ZIPFILE" 'lib/armeabi-v7a/libzygisk_ptrace.so' "$MODPATH/bin" true
  mv "$MODPATH/bin/libzygisk_ptrace.so" "$MODPATH/bin/zygisk-ptrace32"
elif [ "$ARCH" = "arm64" ]; then
  ui_print "- Extracting arm64 libraries"
  extract "$ZIPFILE" 'bin/arm64-v8a/zygiskd' "$MODPATH/bin" true
  mv "$MODPATH/bin/zygiskd" "$MODPATH/bin/zygiskd64"
  extract "$ZIPFILE" 'lib/arm64-v8a/libzygisk.so' "$MODPATH/lib64" true
  extract "$ZIPFILE" 'lib/arm64-v8a/libsys_bridge.so' "$MODPATH/lib64" true
  extract "$ZIPFILE" 'lib/arm64-v8a/libzygisk_ptrace.so' "$MODPATH/bin" true
  mv "$MODPATH/bin/libzygisk_ptrace.so" "$MODPATH/bin/zygisk-ptrace64"
elif [ "$ARCH" = "riscv64" ]; then
  ui_print "- Extracting riscv64 libraries"
  extract "$ZIPFILE" 'bin/riscv64/zygiskd' "$MODPATH/bin" true
  mv "$MODPATH/bin/zygiskd" "$MODPATH/bin/zygiskd64"
  extract "$ZIPFILE" 'lib/riscv64/libzygisk.so' "$MODPATH/lib64" true
  extract "$ZIPFILE" 'lib/riscv64/libsys_bridge.so' "$MODPATH/lib64" true
  extract "$ZIPFILE" 'lib/riscv64/libzygisk_ptrace.so' "$MODPATH/bin" true
  mv "$MODPATH/bin/libzygisk_ptrace.so" "$MODPATH/bin/zygisk-ptrace64"
fi

ui_print "- Setting permissions"
set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
set_perm_recursive "$MODPATH/lib" 0 0 0755 0644 u:object_r:system_lib_file:s0
set_perm_recursive "$MODPATH/lib64" 0 0 0755 0644 u:object_r:system_lib_file:s0
set_perm_recursive "$MODPATH/webroot" 0 0 0755 0644
set_perm "$MODPATH/spoof.prop" 0 0 0600
for sh_script in \
  spoof-props.sh \
  post-fs-data.sh \
  late-load.sh \
  post-mount.sh \
  hotinstall.sh \
  service.sh \
  uninstall.sh \
  emulated-soft-reboot.sh \
  cleanup.sh
do
  [ -f "$MODPATH/$sh_script" ] && set_perm "$MODPATH/$sh_script" 0 0 0755
done

if [ -d /data/adb/service.d ] || mkdir -p /data/adb/service.d 2>/dev/null; then
  cp -af "$MODPATH/cleanup.sh" /data/adb/service.d/.nz_cleanup.sh 2>/dev/null || true
  chmod 0755 /data/adb/service.d/.nz_cleanup.sh 2>/dev/null || true
fi

# If Huawei's Maple is enabled, system_server is created with a special way which is out of Zygisk's control
HUAWEI_MAPLE_ENABLED=$(grep_prop ro.maple.enable)
if [ "$HUAWEI_MAPLE_ENABLED" = "1" ]; then
  ui_print "- Add ro.maple.enable=0"
  echo "ro.maple.enable=0" >>"$MODPATH/system.prop"
fi

# Only hot-install on a temp-root (KSU_LATE_LOAD=1) fresh install where no previous
# NyaZygisk session is running and no system.prop needs a boot stage. Any in-place
# upgrade or persistent-root install requires a reboot so a fresh zygote maps the new
# libzygisk.so cleanly alongside the new monitor and daemon.
if [ "$KSU" ] && [ "$KSU_LATE_LOAD" = "1" ] && [ ! -d "/data/adb/modules/$MODID" ] && [ ! -f "$MODPATH/system.prop" ]; then
  ui_print "- Temp-root fresh install: applying without a reboot"
  export MODULE_HOT_INSTALL_REQUEST=true
  export MODULE_HOT_RUN_SCRIPT=hotinstall.sh
fi
