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
  if command -v magisk >/dev/null 2>&1; then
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
  if command -v magisk >/dev/null 2>&1; then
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

# Check for conflicting rival Zygisk modules and root-manager built-in Zygisk
# (strictly non-destructive; never deletes existing module or manager files).
SELF_MODID="${MODID:-$(grep_prop id "${TMPDIR}/module.prop" 2>/dev/null)}"
[ -n "$SELF_MODID" ] || SELF_MODID="zygisksu"
RIVAL_PENDING_REMOVE=false

is_rival_zygisk_module() {
  _dir="$1"
  _id="$2"
  case "$_id" in
    rezygisk|yukizygisk|onyxzygisk|zygisknextsu|krizygisk)
      return 0
      ;;
  esac
  for _f in \
    "$_dir"/bin/zygiskd* \
    "$_dir"/bin/zygisk-ptrace* \
    "$_dir"/bin/kzd[0-9]* \
    "$_dir"/bin/kzmon[0-9]* \
    "$_dir"/lib*/libzygisk.so
  do
    if [ -f "$_f" ]; then
      return 0
    fi
  done
  return 1
}

for _mod_dir in /data/adb/modules/*; do
  [ -d "$_mod_dir" ] || continue
  _base=$(basename "$_mod_dir")
  if [ "$_base" = "$MODID" ] || [ "$_base" = "$SELF_MODID" ]; then
    continue
  fi
  is_rival_zygisk_module "$_mod_dir" "$_base" || continue
  _rival_name=$(grep_prop name "$_mod_dir/module.prop" 2>/dev/null)
  [ -n "$_rival_name" ] || _rival_name="$_base"
  if [ -f "$_mod_dir/remove" ] && [ ! -d "/data/adb/modules_update/$_base" ]; then
    RIVAL_PENDING_REMOVE=true
    ui_print "! Warning: Conflicting Zygisk module '$_rival_name' ($_base) is pending removal"
    ui_print "! A reboot is required before NyaZygisk can take effect"
  elif [ -f "$_mod_dir/disable" ]; then
    ui_print "! Warning: Disabled conflicting Zygisk module detected: $_rival_name ($_base)"
    ui_print "! Do not enable both Zygisk implementations at the same time"
  else
    ui_print "*********************************************************"
    ui_print "! Conflicting Zygisk module detected: $_rival_name ($_base)"
    ui_print "! Please disable or uninstall it before installing NyaZygisk"
    abort    "*********************************************************"
  fi
done

for _mod_dir in /data/adb/modules_update/*; do
  [ -d "$_mod_dir" ] || continue
  _base=$(basename "$_mod_dir")
  if [ "$_base" = "$MODID" ] || [ "$_base" = "$SELF_MODID" ]; then
    continue
  fi
  is_rival_zygisk_module "$_mod_dir" "$_base" || continue
  _rival_name=$(grep_prop name "$_mod_dir/module.prop" 2>/dev/null)
  [ -n "$_rival_name" ] || _rival_name="$_base"
  if [ -f "$_mod_dir/remove" ]; then
    RIVAL_PENDING_REMOVE=true
    ui_print "! Warning: Conflicting Zygisk module '$_rival_name' ($_base) is pending removal"
  elif [ -f "$_mod_dir/disable" ] || [ -f "/data/adb/modules/$_base/disable" ]; then
    if [ ! -f "/data/adb/modules/$_base/disable" ]; then
      ui_print "! Warning: Disabled conflicting Zygisk module staged: $_rival_name ($_base)"
    fi
  else
    ui_print "*********************************************************"
    ui_print "! Conflicting Zygisk module staged for install: $_rival_name ($_base)"
    ui_print "! Please remove it before installing NyaZygisk"
    abort    "*********************************************************"
  fi
done

if [ "$KSU" ]; then
  if [ -f /data/adb/ksu/.builtin_zygisk ]; then
    _ksud_bin=""
    if command -v ksud >/dev/null 2>&1; then
      _ksud_bin=$(command -v ksud)
    elif [ -x /data/adb/ksu/bin/ksud ]; then
      _ksud_bin="/data/adb/ksu/bin/ksud"
    fi
    _sukisu_confirmed=false
    if [ -n "$_ksud_bin" ]; then
      _ksud_info=$("$_ksud_bin" -V 2>/dev/null; "$_ksud_bin" --help 2>/dev/null)
      case "$_ksud_info" in
        *[Ss][Uu][Kk][Ii][Ss][Uu]*|*builtin_zygisk*|*builtin-zygisk*)
          _sukisu_confirmed=true
          ;;
      esac
    fi
    if [ "$_sukisu_confirmed" = true ]; then
      ui_print "*********************************************************"
      ui_print "! SukiSU Ultra built-in Zygisk is enabled!"
      ui_print "! Please disable built-in Zygisk in SukiSU Ultra before installing NyaZygisk"
      abort    "*********************************************************"
    else
      ui_print "! Warning: /data/adb/ksu/.builtin_zygisk exists"
      ui_print "! If built-in Zygisk is enabled, please disable it before rebooting"
    fi
  fi
  if [ -e /data/adb/ksu/yukizygisk ] || [ -e /data/adb/ksu/lib/yukizygisk ]; then
    ui_print "! Warning: YukiSU built-in Zygisk files detected under /data/adb/ksu"
    ui_print "! If YukiSU built-in Zygisk is enabled, please disable it to avoid conflicts"
  fi
elif [ "$APATCH" ]; then
  if [ -f /data/adb/ap/zygisk.json ] && tr -d ' \t\r\n' < /data/adb/ap/zygisk.json 2>/dev/null | grep -q '"enabled":true'; then
    ui_print "*********************************************************"
    ui_print "! FolkPatch built-in Zygisk is enabled!"
    ui_print "! Please disable built-in Zygisk in FolkPatch before installing NyaZygisk"
    abort    "*********************************************************"
  fi
elif [ "$MAGISK_VER_CODE" ]; then
  if command -v magisk >/dev/null 2>&1; then
    _magisk_zygisk=$(magisk --sqlite "SELECT value FROM settings WHERE key='zygisk';" 2>/dev/null | tr -d ' \t\r\n')
    case "$_magisk_zygisk" in
      value=1|1)
        ui_print "! Warning: Magisk built-in Zygisk is currently enabled"
        ui_print "! Please disable Zygisk in Magisk settings before rebooting, or NyaZygisk will stand down"
        ;;
    esac
  fi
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
unzip -o "$ZIPFILE" "webroot/*" -x "*.sha256" -d "$MODPATH" >&2 || abort "! Failed to extract WebUI (ZIP corrupted)"
[ -f "$MODPATH/webroot/index.html" ] || abort "! Extracted WebUI is incomplete"
mv "$TMPDIR/sepolicy.rule" "$MODPATH"

WORK_DIR="@WORK_DIRECTORY@"

mkdir -p "$WORK_DIR"
chmod 0710 "$WORK_DIR"
chown 0:1000 "$WORK_DIR"
chcon u:object_r:system_file:s0 "$WORK_DIR" 2>/dev/null || true

if [ -f "$WORK_DIR/config.prop" ]; then
  chmod 0600 "$WORK_DIR/config.prop"
  chcon u:object_r:system_file:s0 "$WORK_DIR/config.prop" 2>/dev/null || true
  chown 0:0 "$WORK_DIR/config.prop"
fi

if [ ! -f "$WORK_DIR/spoof.prop" ] && [ -f "$MODPATH/spoof.prop" ]; then
  cp -af "$MODPATH/spoof.prop" "$WORK_DIR/spoof.prop"
fi

if [ -f "$WORK_DIR/spoof.prop" ]; then
  chmod 0600 "$WORK_DIR/spoof.prop"
  chcon u:object_r:system_file:s0 "$WORK_DIR/spoof.prop" 2>/dev/null || true
  chown 0:0 "$WORK_DIR/spoof.prop"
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
LIB_CTX="u:object_r:system_lib_file:s0"
[ "$API" -lt 29 ] 2>/dev/null && LIB_CTX="u:object_r:system_file:s0"
set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
set_perm_recursive "$MODPATH/lib" 0 0 0755 0644 "$LIB_CTX"
set_perm_recursive "$MODPATH/lib64" 0 0 0755 0644 "$LIB_CTX"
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
# NyaZygisk session is running, no rival is pending removal, and no system.prop needs a
# boot stage. Any in-place upgrade or persistent-root install requires a reboot so a fresh
# zygote maps the new libzygisk.so cleanly alongside the new monitor and daemon.
if [ "$KSU" ] && [ "$KSU_LATE_LOAD" = "1" ] && [ ! -d "/data/adb/modules/$MODID" ] && [ ! -f "$MODPATH/system.prop" ] && [ "$RIVAL_PENDING_REMOVE" != "true" ]; then
  ui_print "- Temp-root fresh install: applying without a reboot"
  export MODULE_HOT_INSTALL_REQUEST=true
  export MODULE_HOT_RUN_SCRIPT=hotinstall.sh
fi
