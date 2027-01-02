#!/system/bin/sh

TMP_PATH="@WORK_DIRECTORY@"
SPOOF_FILE="$TMP_PATH/spoof.prop"
STAGE="${1:-early}"

if [ ! -f "$SPOOF_FILE" ]; then
  exit 0
fi

RESETPROP_BIN=$(command -v resetprop 2>/dev/null || true)
if [ -n "$RESETPROP_BIN" ] && [ -x "$RESETPROP_BIN" ]; then
  run_resetprop_list() { "$RESETPROP_BIN" 2>/dev/null; }
  run_resetprop_get() { "$RESETPROP_BIN" "$1" 2>/dev/null; }
  run_resetprop_n() { "$RESETPROP_BIN" -n "$1" "$2"; }
elif [ -x /data/adb/ksu/bin/resetprop ]; then
  run_resetprop_list() { /data/adb/ksu/bin/resetprop 2>/dev/null; }
  run_resetprop_get() { /data/adb/ksu/bin/resetprop "$1" 2>/dev/null; }
  run_resetprop_n() { /data/adb/ksu/bin/resetprop -n "$1" "$2"; }
elif [ -x /data/adb/ap/bin/resetprop ]; then
  run_resetprop_list() { /data/adb/ap/bin/resetprop 2>/dev/null; }
  run_resetprop_get() { /data/adb/ap/bin/resetprop "$1" 2>/dev/null; }
  run_resetprop_n() { /data/adb/ap/bin/resetprop -n "$1" "$2"; }
elif [ -x /data/adb/magisk/magisk ]; then
  run_resetprop_list() { /data/adb/magisk/magisk resetprop 2>/dev/null; }
  run_resetprop_get() { /data/adb/magisk/magisk resetprop "$1" 2>/dev/null; }
  run_resetprop_n() { /data/adb/magisk/magisk resetprop -n "$1" "$2"; }
else
  log -p w -t "zygisk-sh" "spoof-props: resetprop not found, skipping ($STAGE)"
  exit 0
fi

LOCK_DIR="$TMP_PATH/.spoof.lock"
CUR_BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)

check_lock_state() {
  if [ -n "$CUR_BOOT" ] && [ -f "$LOCK_DIR/boot_id" ] && [ "$(cat "$LOCK_DIR/boot_id" 2>/dev/null)" != "$CUR_BOOT" ]; then
    lock_state=stale
    return
  fi
  if [ -f "$LOCK_DIR/pid" ]; then
    lock_pid=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
    case "$lock_pid" in
      ""|*[!0-9]*)
        lock_state=incomplete
        return
        ;;
      *)
        if [ ! -d "/proc/$lock_pid" ]; then
          lock_state=stale
        else
          lock_state=live
        fi
        return
        ;;
    esac
  fi
  lock_state=incomplete
}

if ! mkdir "$LOCK_DIR" 2>/dev/null; then
  stale=false
  check_lock_state
  if [ "$lock_state" = incomplete ]; then
    sleep 1
    check_lock_state
    if [ "$lock_state" = incomplete ]; then
      stale=true
    fi
  fi
  if [ "$lock_state" = stale ]; then
    stale=true
  fi
  if [ "$stale" = true ]; then
    rm -rf -- "$LOCK_DIR" 2>/dev/null || true
    mkdir "$LOCK_DIR" 2>/dev/null || exit 0
  else
    exit 0
  fi
fi
cleanup_lock() { rm -rf -- "$LOCK_DIR" 2>/dev/null || true; }
trap 'cleanup_lock' EXIT
trap 'cleanup_lock; trap - INT; exit 130' INT
trap 'cleanup_lock; trap - TERM; exit 143' TERM
[ -n "$CUR_BOOT" ] && printf '%s\n' "$CUR_BOOT" > "$LOCK_DIR/boot_id" 2>/dev/null || true
printf '%s\n' "$$" > "$LOCK_DIR/pid" 2>/dev/null || true

# Wait until Android finishes booting so vendor HALs (such as OPlus/OnePlus fingerprint HAL
# and TrustZone/TEE services) and early adbd initialize against the genuine boot state before
# any global resetprop runs.
waited=0
while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$waited" -lt 120 ]; do
  sleep 1
  waited=$((waited + 1))
done
if [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ]; then
  log -p w -t "zygisk-sh" "spoof-props: timed out waiting for sys.boot_completed after ${waited}s, skipping ($STAGE)"
  exit 0
fi

EXISTING_PROPS=$(run_resetprop_list || getprop 2>/dev/null || true)
[ -n "$EXISTING_PROPS" ] || EXISTING_PROPS=$(getprop 2>/dev/null || true)

prop_exists() {
  case "$EXISTING_PROPS" in
    *"[$1]:"*) return 0 ;;
    *) return 1 ;;
  esac
}

# OEM-specific bootloader/warranty properties and optional debug overrides:
# rewrite only when the property already exists on the ROM so foreign vendor keys
# (Samsung warranty_bit, Realme, OPlus, MIUI) are never fabricated and absent
# optional keys (ro.force.debuggable on user builds) do not touch prop mtime.
is_existing_only_prop() {
  case "$1" in
    ro.boot.warranty_bit|ro.warranty_bit|ro.vendor.boot.warranty_bit|ro.vendor.warranty_bit|vendor.boot.warranty_bit|vendor.warranty_bit|\
    ro.secureboot.lockstate|\
    ro.boot.realmebootstate|ro.boot.realme.lockstate|ro.boot.realme.flash.locked|\
    ro.is_ever_orange|ro.boot.is_ever_orange|ro.boot.hw.is_ever_orange|ro.boot.orange.state|\
    ro.force.debuggable)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

# VBMeta metadata that varies legitimately across Android/AVB releases (e.g. AVB 1.3
# or larger partition sizes): fill in only when missing, empty, or zero.
is_fallback_vbmeta_prop() {
  case "$1" in
    ro.boot.vbmeta.size|ro.boot.vbmeta.avb_version)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

is_valid_vbmeta_digest() {
  [ "${#1}" -eq 64 ] || return 1
  case "$1" in
    *[!0-9a-fA-F]*) return 1 ;;
    *[!0]*) return 0 ;;
    *) return 1 ;;
  esac
}

apply_prop() {
  p_key="$1"
  p_val="$2"

  if is_existing_only_prop "$p_key"; then
    prop_exists "$p_key" || return 0
    cur=$(run_resetprop_get "$p_key" || true)
    [ "$cur" = "$p_val" ] && return 0
    run_resetprop_n "$p_key" "$p_val"
    return 0
  fi

  if is_fallback_vbmeta_prop "$p_key"; then
    cur_exists=false
    cur=""
    if prop_exists "$p_key"; then
      cur_exists=true
      cur=$(run_resetprop_get "$p_key" || true)
      case "$cur" in
        ""|0|0.0) ;;
        *) return 0 ;;
      esac
    fi
    if [ "$p_key" = "ro.boot.vbmeta.avb_version" ] && prop_exists "ro.boot.avb_version"; then
      boot_avb=$(run_resetprop_get "ro.boot.avb_version" || true)
      case "$boot_avb" in
        ""|0|0.0) ;;
        *) p_val="$boot_avb" ;;
      esac
    fi
    if [ "$cur_exists" = true ] && [ "$cur" = "$p_val" ]; then
      return 0
    fi
    run_resetprop_n "$p_key" "$p_val"
    return 0
  fi

  if prop_exists "$p_key"; then
    cur=$(run_resetprop_get "$p_key" || true)
    [ "$cur" = "$p_val" ] && return 0
  fi
  run_resetprop_n "$p_key" "$p_val"
}

CR=$(printf '\r')
TAB=$(printf '\t')

trim_ws() {
  _s="$1"
  while :; do
    case "$_s" in
      " "*|"$TAB"*) _s=${_s#?} ;;
      *) break ;;
    esac
  done
  while :; do
    case "$_s" in
      *" "|*"$TAB") _s=${_s%?} ;;
      *) break ;;
    esac
  done
  TRIMMED="$_s"
}

has_vbmeta_digest=false
has_entries=false

while IFS= read -r line || [ -n "$line" ]; do
  line=${line%"$CR"}
  trim_ws "$line"
  line="$TRIMMED"
  case "$line" in
    ""|\#*) continue ;;
    *=*) ;;
    *) continue ;;
  esac

  key=${line%%=*}
  val=${line#*=}
  trim_ws "$key"
  key="$TRIMMED"
  trim_ws "$val"
  val="$TRIMMED"
  case "$key" in
    ""|-*) continue ;;
  esac

  has_entries=true
  if [ "$key" = "ro.boot.vbmeta.digest" ] && is_valid_vbmeta_digest "$val"; then
    has_vbmeta_digest=true
  fi
  apply_prop "$key" "$val"
done < "$SPOOF_FILE"

if [ "$has_entries" = true ] && [ "$has_vbmeta_digest" = false ]; then
  cur_digest=$(run_resetprop_get "ro.boot.vbmeta.digest" || true)
  if ! is_valid_vbmeta_digest "$cur_digest" && [ -r /dev/urandom ]; then
    digest=$(dd if=/dev/urandom bs=32 count=1 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \t\r\n')
    if is_valid_vbmeta_digest "$digest"; then
      run_resetprop_n "ro.boot.vbmeta.digest" "$digest"
    fi
  fi
fi
