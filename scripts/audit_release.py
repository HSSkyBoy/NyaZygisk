#!/usr/bin/env python3
"""Automated Release binary and ZIP integrity audit for NyaZygisk.

Verifies:
1. Every packaged file in a Release ZIP (or unpacked artifact dir) has a valid `.sha256` sidecar.
2. `sepolicy.rule` contains zero semicolons (`;`), zero `*` wildcards, and zero `#` comment lines.
3. All 4 ABIs (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `riscv64`) ship `zygiskd`, `libzygisk.so`,
   `libsys_bridge.so`, and `libzygisk_ptrace.so`, and each `zygiskd` embeds the raw 32-byte
   SHA-256 digests of its companion binaries for that ABI.
4. All 64-bit ELF binaries (`arm64-v8a`, `x86_64`, `riscv64`) have `PT_LOAD` alignment >= 0x4000
   (Android 15+ 16 KiB page compliance).
5. All 4 binaries across all 4 ABIs expose both `DT_HASH` and `DT_GNU_HASH` (`--hash-style=both`).
6. `libzygisk.so` across all 4 ABIs has:
   - `DT_SONAME == [libandroid_compat.so]`
   - 0 `PT_TLS` program headers and 0 `emutls` symbols (prevents dangling TLS/emutls keys after munmap)
   - 0 forbidden mount imports (`umount`, `umount2`, `mount`) in dynsym UND and relocations
   - 0 forbidden identifying strings in allocatable loadable sections
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ALL_ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64", "riscv64")
SIXTY_FOUR_BIT_ABIS = frozenset(("arm64-v8a", "x86_64", "riscv64"))
FORBIDDEN_MOUNT_SYMS = frozenset(("umount", "umount2", "mount"))
EXPECTED_ZYGISK_SONAME = "libandroid_compat.so"
FORBIDDEN_ZYGISK_STRINGS = (
    b"LSPlt",
    b"libzygisk.so",
    b"APatch",
    b"APATCH",
    b"kpatch",
    b"KSU",
    b"magisk",
    b"/data/adb",
    b"/data/system_de",
    b"/debug_ramdisk",
    b"nz_cp",
    b"nz_mo",
    b"sb_ev_",
    b"zygisk-core64",
    b"zygisk-core32",
)
EXPECTED_ZYGISK_STRINGS = (
    b"setresgid",
    b"nativeInitNativeState",
    b"nativeUnmountStorageOnInit",
    b"fmemopen",
    b"getmntent",
    b"endmntent",
)


def find_readelf(explicit: str | None) -> str:
    if explicit:
        return explicit
    env_override = os.environ.get("LLVM_READELF")
    if env_override and os.path.isfile(env_override):
        return env_override

    exe_suffix = ".exe" if os.name == "nt" else ""
    ndk_candidates: list[str] = []
    for var in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK_HOME"):
        val = os.environ.get(var)
        if val:
            ndk_candidates.append(val)
    for sdk_var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        sdk = os.environ.get(sdk_var)
        if sdk:
            ndk_candidates.extend(sorted(glob.glob(os.path.join(sdk, "ndk", "*")), reverse=True))

    for ndk_dir in ndk_candidates:
        matches = glob.glob(
            os.path.join(ndk_dir, "toolchains", "llvm", "prebuilt", "*", "bin", f"llvm-readelf{exe_suffix}")
        )
        if matches:
            return matches[0]

    for tool in ("llvm-readelf", "readelf"):
        found = shutil.which(tool)
        if found:
            return found

    raise RuntimeError(
        "Could not locate llvm-readelf or readelf (pass --readelf or set ANDROID_NDK_HOME / ANDROID_HOME)"
    )


def run_readelf(readelf: str, args: list[str], path: Path) -> str:
    return subprocess.check_output([readelf, *args, str(path)], text=True, errors="replace")


def parse_alloc_ranges(readelf: str, path: Path) -> list[tuple[str, int, int]]:
    sec_out = run_readelf(readelf, ["-SW"], path)
    ranges: list[tuple[str, int, int]] = []
    for line in sec_out.splitlines():
        if "]" not in line:
            continue
        after = line.split("]", 1)[1].split()
        if len(after) < 8:
            continue
        name, stype = after[0], after[1]
        if name == "Name" or stype == "NOBITS" or name.startswith((".debug", ".zdebug")):
            continue
        flags = after[6]
        if "A" not in flags:
            continue
        try:
            off = int(after[3], 16)
            size = int(after[4], 16)
        except ValueError:
            continue
        if size > 0:
            ranges.append((name, off, size))
    return ranges


def check_pt_load_align(readelf: str, path: Path, min_align: int) -> list[str]:
    out = run_readelf(readelf, ["-lW"], path)
    errors: list[str] = []
    found_load = False
    for line in out.splitlines():
        parts = line.split()
        if not parts or parts[0] != "LOAD":
            continue
        found_load = True
        try:
            align = int(parts[-1], 0)
        except ValueError:
            errors.append(f"{path}: failed to parse PT_LOAD align from line: {line.strip()}")
            continue
        if align < min_align:
            errors.append(f"{path}: PT_LOAD Align 0x{align:x} < 0x{min_align:x} ({line.strip()})")
    if not found_load:
        errors.append(f"{path}: no PT_LOAD program headers found")
    return errors


def check_dynamic_tags(readelf: str, path: Path, expected_soname: str | None) -> list[str]:
    out = run_readelf(readelf, ["-dW"], path)
    has_hash = False
    has_gnu_hash = False
    sonames: list[str] = []
    for line in out.splitlines():
        if "(HASH)" in line:
            has_hash = True
        if "(GNU_HASH)" in line:
            has_gnu_hash = True
        if "(SONAME)" in line:
            m = re.search(r"\[([^\]]+)\]", line)
            sonames.append(m.group(1) if m else line.strip())

    errors: list[str] = []
    if not has_hash:
        errors.append(f"{path}: missing DT_HASH (--hash-style=both required)")
    if not has_gnu_hash:
        errors.append(f"{path}: missing DT_GNU_HASH (--hash-style=both required)")
    if expected_soname is not None:
        if sonames != [expected_soname]:
            errors.append(f"{path}: DT_SONAME expected [{expected_soname}], got {sonames}")
    return errors


def check_libzygisk_stealth(readelf: str, path: Path) -> list[str]:
    errors: list[str] = []

    phdr_out = run_readelf(readelf, ["-lW"], path)
    for line in phdr_out.splitlines():
        parts = line.split()
        if parts and parts[0] == "TLS":
            errors.append(f"{path}: unexpected PT_TLS segment: {line.strip()}")

    sym_out = run_readelf(readelf, ["--dyn-syms", "-W"], path)
    for line in sym_out.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[6] == "UND":
            sym = parts[7].split("@")[0]
            if sym in FORBIDDEN_MOUNT_SYMS:
                errors.append(f"{path}: forbidden UND import '{sym}': {line.strip()}")
            if "emutls" in sym:
                errors.append(f"{path}: unexpected emutls import '{sym}': {line.strip()}")

    all_syms_out = run_readelf(readelf, ["-sW"], path)
    for line in all_syms_out.splitlines():
        if "emutls" in line:
            errors.append(f"{path}: unexpected emutls symbol: {line.strip()}")

    rel_out = run_readelf(readelf, ["-rW"], path)
    for line in rel_out.splitlines():
        for tok in FORBIDDEN_MOUNT_SYMS:
            if f" {tok}@" in line or line.endswith(f" {tok}"):
                errors.append(f"{path}: forbidden relocation '{tok}': {line.strip()}")

    raw = path.read_bytes()
    alloc_ranges = parse_alloc_ranges(readelf, path)
    if not alloc_ranges:
        errors.append(f"{path}: failed to locate any allocatable sections")
        return errors

    for needle in FORBIDDEN_ZYGISK_STRINGS:
        hits = [name for name, off, size in alloc_ranges if needle in raw[off : off + size]]
        if hits:
            errors.append(f"{path}: forbidden alloc string {needle.decode()!r} in {hits}")

    for needle in EXPECTED_ZYGISK_STRINGS:
        hits = [name for name, off, size in alloc_ranges if needle in raw[off : off + size]]
        if not hits:
            errors.append(f"{path}: missing expected alloc string {needle.decode()!r}")

    return errors


def check_sha256_sidecars(root: Path) -> list[str]:
    errors: list[str] = []
    checked = 0
    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file() or file_path.name.endswith(".sha256"):
            continue
        sidecar = Path(f"{file_path}.sha256")
        if not sidecar.is_file():
            errors.append(f"missing .sha256 sidecar for {file_path.relative_to(root)}")
            continue
        expected = sidecar.read_text(encoding="utf-8", errors="replace").strip().lower()
        actual = hashlib.sha256(file_path.read_bytes()).hexdigest().lower()
        if expected != actual:
            errors.append(
                f"sha256 mismatch for {file_path.relative_to(root)}: sidecar={expected} actual={actual}"
            )
        checked += 1
    if checked == 0:
        errors.append("no payload files found to verify .sha256 sidecars")
    return errors


def check_packaged_sepolicy(root: Path) -> list[str]:
    sepolicy = root / "sepolicy.rule"
    if not sepolicy.is_file():
        return ["missing sepolicy.rule in packaged release"]
    text = sepolicy.read_text(encoding="utf-8", errors="replace")
    errors: list[str] = []
    if ";" in text:
        errors.append("packaged sepolicy.rule contains forbidden semicolon ';'")
    if "*" in text:
        errors.append("packaged sepolicy.rule contains forbidden wildcard '*'")
    if "\r" in text:
        errors.append("packaged sepolicy.rule contains CR bytes (must be LF)")
    for idx, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            errors.append(f"packaged sepolicy.rule line {idx} contains '#' comment (breaks legacy ksud)")
    return errors


def audit_release_dir(root: Path, readelf: str, skip_sha256: bool) -> list[str]:
    errors: list[str] = []
    if not skip_sha256:
        errors.extend(check_sha256_sidecars(root))
    errors.extend(check_packaged_sepolicy(root))

    for abi in ALL_ABIS:
        binaries = (
            (root / "bin" / abi / "zygiskd", False),
            (root / "lib" / abi / "libzygisk.so", True),
            (root / "lib" / abi / "libsys_bridge.so", False),
            (root / "lib" / abi / "libzygisk_ptrace.so", False),
        )
        for bin_path, is_libzygisk in binaries:
            if not bin_path.is_file():
                errors.append(f"missing binary: {bin_path.relative_to(root)}")
                continue
            print(f"[audit] {bin_path.relative_to(root)} ({bin_path.stat().st_size} bytes)")
            if abi in SIXTY_FOUR_BIT_ABIS:
                errors.extend(check_pt_load_align(readelf, bin_path, 0x4000))
            errors.extend(
                check_dynamic_tags(
                    readelf,
                    bin_path,
                    EXPECTED_ZYGISK_SONAME if is_libzygisk else None,
                )
            )
            if is_libzygisk:
                errors.extend(check_libzygisk_stealth(readelf, bin_path))

        zygiskd_path = root / "bin" / abi / "zygiskd"
        if zygiskd_path.is_file():
            zygiskd_bytes = zygiskd_path.read_bytes()
            for companion_name in ("libzygisk.so", "libsys_bridge.so", "libzygisk_ptrace.so"):
                companion_path = root / "lib" / abi / companion_name
                if companion_path.is_file():
                    digest = hashlib.sha256(companion_path.read_bytes()).digest()
                    if digest not in zygiskd_bytes:
                        errors.append(
                            f"{zygiskd_path.relative_to(root)}: missing embedded SHA-256 digest "
                            f"for {companion_name} ({digest.hex()[:16]}...)"
                        )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit a NyaZygisk Release ZIP or unpacked artifact directory.")
    parser.add_argument("target", help="Path to Release ZIP or unpacked artifact directory")
    parser.add_argument("--readelf", default=None, help="Explicit path to llvm-readelf / readelf")
    parser.add_argument("--skip-sha256", action="store_true", help="Skip .sha256 sidecar verification")
    args = parser.parse_args()

    readelf = find_readelf(args.readelf)
    print(f"Using readelf: {readelf}")

    target = Path(args.target)
    if target.is_file() and zipfile.is_zipfile(target):
        with tempfile.TemporaryDirectory(prefix="nyazygisk_audit_") as tmp_dir:
            root = Path(tmp_dir)
            with zipfile.ZipFile(target, "r") as zf:
                zf.extractall(root)
            errors = audit_release_dir(root, readelf, args.skip_sha256)
    elif target.is_dir():
        errors = audit_release_dir(target, readelf, args.skip_sha256)
    else:
        print(f"ERROR: target is neither a valid ZIP nor a directory: {target}", file=sys.stderr)
        return 2

    if errors:
        print(f"\nAUDIT FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("\nAUDIT PASSED: all Release binaries, ELF flags, stealth checks, sepolicy, and sha256 sidecars verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
