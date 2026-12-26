import java.security.MessageDigest

plugins {
    alias(libs.plugins.agp.lib)
}

val minAPatchVersion: Int by rootProject.extra
val minKsuVersion: Int by rootProject.extra
val maxKsuVersion: Int by rootProject.extra
val minMagiskVersion: Int by rootProject.extra
val verCode: Int by rootProject.extra
val verName: String by rootProject.extra
val commitHash: String by rootProject.extra
val androidMinSdkVersion: Int by rootProject.extra
val workDirectory: String by rootProject.extra

android {
    buildFeatures {
        buildConfig = false
    }
    androidResources.enable = false
}

// AGP 9 removed `android.ndkDirectory`; resolve the NDK lazily through the provider.
val ndkDirProvider = androidComponents.sdkComponents.ndkDirectory

// Android ABI -> Rust target triple. cargo-ndk accepts the ABI names directly for `-t`;
// the triple is only needed to locate the compiled binary inside the target directory.
val abiToTriple = linkedMapOf(
    "arm64-v8a" to "aarch64-linux-android",
    "armeabi-v7a" to "armv7-linux-androideabi",
    "x86_64" to "x86_64-linux-android",
    "riscv64" to "riscv64-linux-android",
)

listOf("Debug", "Release").forEach { variantCap ->
    val profileName = variantCap.lowercase()
    val isRelease = profileName == "release"

    tasks.register("buildAndStrip$variantCap") {
        group = "rust"
        dependsOn(":loader:assemble$variantCap")
        doLast {
            val loaderLibsDir = project(":loader").layout.buildDirectory
                .dir("intermediates/stripped_native_libs/$profileName/strip${variantCap}DebugSymbols/out/lib")
                .get().asFile
            val abiToEnvPrefix = mapOf(
                "arm64-v8a" to "ARM64",
                "armeabi-v7a" to "ARM32",
                "x86_64" to "X86_64",
                "riscv64" to "RISCV64",
            )
            val companionFiles = mapOf(
                "LIBZYGISK" to "libzygisk.so",
                "LIBSYS_BRIDGE" to "libsys_bridge.so",
                "PTRACER" to "libzygisk_ptrace.so",
            )
            fun sha256Hex(file: File): String {
                val md = MessageDigest.getInstance("SHA-256")
                file.forEachBlock(4096) { bytes, size -> md.update(bytes, 0, size) }
                return md.digest().joinToString("") { "%02x".format(it) }
            }
            val companionShaEnv = buildMap {
                abiToEnvPrefix.forEach { (abi, prefix) ->
                    companionFiles.forEach { (role, fileName) ->
                        val f = File(loaderLibsDir, "$abi/$fileName")
                        if (!f.isFile) error("Missing companion binary for SHA-256 embedding: $f")
                        put("SHA256_${prefix}_${role}", sha256Hex(f))
                    }
                }
            }

            val ndkFile = ndkDirProvider.get().asFile
            val prebuilt = File(ndkFile, "toolchains/llvm/prebuilt").listFiles()?.firstOrNull()
                ?: error("NDK LLVM toolchain not found under $ndkFile")
            val binDir = File(prebuilt, "bin")
            val exeExt = if (prebuilt.name.contains("windows")) ".exe" else ""
            val strip = File(binDir, "llvm-strip$exeExt")
            val objcopy = File(binDir, "llvm-objcopy$exeExt")

            // Keep Cargo's output inside the module build directory for a clean workspace.
            val targetDir = layout.buildDirectory.dir("rust/target").get().asFile
            val outJniDir = layout.buildDirectory.dir("intermediates/rust/$profileName/jniLibs").get().asFile
            val symbolDir = layout.buildDirectory.dir("symbols/$profileName").get().asFile

            fun runCargo(cargoArgs: List<String>, extraEnv: Map<String, String> = emptyMap()) {
                val exec = providers.exec {
                    workingDir = projectDir
                    environment.remove("RUSTFLAGS")
                    environment.remove("CARGO_ENCODED_RUSTFLAGS")
                    environment("ANDROID_NDK_HOME", ndkFile.absolutePath)
                    environment("MIN_APATCH_VERSION", minAPatchVersion.toString())
                    environment("MIN_KSU_VERSION", minKsuVersion.toString())
                    environment("MAX_KSU_VERSION", maxKsuVersion.toString())
                    environment("MIN_MAGISK_VERSION", minMagiskVersion.toString())
                    environment("ZKSU_VERSION", "$verName-$verCode-$commitHash-$profileName")
                    environment("WORK_DIRECTORY", workDirectory)
                    companionShaEnv.forEach { (k, v) -> environment(k, v) }
                    extraEnv.forEach { (k, v) -> environment(k, v) }
                    commandLine(cargoArgs)
                    isIgnoreExitValue = true
                }
                if (exec.result.get().exitValue != 0) {
                    System.err.println(exec.standardOutput.asText.get())
                    System.err.println(exec.standardError.asText.get())
                }
                exec.result.get().assertNormalExitValue()
            }
            val profileArgs = if (isRelease) listOf("--release") else emptyList()
            val releaseBuildStdArgs = if (isRelease) {
                listOf("-Zbuild-std=std,panic_abort")
            } else {
                emptyList()
            }
            val sharedRustFlags = buildList {
                // Keep both SysV and GNU hash tables for Android 17+ linker compatibility.
                add("-C link-arg=-Wl,--hash-style=both")
                if (isRelease) {
                    add("-Zunstable-options")
                    add("-Cpanic=immediate-abort")
                    add("-C force-unwind-tables=no")
                    add("-C link-arg=-Wl,--gc-sections")
                    add("-C link-arg=-Wl,--icf=safe")
                    add("-C link-arg=-Wl,--pack-dyn-relocs=android")
                } else {
                    // Cargo.toml keeps [profile.dev] unwinding so host `cargo test` works;
                    // Android binaries still compile with panic=abort (required for riscv64 build-std).
                    add("-C panic=abort")
                }
            }
            val targetRustFlags = abiToTriple.values.associate { triple ->
                val is64Bit = triple != "armv7-linux-androideabi"
                val flags = buildList {
                    addAll(sharedRustFlags)
                    if (is64Bit) {
                        add("-C link-arg=-Wl,-z,max-page-size=16384")
                    }
                    if (triple == "aarch64-linux-android" && isRelease) {
                        add("-Zbranch-protection=bti,pac-ret")
                    }
                }
                val envKey = "CARGO_TARGET_${triple.uppercase().replace('-', '_')}_RUSTFLAGS"
                envKey to flags.joinToString(" ")
            }

            // cargo-ndk wires the correct NDK linker/ar per ABI; one invocation builds every ABI.
            // Use the long `--platform` flag: it is stable across cargo-ndk 3.x and 4.x,
            // unlike the short flag which was renamed from `-p` to `-P` in 4.0.3.
            val cargoArgs = mutableListOf("cargo", "ndk", "--platform", androidMinSdkVersion.toString())
            (abiToTriple.keys - "riscv64").forEach { abi -> cargoArgs += listOf("-t", abi) }
            cargoArgs += listOf("build", "--target-dir", targetDir.absolutePath) + profileArgs + releaseBuildStdArgs
            runCargo(cargoArgs, targetRustFlags)

            // cargo-ndk does not know riscv64, so wire the NDK linker by hand. The target is
            // tier 3 in Rust (no prebuilt std) and the NDK only ships riscv64 sysroots from API 35.
            val cmdExt = if (prebuilt.name.contains("windows")) ".cmd" else ""
            val rvClang = File(binDir, "riscv64-linux-android35-clang$cmdExt").absolutePath
            val rvBuildStdArgs = if (isRelease) {
                releaseBuildStdArgs
            } else {
                listOf("-Zbuild-std=std,panic_abort")
            }
            runCargo(
                listOf(
                    "cargo", "build", "--target", abiToTriple.getValue("riscv64"),
                    "--target-dir", targetDir.absolutePath,
                ) + rvBuildStdArgs + profileArgs,
                targetRustFlags + mapOf(
                    "CARGO_TARGET_RISCV64_LINUX_ANDROID_LINKER" to rvClang,
                    "CC_riscv64_linux_android" to rvClang,
                    "AR_riscv64_linux_android" to File(binDir, "llvm-ar$exeExt").absolutePath,
                ),
            )

            // Strip each binary, keeping a detached debug-symbol file linked back via gnu-debuglink.
            abiToTriple.forEach { (abi, triple) ->
                val built = File(targetDir, "$triple/$profileName/zygiskd")
                if (!built.exists()) error("zygiskd binary not found for $abi at $built")

                val abiDir = File(outJniDir, abi).apply { mkdirs() }
                built.copyTo(File(abiDir, "zygiskd"), overwrite = true)

                val symbolPath = File(symbolDir, "$abi/zygiskd.debug")
                symbolPath.parentFile.mkdirs()
                providers.exec { workingDir = abiDir; commandLine(objcopy.absolutePath, "--only-keep-debug", "zygiskd", symbolPath.absolutePath) }.result.get().assertNormalExitValue()
                providers.exec { workingDir = abiDir; commandLine(strip.absolutePath, "--strip-all", "-R", ".comment", "zygiskd") }.result.get().assertNormalExitValue()
                providers.exec { workingDir = abiDir; commandLine(objcopy.absolutePath, "--add-gnu-debuglink", symbolPath.absolutePath, "zygiskd") }.result.get().assertNormalExitValue()
            }
        }
    }
}
