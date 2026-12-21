#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Shared `zn_modules.txt` parser and target matcher used by both `zygiskd` and `monitor`.

use std::fs;
use std::path::{Path, PathBuf};

/// Parsed target rule for non-Zygote/non-`init` native service interception.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZnTargetRule {
    pub is_path: bool,
    pub raw: String,
    pub canonical: Option<PathBuf>,
}

/// Resolved ZN module library matching a specific runtime process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedZnModuleSpec {
    pub canonical_lib: PathBuf,
    pub companion: bool,
}

fn strip_comment_and_cr(line: &str) -> &str {
    let trimmed_cr = line.strip_suffix('\r').unwrap_or(line);
    trimmed_cr.split('#').next().unwrap_or("")
}

fn is_skipped_init_target(val: &str) -> bool {
    matches!(
        val,
        "zygote" | "zygote64" | "zygote32" | "init" | "/system/bin/init" | "/init"
    )
}

pub(crate) fn iter_active_module_dirs(modules_dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(dir) = fs::read_dir(modules_dir) else {
        return Vec::new();
    };
    let mut active = Vec::new();
    for entry in dir.flatten() {
        let os_name = entry.file_name();
        let name = os_name.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        let mod_dir = entry.path();
        if !mod_dir.is_dir() || mod_dir.join("disable").exists() || mod_dir.join("remove").exists()
        {
            continue;
        }
        active.push((name.into_owned(), mod_dir));
    }
    active.sort_by(|a, b| a.0.cmp(&b.0));
    active
}

/// Summarizes a module's `zn_modules.txt` (`(targets, has_companion)`) for status reporting.
pub fn summarize_module_zn_config(zn_file: &Path) -> Option<(Vec<String>, bool)> {
    let content = fs::read_to_string(zn_file).ok()?;
    let mut targets = Vec::new();
    let mut has_companion = false;
    for raw_line in content.lines() {
        let line = strip_comment_and_cr(raw_line);
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let filter_tokens = tokens
            .get(..tokens.len().saturating_sub(1))
            .unwrap_or(&[]);
        for &tok in filter_tokens {
            if tok == "companion" {
                has_companion = true;
            } else if tok.starts_with("name=") || tok.starts_with("path=") {
                let entry = tok.to_string();
                if !targets.contains(&entry) {
                    targets.push(entry);
                }
            }
        }
    }
    Some((targets, has_companion))
}

/// Verifies that `canonical_lib` is an active ZN module declared with `companion` under `modules_dir`.
pub fn is_allowed_zn_companion_in(modules_dir: &Path, canonical_lib: &Path) -> bool {
    for (_name, mod_dir) in iter_active_module_dirs(modules_dir) {
        let zn_file = mod_dir.join("zn_modules.txt");
        let Ok(content) = fs::read_to_string(&zn_file) else {
            continue;
        };
        let Ok(canonical_mod) = fs::canonicalize(&mod_dir) else {
            continue;
        };
        if !canonical_lib.starts_with(&canonical_mod) || canonical_lib == canonical_mod {
            continue;
        }
        for raw_line in content.lines() {
            let line = strip_comment_and_cr(raw_line);
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.len() < 3 {
                continue;
            }
            let middle = tokens
                .get(1..tokens.len().saturating_sub(1))
                .unwrap_or(&[]);
            if !middle.contains(&"companion") {
                continue;
            }
            let Some(&lib_subpath) = tokens.last() else {
                continue;
            };
            let candidate = if lib_subpath.starts_with('/') {
                PathBuf::from(lib_subpath)
            } else {
                mod_dir.join(lib_subpath)
            };
            if let Ok(resolved) = fs::canonicalize(&candidate)
                && resolved == canonical_lib
            {
                return true;
            }
        }
    }
    false
}

fn matches_target_token(
    tok: &str,
    process_name: &str,
    process_path: &str,
    canon_proc: Option<&PathBuf>,
) -> bool {
    if let Some(target_name) = tok.strip_prefix("name=") {
        match target_name {
            "zygote" => process_name.contains("zygote") || process_name.contains("app_process"),
            "zygote64" => {
                process_name.contains("zygote64")
                    || process_name.contains("app_process64")
                    || (process_name == "zygote" && cfg!(target_pointer_width = "64"))
            }
            "zygote32" => {
                process_name.contains("zygote32")
                    || process_name.contains("app_process32")
                    || (process_name == "zygote" && cfg!(target_pointer_width = "32"))
            }
            _ => process_name == target_name,
        }
    } else if let Some(target_path) = tok.strip_prefix("path=") {
        process_path == target_path
            || fs::canonicalize(target_path)
                .ok()
                .is_some_and(|canon_target| {
                    canon_target.to_string_lossy() == process_path
                        || canon_proc == Some(&canon_target)
                })
    } else {
        false
    }
}

/// Scans `modules_dir/*/zn_modules.txt` for ZN module libraries matching `(process_name, process_path)`.
pub fn scan_matching_zn_specs_in(
    modules_dir: &Path,
    process_name: &str,
    process_path: &str,
) -> Vec<ResolvedZnModuleSpec> {
    let canon_proc = if process_path.is_empty() {
        None
    } else {
        fs::canonicalize(process_path).ok()
    };
    let mut specs = Vec::new();

    for (_name, mod_dir) in iter_active_module_dirs(modules_dir) {
        let zn_file = mod_dir.join("zn_modules.txt");
        let Ok(content) = fs::read_to_string(&zn_file) else {
            continue;
        };
        let Ok(canonical_mod) = fs::canonicalize(&mod_dir) else {
            continue;
        };

        for raw_line in content.lines() {
            let line = strip_comment_and_cr(raw_line);
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.len() < 2 {
                continue;
            }
            let Some(&lib_subpath) = tokens.last() else {
                continue;
            };
            let filter_tokens = tokens
                .get(..tokens.len().saturating_sub(1))
                .unwrap_or(&[]);
            let target_matches = filter_tokens
                .iter()
                .any(|&tok| matches_target_token(tok, process_name, process_path, canon_proc.as_ref()));
            if !target_matches {
                continue;
            }

            let companion = filter_tokens.contains(&"companion");
            let candidate = if lib_subpath.starts_with('/') {
                PathBuf::from(lib_subpath)
            } else {
                mod_dir.join(lib_subpath)
            };
            let Ok(canonical_lib) = fs::canonicalize(&candidate) else {
                continue;
            };
            if !canonical_lib.starts_with(&canonical_mod) || canonical_lib == canonical_mod {
                log::warn!(
                    "ZN module lib `{}` is outside module dir `{}`",
                    canonical_lib.display(),
                    canonical_mod.display()
                );
                continue;
            }
            specs.push(ResolvedZnModuleSpec {
                canonical_lib,
                companion,
            });
        }
    }

    specs
}

/// Scans `modules_dir/*/zn_modules.txt` for non-Zygote/non-`init` target rules and formats `init_targets`.
pub fn collect_init_targets_in(modules_dir: &Path) -> (Vec<ZnTargetRule>, String) {
    let mut rules = Vec::new();
    let mut seen_lines: Vec<String> = Vec::new();
    let mut targets_blob = String::new();

    let mut append_line = |line: String| {
        if !seen_lines.contains(&line) {
            targets_blob.push_str(&line);
            targets_blob.push('\n');
            seen_lines.push(line);
        }
    };

    for (_name, mod_dir) in iter_active_module_dirs(modules_dir) {
        let zn_file = mod_dir.join("zn_modules.txt");
        let Ok(content) = fs::read_to_string(&zn_file) else {
            continue;
        };
        for raw_line in content.lines() {
            let line = strip_comment_and_cr(raw_line);
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.len() < 2 {
                continue;
            }
            let candidate_tokens = tokens
                .get(..tokens.len().saturating_sub(1))
                .unwrap_or(&[]);
            for &tok in candidate_tokens {
                let (is_path, val) = if let Some(v) = tok.strip_prefix("name=") {
                    (false, v)
                } else if let Some(v) = tok.strip_prefix("path=") {
                    (true, v)
                } else {
                    continue;
                };
                if val.is_empty() || is_skipped_init_target(val) {
                    continue;
                }
                let raw = val.to_string();
                let canonical = if is_path {
                    let c = fs::canonicalize(&raw).ok();
                    append_line(format!("path={raw}"));
                    if let Some(ref cp) = c {
                        let cp_str = cp.to_string_lossy();
                        if cp_str != raw {
                            append_line(format!("path={cp_str}"));
                        }
                    }
                    c
                } else {
                    append_line(format!("name={raw}"));
                    None
                };
                rules.push(ZnTargetRule {
                    is_path,
                    raw,
                    canonical,
                });
            }
        }
    }

    (rules, targets_blob)
}

/// Checks whether an `exec`ed program path matches any rule in `rules` (including late APEX mounts).
pub fn matches_zn_target(rules: &[ZnTargetRule], clean_prog: &str) -> bool {
    if clean_prog.is_empty() || rules.is_empty() {
        return false;
    }
    let base = clean_prog
        .rsplit('/')
        .next()
        .unwrap_or(clean_prog);
    let mut prog_canonical: Option<Option<PathBuf>> = None;

    for rule in rules {
        if !rule.is_path {
            if base == rule.raw {
                return true;
            }
            continue;
        }
        if clean_prog == rule.raw {
            return true;
        }
        if let Some(ref canon) = rule.canonical
            && canon.to_string_lossy() == clean_prog
        {
            return true;
        }
        let lazy_canon = if rule.canonical.is_none() {
            let resolved = fs::canonicalize(&rule.raw).ok();
            if let Some(ref rc) = resolved
                && rc.to_string_lossy() == clean_prog
            {
                return true;
            }
            resolved
        } else {
            None
        };

        let prog_res = prog_canonical.get_or_insert_with(|| fs::canonicalize(clean_prog).ok());
        if let Some(prog_path) = prog_res {
            let prog_str = prog_path.to_string_lossy();
            if prog_str == rule.raw {
                return true;
            }
            if let Some(ref canon) = rule.canonical
                && prog_path == canon
            {
                return true;
            }
            if let Some(ref lazy) = lazy_canon
                && prog_path == lazy
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn parses_zn_targets_skips_disabled_and_resolves_symlinks() {
        let root = std::env::temp_dir().join(format!("nya_zn_cfg_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mods = root.join("modules");
        let apex_real = root.join("apex_com.android.art@3500/bin");
        let apex_link = root.join("apex_com.android.art");
        fs::create_dir_all(&apex_real).unwrap();
        let artd_bin = apex_real.join("artd");
        fs::write(&artd_bin, b"\x7FELF").unwrap();
        symlink(root.join("apex_com.android.art@3500"), &apex_link).unwrap();

        let m1 = mods.join("mod_active");
        fs::create_dir_all(&m1).unwrap();
        let artd_link_path = apex_link.join("bin/artd");
        fs::write(
            m1.join("zn_modules.txt"),
            format!(
                "# comment line\r\n\
                 name=zygote64 zygisk/z.so\r\n\
                 name=init zygisk/bad.so\r\n\
                 name=vendor.foo-service companion lib64/foo.so # inline comment\r\n\
                 path={} companion lib64/artd_hook.so\r\n",
                artd_link_path.display()
            ),
        )
        .unwrap();
        fs::create_dir_all(m1.join("lib64")).unwrap();
        fs::write(m1.join("lib64/foo.so"), b"\x7FELF").unwrap();
        fs::write(m1.join("lib64/artd_hook.so"), b"\x7FELF").unwrap();

        let m2 = mods.join("mod_disabled");
        fs::create_dir_all(&m2).unwrap();
        fs::write(m2.join("disable"), "").unwrap();
        fs::write(m2.join("zn_modules.txt"), "name=should_skip lib.so\n").unwrap();

        let (rules, blob) = collect_init_targets_in(&mods);
        assert_eq!(rules.len(), 2);
        assert!(blob.contains("name=vendor.foo-service\n"));
        assert!(blob.contains(&format!("path={}\n", artd_link_path.display())));
        assert!(blob.contains(&format!(
            "path={}\n",
            fs::canonicalize(&artd_bin).unwrap().display()
        )));
        assert!(!blob.contains("zygote"));
        assert!(!blob.contains("should_skip"));

        assert!(matches_zn_target(&rules, "/vendor/bin/hw/vendor.foo-service"));
        assert!(matches_zn_target(&rules, &artd_link_path.to_string_lossy()));
        assert!(matches_zn_target(&rules, &artd_bin.to_string_lossy()));
        assert!(!matches_zn_target(&rules, "/system/bin/surfaceflinger"));

        let canon_artd_hook = fs::canonicalize(m1.join("lib64/artd_hook.so")).unwrap();
        assert!(is_allowed_zn_companion_in(&mods, &canon_artd_hook));

        let specs = scan_matching_zn_specs_in(&mods, "artd", &artd_bin.to_string_lossy());
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].canonical_lib, canon_artd_hook);
        assert!(specs[0].companion);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn multi_target_lines_and_zygote_bitness_disambiguation() {
        let root = std::env::temp_dir().join(format!(
            "nya_zn_multi_target_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let mods = root.join("modules");
        let m1 = mods.join("mod_multi");
        fs::create_dir_all(m1.join("lib64")).unwrap();
        fs::write(m1.join("lib64/multi.so"), b"\x7FELF").unwrap();
        fs::write(m1.join("lib64/z64.so"), b"\x7FELF").unwrap();
        fs::write(m1.join("lib64/z32.so"), b"\x7FELF").unwrap();
        fs::write(m1.join("lib64/zany.so"), b"\x7FELF").unwrap();

        let zn_file = m1.join("zn_modules.txt");
        fs::write(
            &zn_file,
            "\
name=svc_a name=svc_b path=/custom/svc_c companion lib64/multi.so
name=zygote64 lib64/z64.so
name=zygote32 lib64/z32.so
name=zygote lib64/zany.so
",
        )
        .unwrap();

        let (targets, has_companion) = summarize_module_zn_config(&zn_file).unwrap();
        assert!(has_companion);
        assert!(targets.contains(&"name=svc_a".to_string()));
        assert!(targets.contains(&"name=svc_b".to_string()));
        assert!(targets.contains(&"path=/custom/svc_c".to_string()));

        let canon_multi = fs::canonicalize(m1.join("lib64/multi.so")).unwrap();
        let canon_z64 = fs::canonicalize(m1.join("lib64/z64.so")).unwrap();
        let canon_z32 = fs::canonicalize(m1.join("lib64/z32.so")).unwrap();
        let canon_zany = fs::canonicalize(m1.join("lib64/zany.so")).unwrap();

        assert_eq!(
            scan_matching_zn_specs_in(&mods, "svc_b", "/vendor/bin/svc_b")
                .iter()
                .map(|s| &s.canonical_lib)
                .collect::<Vec<_>>(),
            vec![&canon_multi]
        );
        assert_eq!(
            scan_matching_zn_specs_in(&mods, "other", "/custom/svc_c")
                .iter()
                .map(|s| &s.canonical_lib)
                .collect::<Vec<_>>(),
            vec![&canon_multi]
        );

        let z64_libs: Vec<PathBuf> = scan_matching_zn_specs_in(&mods, "zygote64", "/system/bin/app_process64")
            .into_iter()
            .map(|s| s.canonical_lib)
            .collect();
        assert!(z64_libs.contains(&canon_z64));
        assert!(z64_libs.contains(&canon_zany));
        assert!(!z64_libs.contains(&canon_z32));

        let z32_libs: Vec<PathBuf> = scan_matching_zn_specs_in(&mods, "zygote32", "/system/bin/app_process32")
            .into_iter()
            .map(|s| s.canonical_lib)
            .collect();
        assert!(z32_libs.contains(&canon_z32));
        assert!(z32_libs.contains(&canon_zany));
        assert!(!z32_libs.contains(&canon_z64));

        let _ = fs::remove_dir_all(&root);
    }
}
