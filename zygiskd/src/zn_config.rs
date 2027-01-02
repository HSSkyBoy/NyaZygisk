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
        "zygote"
            | "zygote64"
            | "zygote32"
            | "zygote_secondary"
            | "init"
            | "/system/bin/init"
            | "/init"
            | "/system/bin/app_process"
            | "/system/bin/app_process32"
            | "/system/bin/app_process64"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedZnLine {
    pub(crate) filters: Vec<String>,
    pub(crate) lib_subpath: String,
    pub(crate) companion: bool,
}

fn expand_module_id(raw: &str, module_id: Option<&str>) -> String {
    let Some(id) = module_id.filter(|id| !id.is_empty()) else {
        return raw.to_string();
    };
    raw.replace("${moduleId}", id).replace("$moduleId", id)
}

fn is_valid_filter_token(tok: &str) -> bool {
    tok.strip_prefix("name=").is_some_and(|v| !v.is_empty())
        || tok.strip_prefix("path=").is_some_and(|v| !v.is_empty())
}

/// Parses a single `zn_modules.txt` line in `<filter>... [companion] <library> [companion]` form,
/// expanding `${moduleId}` / `$moduleId` on `<library>`.
pub(crate) fn parse_zn_line(raw_line: &str, module_id: Option<&str>) -> Option<ParsedZnLine> {
    let line = strip_comment_and_cr(raw_line);
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }

    let mut companion = false;
    let mut non_companion: Vec<&str> = Vec::with_capacity(tokens.len());
    for &tok in &tokens {
        if tok == "companion" {
            companion = true;
        } else {
            non_companion.push(tok);
        }
    }
    if non_companion.len() < 2 {
        return None;
    }

    let &raw_lib = non_companion.last()?;
    if raw_lib == "companion" || raw_lib.starts_with("name=") || raw_lib.starts_with("path=") {
        return None;
    }
    let lib_subpath = expand_module_id(raw_lib, module_id);
    if lib_subpath.is_empty() {
        return None;
    }

    let filter_tokens = non_companion
        .get(..non_companion.len().saturating_sub(1))
        .unwrap_or(&[]);
    let mut filters = Vec::new();
    for &tok in filter_tokens {
        if is_valid_filter_token(tok) {
            filters.push(tok.to_string());
        }
    }
    if filters.is_empty() {
        return None;
    }

    Some(ParsedZnLine {
        filters,
        lib_subpath,
        companion,
    })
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
    let module_id = zn_file
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str());
    let mut targets = Vec::new();
    let mut has_companion = false;
    for raw_line in content.lines() {
        let Some(parsed) = parse_zn_line(raw_line, module_id) else {
            continue;
        };
        if parsed.companion {
            has_companion = true;
        }
        for entry in parsed.filters {
            if !targets.contains(&entry) {
                targets.push(entry);
            }
        }
    }
    Some((targets, has_companion))
}

/// Collects the canonical paths of all active ZN modules declared with `companion` under `modules_dir`.
pub fn collect_allowed_zn_companions_in(modules_dir: &Path) -> std::collections::HashSet<PathBuf> {
    let mut allowed = std::collections::HashSet::new();
    for (mod_name, mod_dir) in iter_active_module_dirs(modules_dir) {
        let zn_file = mod_dir.join("zn_modules.txt");
        let Ok(content) = fs::read_to_string(&zn_file) else {
            continue;
        };
        let Ok(canonical_mod) = fs::canonicalize(&mod_dir) else {
            continue;
        };
        for raw_line in content.lines() {
            let Some(parsed) = parse_zn_line(raw_line, Some(&mod_name)) else {
                continue;
            };
            if !parsed.companion {
                continue;
            }
            let candidate = if parsed.lib_subpath.starts_with('/') {
                PathBuf::from(&parsed.lib_subpath)
            } else {
                mod_dir.join(&parsed.lib_subpath)
            };
            if let Ok(resolved) = fs::canonicalize(&candidate)
                && resolved.starts_with(&canonical_mod)
                && resolved != canonical_mod
            {
                allowed.insert(resolved);
            }
        }
    }
    allowed
}

/// Verifies that `canonical_lib` is an active ZN module declared with `companion` under `modules_dir`.
pub fn is_allowed_zn_companion_in(modules_dir: &Path, canonical_lib: &Path) -> bool {
    for (mod_name, mod_dir) in iter_active_module_dirs(modules_dir) {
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
            let Some(parsed) = parse_zn_line(raw_line, Some(&mod_name)) else {
                continue;
            };
            if !parsed.companion {
                continue;
            }
            let candidate = if parsed.lib_subpath.starts_with('/') {
                PathBuf::from(&parsed.lib_subpath)
            } else {
                mod_dir.join(&parsed.lib_subpath)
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
                    || ((process_name == "zygote" || process_name == "app_process")
                        && cfg!(target_pointer_width = "64"))
            }
            "zygote32" | "zygote_secondary" => {
                process_name.contains("zygote32")
                    || process_name.contains("app_process32")
                    || process_name == "zygote_secondary"
                    || ((process_name == "zygote" || process_name == "app_process")
                        && cfg!(target_pointer_width = "32"))
            }
            _ => process_name == target_name,
        }
    } else if let Some(target_path) = tok.strip_prefix("path=") {
        let app_process_match = match target_path {
            "/system/bin/app_process" => {
                process_path == "/system/bin/app_process"
                    || (cfg!(target_pointer_width = "64")
                        && process_path == "/system/bin/app_process64")
                    || (cfg!(target_pointer_width = "32")
                        && process_path == "/system/bin/app_process32")
            }
            "/system/bin/app_process64" => {
                process_path == "/system/bin/app_process64"
                    || (cfg!(target_pointer_width = "64")
                        && process_path == "/system/bin/app_process")
            }
            "/system/bin/app_process32" => {
                process_path == "/system/bin/app_process32"
                    || (cfg!(target_pointer_width = "32")
                        && process_path == "/system/bin/app_process")
            }
            _ => false,
        };
        app_process_match
            || process_path == target_path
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
    let mut specs: Vec<ResolvedZnModuleSpec> = Vec::new();

    for (mod_name, mod_dir) in iter_active_module_dirs(modules_dir) {
        let zn_file = mod_dir.join("zn_modules.txt");
        let Ok(content) = fs::read_to_string(&zn_file) else {
            continue;
        };
        let Ok(canonical_mod) = fs::canonicalize(&mod_dir) else {
            continue;
        };

        for raw_line in content.lines() {
            let Some(parsed) = parse_zn_line(raw_line, Some(&mod_name)) else {
                continue;
            };
            let target_matches = parsed.filters.iter().any(|tok| {
                matches_target_token(tok, process_name, process_path, canon_proc.as_ref())
            });
            if !target_matches {
                continue;
            }

            let candidate = if parsed.lib_subpath.starts_with('/') {
                PathBuf::from(&parsed.lib_subpath)
            } else {
                mod_dir.join(&parsed.lib_subpath)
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
            if let Some(existing) = specs.iter_mut().find(|s| s.canonical_lib == canonical_lib) {
                existing.companion |= parsed.companion;
            } else {
                specs.push(ResolvedZnModuleSpec {
                    canonical_lib,
                    companion: parsed.companion,
                });
            }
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

    for (mod_name, mod_dir) in iter_active_module_dirs(modules_dir) {
        let zn_file = mod_dir.join("zn_modules.txt");
        let Ok(content) = fs::read_to_string(&zn_file) else {
            continue;
        };
        for raw_line in content.lines() {
            let Some(parsed) = parse_zn_line(raw_line, Some(&mod_name)) else {
                continue;
            };
            for tok in parsed.filters {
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

    #[test]
    fn flexible_grammar_module_id_expansion_dedup_and_skipped_targets() {
        // Malformed lines must be rejected.
        assert!(parse_zn_line("name=adbd companion", Some("my_mod")).is_none());
        assert!(parse_zn_line("name=a name=b", Some("my_mod")).is_none());
        assert!(parse_zn_line("name=a path=/bin/b", Some("my_mod")).is_none());
        assert!(parse_zn_line("companion lib/a.so", Some("my_mod")).is_none());
        assert!(parse_zn_line("name= lib/a.so", Some("my_mod")).is_none());

        // Trailing companion + ${moduleId} / $moduleId expansion on lib_subpath.
        let p1 = parse_zn_line("name=adbd lib/lib${moduleId}.so companion", Some("coolmod")).unwrap();
        assert_eq!(p1.filters, vec!["name=adbd"]);
        assert_eq!(p1.lib_subpath, "lib/libcoolmod.so");
        assert!(p1.companion);

        let p2 = parse_zn_line("name=adbd companion lib/lib$moduleId.so", Some("coolmod")).unwrap();
        assert_eq!(p2.lib_subpath, "lib/libcoolmod.so");
        assert!(p2.companion);

        // Skipped init targets include zygote_secondary and /system/bin/app_process*.
        assert!(is_skipped_init_target("zygote_secondary"));
        assert!(is_skipped_init_target("/system/bin/app_process"));
        assert!(is_skipped_init_target("/system/bin/app_process32"));
        assert!(is_skipped_init_target("/system/bin/app_process64"));

        let root = std::env::temp_dir().join(format!(
            "nya_zn_flex_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let mods = root.join("modules");
        let m1 = mods.join("mod_flex");
        fs::create_dir_all(m1.join("lib")).unwrap();
        let lib_file = m1.join("lib/libmod_flex.so");
        fs::write(&lib_file, b"\x7FELF").unwrap();

        let zn_file = m1.join("zn_modules.txt");
        fs::write(
            &zn_file,
            "\
name=adbd lib/lib${moduleId}.so
name=adbd lib/lib$moduleId.so companion
name=zygote_secondary lib/lib${moduleId}.so
path=/system/bin/app_process64 lib/lib${moduleId}.so
path=/system/bin/app_process lib/lib${moduleId}.so
",
        )
        .unwrap();

        // Missing file returns None.
        assert!(summarize_module_zn_config(&m1.join("missing.txt")).is_none());

        // Existing file deduplicates targets and detects trailing companion.
        let (targets, has_companion) = summarize_module_zn_config(&zn_file).unwrap();
        assert!(has_companion);
        assert_eq!(
            targets.iter().filter(|t| t.as_str() == "name=adbd").count(),
            1
        );

        // collect_init_targets_in skips zygote_secondary and /system/bin/app_process*.
        let (rules, blob) = collect_init_targets_in(&mods);
        assert_eq!(rules.len(), 2); // two name=adbd lines -> rules, deduped in blob
        assert!(blob.contains("name=adbd\n"));
        assert!(!blob.contains("zygote_secondary"));
        assert!(!blob.contains("app_process"));

        let canon_lib = fs::canonicalize(&lib_file).unwrap();
        assert!(is_allowed_zn_companion_in(&mods, &canon_lib));
        assert!(collect_allowed_zn_companions_in(&mods).contains(&canon_lib));

        // Multi-line dedup merges companion=true even if line 1 had companion=false.
        let specs = scan_matching_zn_specs_in(&mods, "adbd", "/apex/com.android.adbd/bin/adbd");
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].canonical_lib, canon_lib);
        assert!(specs[0].companion);

        // ABI-gated app_process matching: on 64-bit host, /system/bin/app_process matches
        // /system/bin/app_process64 but not /system/bin/app_process32.
        assert!(matches_target_token(
            "path=/system/bin/app_process",
            "zygote64",
            "/system/bin/app_process64",
            None
        ) == cfg!(target_pointer_width = "64"));
        assert!(matches_target_token(
            "path=/system/bin/app_process",
            "zygote32",
            "/system/bin/app_process32",
            None
        ) == cfg!(target_pointer_width = "32"));
        assert!(matches_target_token(
            "name=zygote64",
            "app_process",
            "/system/bin/app_process",
            None
        ) == cfg!(target_pointer_width = "64"));
        assert!(matches_target_token(
            "name=zygote32",
            "app_process",
            "/system/bin/app_process",
            None
        ) == cfg!(target_pointer_width = "32"));
        assert!(matches_target_token(
            "name=zygote32",
            "zygote_secondary",
            "/system/bin/app_process32",
            None
        ));

        let _ = fs::remove_dir_all(&root);
    }
}
