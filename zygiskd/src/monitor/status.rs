#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Runtime and installed `module.prop` status formatting with installer `versionCode` protection.

use crate::utils::atomic_write_file;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorTracingState {
    Tracing,
    Stopping,
    Stopped,
    Exiting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorBackendKind {
    Bootstrapping,
    Agent,
    Ptrace,
}

#[derive(Debug, Clone, Default)]
pub struct AbiStatus {
    pub supported: bool,
    pub zygote_injected: bool,
    pub daemon_running: bool,
    pub daemon_pid: i32,
    pub daemon_info: String,
    pub daemon_error_info: String,
}

impl AbiStatus {
    pub fn new() -> Self {
        Self {
            supported: false,
            zygote_injected: false,
            daemon_running: false,
            daemon_pid: -1,
            daemon_info: String::new(),
            daemon_error_info: String::new(),
        }
    }
}

pub struct StatusTracker {
    runtime_prop_path: PathBuf,
    installed_prop_path: PathBuf,
    abi_name: &'static str,
    pre_section: String,
    post_section: String,
    last_written_status: String,
    initial_version_code: Option<i64>,
}

fn is_generated_key(line: &str) -> bool {
    line.starts_with("monitor_status=")
        || line.starts_with("monitor_stop_reason=")
        || line.starts_with("zygote_")
        || line.starts_with("daemon_")
}

fn strip_monitor_prefix(mut desc: &str) -> &str {
    loop {
        let mut changed = false;
        if desc.starts_with("[Monitor:")
            && let Some(closing) = desc.find(']')
        {
            desc = desc.get(closing + 1..).unwrap_or("");
            changed = true;
        }
        if !desc.is_empty() {
            let trimmed = desc.trim_start_matches(['=', ' ', '\t']);
            if trimmed.is_empty() {
                return "";
            }
            if trimmed.len() != desc.len() {
                desc = trimmed;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    desc
}

fn read_disk_version_code(path: &Path) -> Option<i64> {
    let content = fs::read_to_string(path).ok()?;
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches(['\r', '\n', ' ', '\t']);
        if let Some(rest) = line.strip_prefix("versionCode=") {
            return rest.trim().parse::<i64>().ok();
        }
    }
    None
}

impl StatusTracker {
    pub fn load(work_dir: &Path, module_dir: &Path, is_64bit: bool) -> io::Result<Self> {
        let runtime_prop_path = work_dir.join("module.prop");
        let installed_prop_path = module_dir.join("module.prop");
        let orig_prop_path = module_dir.join("module.prop.orig");

        // Touch/truncate runtime module.prop up front, matching C++ load_status_metadata().
        let _ = atomic_write_file(&runtime_prop_path, b"", 0o644);

        let installed_code = read_disk_version_code(&installed_prop_path);
        let orig_code = read_disk_version_code(&orig_prop_path);
        let use_orig = orig_prop_path.is_file()
            && match (orig_code, installed_code) {
                (Some(o), Some(i)) => o >= i,
                (Some(_), None) => true,
                _ => false,
            };
        let orig = if use_orig {
            fs::read_to_string(&orig_prop_path)
                .or_else(|_| fs::read_to_string(&installed_prop_path))?
        } else {
            fs::read_to_string(&installed_prop_path)?
        };
        let mut pre_section = String::new();
        let mut post_section = String::new();
        let mut initial_version_code = None;
        let mut seen_description = false;

        for raw_line in orig.lines() {
            let line = raw_line.trim_end_matches('\r');
            if line.trim().is_empty() || is_generated_key(line) {
                continue;
            }
            if let Some(code_str) = line.strip_prefix("versionCode=")
                && let Ok(val) = code_str.trim().parse::<i64>()
            {
                initial_version_code = Some(val);
            }
            if let Some(desc_val) = line.strip_prefix("description=") {
                if seen_description {
                    continue;
                }
                seen_description = true;
                post_section.push_str(strip_monitor_prefix(desc_val));
            } else if seen_description {
                if !post_section.is_empty() {
                    post_section.push('\n');
                }
                post_section.push_str(line);
            } else {
                if !pre_section.is_empty() {
                    pre_section.push('\n');
                }
                pre_section.push_str(line);
            }
        }

        Ok(Self {
            runtime_prop_path,
            installed_prop_path,
            abi_name: if is_64bit { "64" } else { "32" },
            pre_section,
            post_section,
            last_written_status: String::new(),
            initial_version_code,
        })
    }

    pub fn update(
        &mut self,
        tracing_state: MonitorTracingState,
        backend: MonitorBackendKind,
        stop_reason: &str,
        abi_status: &AbiStatus,
    ) {
        let monitor_icon = if tracing_state == MonitorTracingState::Tracing {
            "OK"
        } else {
            "NO"
        };
        let abi_ok =
            abi_status.supported && abi_status.daemon_running && abi_status.zygote_injected;
        let abi_icon = if abi_ok { "OK" } else { "NO" };
        let abi_pretty = match self.abi_name {
            "64" => "64-bit",
            "32" => "32-bit",
            other => other,
        };

        let mut mod_prop_text = String::with_capacity(256);
        mod_prop_text.push_str(&self.pre_section);
        if !self.pre_section.is_empty() && !self.pre_section.ends_with('\n') {
            mod_prop_text.push('\n');
        }
        mod_prop_text.push_str("description=[Monitor: ");
        mod_prop_text.push_str(monitor_icon);
        mod_prop_text.push_str(", NyaZygisk ");
        mod_prop_text.push_str(abi_pretty);
        mod_prop_text.push_str(": ");
        mod_prop_text.push_str(abi_icon);
        mod_prop_text.push_str("] ");
        mod_prop_text.push_str(&self.post_section);
        if !self.post_section.ends_with('\n') {
            mod_prop_text.push('\n');
        }

        let mut full_status = String::with_capacity(512);
        full_status.push_str(&mod_prop_text);
        full_status.push_str("monitor_status=");
        match tracing_state {
            MonitorTracingState::Tracing => {
                full_status.push_str(if backend == MonitorBackendKind::Agent {
                    "agent"
                } else {
                    "tracing"
                });
            }
            MonitorTracingState::Stopping | MonitorTracingState::Stopped => {
                full_status.push_str("stopped");
            }
            MonitorTracingState::Exiting => {
                full_status.push_str("exited");
            }
        }
        if tracing_state != MonitorTracingState::Tracing && !stop_reason.is_empty() {
            full_status.push_str("\nmonitor_stop_reason=");
            full_status.push_str(stop_reason);
        }
        full_status.push('\n');
        self.write_abi_section(&mut full_status, tracing_state, abi_status);
        full_status.push('\n');

        if full_status == self.last_written_status {
            return;
        }
        self.last_written_status.clone_from(&full_status);

        if let Err(e) = atomic_write_file(&self.runtime_prop_path, full_status.as_bytes(), 0o644) {
            log::error!(
                "Failed to write runtime module.prop {}: {}",
                self.runtime_prop_path.display(),
                e
            );
        }

        let mut write_installed = true;
        if let Some(init_code) = self.initial_version_code
            && let Some(disk_code) = read_disk_version_code(&self.installed_prop_path)
            && disk_code > init_code
        {
            log::info!(
                "module.prop updated by external installer (disk: {} > memory: {}); skip overwriting",
                disk_code,
                init_code
            );
            write_installed = false;
        }

        if write_installed
            && let Err(e) =
                atomic_write_file(&self.installed_prop_path, mod_prop_text.as_bytes(), 0o644)
        {
            log::error!(
                "Failed to write installed module.prop {}: {}",
                self.installed_prop_path.display(),
                e
            );
        }
    }

    fn write_abi_section(
        &self,
        out: &mut String,
        tracing_state: MonitorTracingState,
        daemon_status: &AbiStatus,
    ) {
        if !daemon_status.supported {
            return;
        }
        out.push_str("zygote_");
        out.push_str(self.abi_name);
        out.push_str("_status=");
        if tracing_state != MonitorTracingState::Tracing {
            out.push_str("unknown");
        } else if daemon_status.zygote_injected {
            out.push_str("injected");
        } else {
            out.push_str("not_injected");
        }
        out.push_str("\ndaemon_");
        out.push_str(self.abi_name);
        out.push_str("_status=");
        if tracing_state == MonitorTracingState::Exiting {
            out.push_str("exited");
        } else if daemon_status.daemon_running {
            out.push_str("running");
            if !daemon_status.daemon_info.is_empty() {
                out.push('\n');
                out.push_str(&daemon_status.daemon_info);
            }
        } else {
            out.push_str("crashed");
            if !daemon_status.daemon_error_info.is_empty() {
                out.push_str("\ndaemon_");
                out.push_str(self.abi_name);
                out.push_str("_error=");
                out.push_str(&daemon_status.daemon_error_info);
            }
        }
    }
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

    #[test]
    fn formats_status_and_protects_newer_installer_version_code() {
        let dir = std::env::temp_dir().join(format!("nya_status_test_{}", std::process::id()));
        let work = dir.join("work");
        let moddir = dir.join("mod");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&moddir).unwrap();

        fs::write(
            moddir.join("module.prop"),
            "id=zygisksu\n\
             name=NyaZygisk\n\
             version=v2.7\n\
             versionCode=437\n\
             description=[Monitor: NO, NyaZygisk 64-bit: NO] Zygote injection with ptrace.\n\
             updateJson=https://example.com/u.json\n",
        )
        .unwrap();

        let mut tracker = StatusTracker::load(&work, &moddir, true).unwrap();
        let abi = AbiStatus {
            supported: true,
            zygote_injected: true,
            daemon_running: true,
            daemon_pid: 4242,
            daemon_info: "modules_count=2".to_string(),
            daemon_error_info: String::new(),
        };
        tracker.update(
            MonitorTracingState::Tracing,
            MonitorBackendKind::Agent,
            "",
            &abi,
        );

        let runtime = fs::read_to_string(work.join("module.prop")).unwrap();
        assert!(runtime.contains(
            "description=[Monitor: OK, NyaZygisk 64-bit: OK] Zygote injection with ptrace.\n"
        ));
        assert!(runtime.contains("monitor_status=agent\n"));
        assert!(runtime.contains("zygote_64_status=injected\n"));
        assert!(runtime.contains("daemon_64_status=running\nmodules_count=2\n"));

        // Simulate external installer writing versionCode=500 -> installed module.prop must not be overwritten.
        fs::write(
            moddir.join("module.prop"),
            "id=zygisksu\nversionCode=500\ndescription=Freshly upgraded\n",
        )
        .unwrap();
        tracker.update(
            MonitorTracingState::Stopped,
            MonitorBackendKind::Agent,
            "user requested",
            &abi,
        );
        let installed_after = fs::read_to_string(moddir.join("module.prop")).unwrap();
        assert!(installed_after.contains("versionCode=500"));
        assert!(installed_after.contains("description=Freshly upgraded"));

        let runtime_after = fs::read_to_string(work.join("module.prop")).unwrap();
        assert!(runtime_after.contains("monitor_status=stopped\nmonitor_stop_reason=user requested\n"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_prefers_module_prop_orig_when_version_code_matches_and_never_modifies_it() {
        let dir = std::env::temp_dir().join(format!("nya_status_orig_test_{}", std::process::id()));
        let work = dir.join("work");
        let moddir = dir.join("mod");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&moddir).unwrap();

        let orig_content = "id=zygisksu\nversion=v2.7.2\nversionCode=490\ndescription=Clean original description.\n";
        fs::write(moddir.join("module.prop.orig"), orig_content).unwrap();
        fs::write(
            moddir.join("module.prop"),
            "id=zygisksu\nversion=v2.7.2\nversionCode=490\ndescription=[Monitor: NO] Corrupted\n",
        )
        .unwrap();

        let mut tracker = StatusTracker::load(&work, &moddir, true).unwrap();
        let abi = AbiStatus {
            supported: true,
            zygote_injected: true,
            daemon_running: true,
            daemon_pid: 100,
            daemon_info: String::new(),
            daemon_error_info: String::new(),
        };
        tracker.update(
            MonitorTracingState::Tracing,
            MonitorBackendKind::Agent,
            "",
            &abi,
        );

        let installed = fs::read_to_string(moddir.join("module.prop")).unwrap();
        assert!(installed.contains("description=[Monitor: OK, NyaZygisk 64-bit: OK] Clean original description.\n"));
        // module.prop.orig must never be modified.
        assert_eq!(
            fs::read_to_string(moddir.join("module.prop.orig")).unwrap(),
            orig_content
        );

        // If module.prop has a newer versionCode than module.prop.orig, prefer module.prop.
        fs::write(
            moddir.join("module.prop"),
            "id=zygisksu\nversion=v2.7.3\nversionCode=500\ndescription=Newer version desc.\n",
        )
        .unwrap();
        let mut tracker2 = StatusTracker::load(&work, &moddir, true).unwrap();
        tracker2.update(
            MonitorTracingState::Tracing,
            MonitorBackendKind::Agent,
            "",
            &abi,
        );
        let installed2 = fs::read_to_string(moddir.join("module.prop")).unwrap();
        assert!(installed2.contains("versionCode=500"));
        assert!(installed2.contains("Newer version desc."));

        let _ = fs::remove_dir_all(&dir);
    }
}
