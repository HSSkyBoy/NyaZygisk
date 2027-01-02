// src/main.rs

//! Main entry point for the NeoZygisk daemon and its companion processes.
//!
//! # Zygiskd Architecture Overview
//!
//! The daemon, injected applications, and companion processes are all distinct,
//! separate processes. This diagram shows their interactions over time, focusing
//! on how a direct connection is brokered between an App and a Companion.
//!
//! ```ascii
//!                                   Zygiskd Architecture
//!
//! +---------------------------+                                 +-----------------------------+
//! |      Zygiskd Daemon       |                                 |    App Process (Injected)   |
//! +---------------------------+                                 +-----------------------------+
//! |                           |                                 |                             |
//! | 1. Scans /data/adb/modules|                                 |                             |
//! |    & creates sealed memfd |                                 |                             |
//! |                           |                                 |                             |
//! | 2. Listens on Unix socket |                                 |                             |
//! |  (abstract 32-hex sock)   |                                 |                             |
//! |                           | <-[ 3.    Zygisk connects   ]-- |                             |
//! |                           |                                 |                             |
//! |                           | <-[ 4.  Requests module FDs ]-- |                             |
//! |                           |                                 |                             |
//! |                           | --[ 5.     Sends memfd      ]-> |                             |
//! |                           |                                 |   6. `dlopen`(memfd) &      |
//! |                           |                                 |     runs module code        |
//! |                           |                                 |                             |
//! |                           | <-[ 7. Requests companion   ]-- | (Using its existing socket) |
//! |                           |                                 |                             |
//! | 8. `fork()` & `exec()`s a |                                 |                             |
//! |    new Companion process. -----------------+                |                             |
//! |           |               |                |                |                             |
//! +-----------|---------------+                |                +-----------------------------+
//!             |                                |                                ^
//!             v                                |                                |
//! +---------------------------+                |                                |
//! |     Companion Process     |                |                                |
//! +---------------------------+                |                                |
//! |                           |                V                                |
//! | <-[ 9. HANDOFF: Daemon  ]-+ (Zygiskd acts as broker, passing the FD)        |
//! |    [ passes the App's   ] |                                                 |
//! |    [ connection FD here.] |                                                 |
//! |                           |                                                 |
//! | <=======================[ 10. Direct connection is now live ]===============+
//! |                         [   using the App's original socket.]
//! |                         [   The daemon is out of the loop.  ]
//! +---------------------------+
//!
//! ```
//!
//! ## Key Steps:
//!
//! 1.  **Scan & Load:** On startup, `zygiskd` discovers modules in `/data/adb/modules`.
//! 2.  **Create Sealed Memfd:** It reads each module's library into a secure, immutable in-memory file (`memfd`).
//! 3.  **Listen & Connect:** The daemon listens on a Unix socket. Zygisk code injected into a newly started application process connects to this socket.
//! 4.  **Request Module FDs:** The app asks the daemon for the file descriptors of all active modules.
//! 5.  **Sends Lib (memfd):** The daemon securely sends the sealed `memfd`s to the app via File Descriptor Passing.
//! 6.  **Load & Run:** The app process uses `dlopen` on the received file descriptor to load the module's code into its own memory space and execute it.
//! 7.  **Request Companion:** If needed, the module code running inside the app asks the daemon to spawn its dedicated companion process. This request is sent over its **existing socket connection**.
//! 8.  **Spawn Companion:** The daemon forks and executes itself to create a new companion process.
//! 9.  **Connection Handoff:** This is the critical brokering step. The daemon takes the **file descriptor** from the app's original connection and securely **passes this FD to the new companion process** over a private control socket.
//! 10. **Direct Connection:** The companion receives the file descriptor and now holds the other end of the app's original socket. It can now communicate directly with the app. The daemon's brokering job is complete, and it is no longer involved in their conversation. This handoff is efficient and seamless from the app's perspective.
//!
//! This binary has multiple modes of operation based on its command-line arguments:
//! - No arguments: Starts the main `zygiskd` daemon, taking its work directory
//!   from the `TMP_PATH` environment variable.
//! - `--workdir <path>`: Starts the main `zygiskd` daemon with an explicit work
//!   directory, bypassing the `TMP_PATH` environment variable.
//! - `companion <fd>`: Starts a companion process for a Zygisk module.
//! - `version`: Prints the daemon version.
//! - `root`: Detects and prints the current root implementation.

mod companion;
mod constants;
mod ctl;
mod dl;
mod exclude;
mod integrity;
mod monitor;
mod mount;
mod root_impl;
mod stage;
mod utils;
mod zn_companion;
mod zn_config;
mod zygiskd;

use crate::constants::{DEFAULT_WORK_DIR, ZKSU_VERSION};
use anyhow::Context;
use log::error;
use std::path::Path;

/// Initializes the Android logger with a specific tag.
fn init_android_logger(tag: &str) {
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(constants::MAX_LOG_LEVEL)
            .with_tag(tag),
    );
}

fn select_log_tag<'a>(process_name: &'a str, subcmd: Option<&str>) -> &'a str {
    match subcmd {
        Some("monitor") => lp_select!("zygisk-monitor32", "zygisk-monitor64"),
        Some("nsdaemon") => lp_select!("zygisk-ns32", "zygisk-ns64"),
        Some("ctl" | "status") => "zygisk-ctl",
        Some("stage") => "zygisk-stage",
        _ => process_name,
    }
}

/// Parses command-line arguments and dispatches to the correct logic.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg0 = args.first().map(String::as_str).unwrap_or("zygiskd");
    let process_name = arg0.rsplit('/').next().unwrap_or("zygiskd");

    let (workdir_opt, rest): (Option<&str>, &[String]) =
        if args.get(1).map(String::as_str) == Some("--workdir") {
            let Some(dir) = args.get(2).map(String::as_str) else {
                init_android_logger(process_name);
                error!(
                    "Usage: zygiskd [--workdir <path>] [monitor | nsdaemon <fd> [init|respawn] | stage <name> | ctl <action> | status | companion <fd> | zn-companion <lib> <fd> | version | root]"
                );
                std::process::exit(1);
            };
            (Some(dir), args.get(3..).unwrap_or(&[]))
        } else {
            (None, args.get(1..).unwrap_or(&[]))
        };

    let subcmd = rest.first().map(String::as_str);
    init_android_logger(select_log_tag(process_name, subcmd));
    utils::hide_cmdline();

    let effective_workdir = Path::new(workdir_opt.unwrap_or(DEFAULT_WORK_DIR));

    match subcmd {
        None => {
            if let Err(e) = main_daemon_entry(workdir_opt) {
                error!("Zygiskd daemon failed: {:?}", e);
                std::process::exit(1);
            }
        }
        Some("monitor") => {
            let code = monitor::run_monitor(effective_workdir);
            if code != 0 {
                std::process::exit(code);
            }
        }
        Some("nsdaemon") => {
            if let Some(fd_str) = rest.get(1) {
                match fd_str.parse::<std::os::fd::RawFd>() {
                    Ok(fd) if fd >= 0 => {
                        let mode = mount::NsDaemonMode::from_arg(rest.get(2).map(String::as_str));
                        mount::run_nsdaemon(fd, mode)
                    }
                    _ => {
                        error!("nsdaemon: invalid control fd '{}'", fd_str);
                        std::process::exit(1);
                    }
                }
            } else {
                error!("nsdaemon: missing control fd argument");
                std::process::exit(1);
            }
        }
        Some("stage") => {
            let stage_name = rest.get(1).map(String::as_str);
            let code = stage::handle_stage(effective_workdir, stage_name);
            if code != 0 {
                std::process::exit(code);
            }
        }
        Some("ctl") => {
            let action = rest.get(1).map(String::as_str);
            let code = ctl::handle_ctl(effective_workdir, action);
            if code != 0 {
                std::process::exit(code);
            }
        }
        Some("status") => {
            let code = ctl::handle_status(effective_workdir);
            if code != 0 {
                std::process::exit(code);
            }
        }
        Some("companion") => {
            if let Some(fd_str) = rest.get(1) {
                if let Ok(fd) = fd_str.parse::<std::os::fd::RawFd>()
                    && fd >= 0
                {
                    companion::entry(fd);
                } else {
                    error!("Companion: Invalid file descriptor provided.");
                    std::process::exit(1);
                }
            } else {
                error!("Companion: Missing file descriptor argument.");
                std::process::exit(1);
            }
        }
        Some("zn-companion") => match (rest.get(1), rest.get(2)) {
            (Some(lib_path), Some(fd_str)) => {
                if let Ok(fd) = fd_str.parse::<std::os::fd::RawFd>()
                    && fd >= 0
                {
                    zn_companion::entry(lib_path, fd);
                } else {
                    error!("ZN companion: Invalid file descriptor provided.");
                    std::process::exit(1);
                }
            }
            _ => {
                error!("ZN companion: Missing lib_path or fd argument.");
                std::process::exit(1);
            }
        },
        Some("version") => {
            println!("NyaZygisk daemon {}", ZKSU_VERSION);
        }
        Some("root") => {
            root_impl::setup();
            println!("Detected root implementation: {:?}", root_impl::get());
        }
        Some(unknown) => {
            error!("Unknown argument '{}'", unknown);
            eprintln!("error: unknown argument '{}'", unknown);
            std::process::exit(1);
        }
    }
}

/// The main entry point for the Zygisk daemon.
/// It sets up the environment and launches the core daemon logic.
fn main_daemon_entry(tmp_path: Option<&str>) -> anyhow::Result<()> {
    let self_exe = std::env::current_exe()
        .ok()
        .or_else(|| std::env::args().next().map(std::path::PathBuf::from))
        .context("Failed to determine daemon executable path")?;
    // Do not hold the module directory as the working directory. It is inherited from the
    // monitor, and it does not survive a reinstall: ksud's boot-time update path deletes
    // the live directory before renaming the staged one in, while a hot install renames it
    // into a trash directory that the next boot deletes. The first leaves this process on a
    // deleted inode, which then breaks every later attempt to save and restore the cwd
    // across setns; the second leaves it silently pointing at the retired copy. Nothing
    // here needs it: the module path is absolute.
    std::env::set_current_dir("/").context("Failed to change to the root directory")?;
    // We must be in the root mount namespace to function correctly.
    mount::switch_mount_namespace(1)?;
    // Detect and globally set the root implementation.
    root_impl::setup();
    log::info!("Current root implementation: {:?}", root_impl::get());
    // NyaZygisk owns mount cleanup for app processes. Keep the root solution from
    // performing the same work independently before our namespace policy runs.
    root_impl::take_over_umount();
    zygiskd::main(tmp_path, self_exe)
}
