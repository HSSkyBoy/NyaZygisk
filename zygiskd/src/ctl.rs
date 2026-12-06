#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! `ctl` and `status` CLI client commands over `<work_dir>/init_monitor` and `<work_dir>/module.prop`.

use crate::constants::{MONITOR_SOCKET_NAME, MonitorCommand, RearmResult};
use crate::monitor::proc_utils::get_tracer_pid;
use rustix::fd::AsRawFd;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType, bind, connect,
    recv, sendto, socket_with,
};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

const CTL_RETRIES: u32 = 10;
const CTL_RETRY_DELAY: Duration = Duration::from_millis(200);
const REARM_REPLY_TIMEOUT_MS: i32 = 3000;
const WAIT_MONITOR_RETRIES: u32 = 250;
const WAIT_MONITOR_STEP: Duration = Duration::from_millis(20);

pub fn monitor_socket_path(work_dir: &Path) -> PathBuf {
    work_dir.join(MONITOR_SOCKET_NAME)
}

/// Reports whether a monitor is currently bound to `<work_dir>/init_monitor`.
pub fn monitor_is_running(work_dir: &Path) -> bool {
    let sock_path = monitor_socket_path(work_dir);
    let Ok(addr) = SocketAddrUnix::new(&sock_path) else {
        return false;
    };
    let Ok(sock) = socket_with(
        AddressFamily::UNIX,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    ) else {
        return false;
    };
    connect(&sock, &addr).is_ok()
}

/// Polls until `<work_dir>/init_monitor` is bound (up to 5 seconds).
pub fn wait_for_monitor(work_dir: &Path) -> bool {
    for _ in 0..WAIT_MONITOR_RETRIES {
        if monitor_is_running(work_dir) {
            return true;
        }
        thread::sleep(WAIT_MONITOR_STEP);
    }
    false
}

/// Sends a 4-byte `MonitorCommand` datagram to `<work_dir>/init_monitor` with bounded retries.
pub fn send_control_command(work_dir: &Path, cmd: MonitorCommand, quiet: bool) -> bool {
    let sock_path = monitor_socket_path(work_dir);
    let Ok(addr) = SocketAddrUnix::new(&sock_path) else {
        if !quiet {
            eprintln!("error: control socket path too long: {}", sock_path.display());
        }
        return false;
    };
    let payload = (cmd as i32).to_ne_bytes();

    for attempt in 0..CTL_RETRIES {
        if attempt > 0 {
            thread::sleep(CTL_RETRY_DELAY);
        }
        let sock = match socket_with(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            None,
        ) {
            Ok(s) => s,
            Err(e) => {
                if !quiet {
                    eprintln!("socket: {}", io::Error::from(e));
                }
                continue;
            }
        };

        match sendto(&sock, &payload, SendFlags::empty(), &addr) {
            Ok(n) if n == payload.len() => {
                if !quiet {
                    println!("command sent");
                }
                return true;
            }
            Ok(n) => {
                if !quiet {
                    eprintln!("send {} != {}", n, payload.len());
                }
                return false;
            }
            Err(err)
                if err == rustix::io::Errno::NOENT || err == rustix::io::Errno::CONNREFUSED =>
            {
                continue;
            }
            Err(err) => {
                if !quiet {
                    eprintln!("send: {}", io::Error::from(err));
                }
                return false;
            }
        }
    }

    if !quiet {
        eprintln!("error: no monitor is listening on the control socket");
    }
    false
}

/// Sends `MonitorCommand::Rearm` from an abstract reply socket and waits up to 3s for the 1-byte `RearmResult`.
pub fn send_rearm_command(work_dir: &Path, quiet: bool) -> Option<RearmResult> {
    let sock_path = monitor_socket_path(work_dir);
    let Ok(addr) = SocketAddrUnix::new(&sock_path) else {
        if !quiet {
            eprintln!("error: control socket path too long: {}", sock_path.display());
        }
        return None;
    };
    let payload = (MonitorCommand::Rearm as i32).to_ne_bytes();

    for attempt in 0..CTL_RETRIES {
        if attempt > 0 {
            thread::sleep(CTL_RETRY_DELAY);
        }
        let sock = match socket_with(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            None,
        ) {
            Ok(s) => s,
            Err(e) => {
                if !quiet {
                    eprintln!("socket: {}", io::Error::from(e));
                }
                continue;
            }
        };

        let local_name = format!("nyazygisk_ctl_{}_{}", std::process::id(), attempt);
        let local_addr = match SocketAddrUnix::new_abstract_name(local_name.as_bytes()) {
            Ok(a) => a,
            Err(e) => {
                if !quiet {
                    eprintln!("abstract addr: {}", io::Error::from(e));
                }
                return None;
            }
        };
        if let Err(e) = bind(&sock, &local_addr) {
            if !quiet {
                eprintln!("bind: {}", io::Error::from(e));
            }
            continue;
        }

        match sendto(&sock, &payload, SendFlags::empty(), &addr) {
            Ok(n) if n == payload.len() => {}
            Ok(n) => {
                if !quiet {
                    eprintln!("send {} != {}", n, payload.len());
                }
                return None;
            }
            Err(err)
                if err == rustix::io::Errno::NOENT || err == rustix::io::Errno::CONNREFUSED =>
            {
                continue;
            }
            Err(err) => {
                if !quiet {
                    eprintln!("send: {}", io::Error::from(err));
                }
                return None;
            }
        }

        let mut pfd = libc::pollfd {
            fd: sock.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = loop {
            // SAFETY: Single valid `pollfd` on stack.
            let r = unsafe { libc::poll(&raw mut pfd, 1, REARM_REPLY_TIMEOUT_MS) };
            if r == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break r;
        };

        if ready > 0 && (pfd.revents & libc::POLLIN) != 0 {
            let mut reply = [RearmResult::Failed as u8];
            if let Ok((1, _)) = recv(&sock, &mut reply, RecvFlags::empty())
                && let Ok(parsed) = RearmResult::try_from(reply[0])
            {
                if !quiet {
                    println!("rearm: {}", parsed.as_str());
                }
                return Some(parsed);
            }
            if !quiet {
                eprintln!("error: invalid rearm reply from monitor");
            }
            return None;
        }

        if !quiet {
            eprintln!("error: timed out waiting for rearm reply");
        }
        return None;
    }

    if !quiet {
        eprintln!("error: no monitor is listening on the control socket");
    }
    None
}

/// Entry point for `ctl <start|stop|detach|exit|rearm|wait>`.
pub fn handle_ctl(work_dir: &Path, action: Option<&str>) -> i32 {
    let Some(act) = action else {
        eprintln!("error: ctl command requires an action (start|stop|detach|exit|rearm|wait)");
        return 1;
    };

    if act == "wait" {
        return if wait_for_monitor(work_dir) { 0 } else { 1 };
    }

    println!("sending control command: '{act}'");
    if act == "rearm" {
        return match send_rearm_command(work_dir, false) {
            Some(res) if res != RearmResult::Failed => 0,
            _ => 1,
        };
    }

    let cmd = match act {
        "start" => MonitorCommand::Start,
        "stop" => MonitorCommand::Stop,
        "detach" => MonitorCommand::Detach,
        "exit" => MonitorCommand::Exit,
        _ => {
            eprintln!("error: unknown ctl action: '{act}'");
            return 1;
        }
    };

    if send_control_command(work_dir, cmd, false) {
        0
    } else {
        1
    }
}

/// Entry point for `status`.
pub fn handle_status(work_dir: &Path) -> i32 {
    let prop_path = work_dir.join("module.prop");
    let Ok(content) = fs::read_to_string(&prop_path) else {
        println!("NyaZygisk: not running (missing {})", prop_path.display());
        return 1;
    };

    println!(
        "monitor_socket={}",
        if monitor_is_running(work_dir) {
            "alive"
        } else {
            "dead"
        }
    );
    println!("init_tracer_pid={}", get_tracer_pid(1));

    for line in content.lines() {
        if line.starts_with("version=")
            || line.starts_with("versionCode=")
            || line.starts_with("description=")
            || line.starts_with("monitor_status=")
            || line.starts_with("monitor_stop_reason=")
            || line.starts_with("zygote_")
            || line.starts_with("daemon_")
        {
            println!("{line}");
        }
    }
    0
}
