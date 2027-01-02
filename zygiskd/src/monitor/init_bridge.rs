#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Frozen binary protocol and credential-authenticated abstract socket receiver for `libsys_bridge.so`.
//! Wire protocol and credential-authenticated datagram design based on XiaoTong6666/NeoZygisk.

use rustix::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use rustix::net::{
    AddressFamily, SendFlags, SocketAddrAny, SocketAddrUnix, SocketFlags, SocketType, bind, sendto,
    socket_with, sockopt,
};
use std::io;
use std::mem::{offset_of, size_of};

pub const MAGIC: u32 = 0x5342_4556; // "SBEV"
pub const VERSION: u16 = 1;
pub const CONTROL_PROCEED: u8 = 0;

const SELINUX_ENFORCE_PATH: &str = "/sys/fs/selinux/enforce";
const INIT_SECURITY_CONTEXT: &str = "u:r:init:s0";
const SO_PASSSEC_OPT: libc::c_int = libc::SO_PASSSEC;
const SCM_SECURITY_CMSG: libc::c_int = 3;

#[repr(C, align(16))]
struct AlignedCmsgBuf([u8; 512]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum EventKind {
    BeforeExec = 1,
    /// Retained for hot-install compatibility with earlier resident bridges.
    ChildReaped = 2,
}

impl EventKind {
    pub const fn from_raw(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::BeforeExec),
            2 => Some(Self::ChildReaped),
            _ => None,
        }
    }
}

/// Wire packet sent by `libsys_bridge.so` over the abstract UNIX datagram socket.
/// Frozen layout: `libsys_bridge.so` remains resident in PID 1 across hot installs.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub magic: u32,
    pub version: u16,
    pub kind: u16,
    pub pid: i32,
    pub status: i32,
    pub path: [u8; 128],
}

const _: () = {
    assert!(size_of::<Event>() == 144);
    assert!(offset_of!(Event, magic) == 0);
    assert!(offset_of!(Event, version) == 4);
    assert!(offset_of!(Event, kind) == 6);
    assert!(offset_of!(Event, pid) == 8);
    assert!(offset_of!(Event, status) == 12);
    assert!(offset_of!(Event, path) == 16);
};

#[derive(Debug, Clone)]
pub enum VerifiedInitEvent {
    BeforeExec {
        pid: i32,
        path: String,
        peer: Option<SocketAddrAny>,
    },
    ChildReaped {
        pid: i32,
        status: i32,
    },
}

/// Selects the abstract event socket name (without the leading NUL byte):
/// - v2.7.1+: prefix-free 32-hex domain-separated FNV-1a (`ev0a`/`ev0b`) with per-boot salt.
/// - legacy hot-install compat: `sb_ev_<16 lowercase hex>` when a pre-v2.7.1 `libsys_bridge.so`
///   is already resident in PID 1 from earlier in the current boot.
pub fn select_event_socket_name(workdir: &str, salt: &str, use_legacy: bool) -> String {
    if use_legacy {
        crate::utils::legacy_init_bridge_socket_name(workdir)
    } else {
        crate::utils::init_bridge_socket_name_with_salt(workdir, salt)
    }
}

fn write_sockcreate_once(primary: &std::path::Path, fallback: &std::path::Path, val: &[u8]) -> io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(primary)
        .or_else(|_| std::fs::OpenOptions::new().write(true).open(fallback))?;
    io::Write::write_all(&mut file, val)
}

struct SockcreateResetGuard {
    primary: std::path::PathBuf,
    fallback: std::path::PathBuf,
    armed: bool,
}

impl SockcreateResetGuard {
    fn reset_now(&mut self) -> io::Result<()> {
        if !self.armed {
            return Ok(());
        }
        self.armed = false;
        write_sockcreate_once(&self.primary, &self.fallback, b"\n")
    }
}

impl Drop for SockcreateResetGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            let _ = write_sockcreate_once(&self.primary, &self.fallback, b"\n");
        }
    }
}

fn parse_selinux_enforce(content: &str) -> bool {
    content.trim() == "1"
}

fn is_selinux_enforcing() -> bool {
    std::fs::read_to_string(SELINUX_ENFORCE_PATH)
        .map(|s| parse_selinux_enforce(&s))
        .unwrap_or(false)
}

fn normalize_scm_security(raw: &[u8]) -> String {
    let trimmed = match raw.iter().position(|&b| b == 0) {
        Some(pos) => raw.get(..pos).unwrap_or(&[]),
        None => raw,
    };
    String::from_utf8_lossy(trimmed).into_owned()
}

fn is_allowed_before_exec_security_context(sec_ctx: Option<&str>, selinux_enforcing: bool) -> bool {
    if sec_ctx == Some(INIT_SECURITY_CONTEXT) {
        return true;
    }
    !selinux_enforcing
}

fn decode_peer_unix_addr(storage: &libc::sockaddr_un, namelen: libc::socklen_t) -> Option<SocketAddrAny> {
    let sun_path_offset = offset_of!(libc::sockaddr_un, sun_path);
    let len = namelen as usize;
    if len <= sun_path_offset || storage.sun_family as libc::c_int != libc::AF_UNIX {
        return None;
    }
    let path_len = (len - sun_path_offset).min(storage.sun_path.len());
    // SAFETY: `sun_path` is a fixed-size byte/char array inside `storage` and `path_len <= sun_path.len()`.
    let path_bytes = unsafe {
        std::slice::from_raw_parts(storage.sun_path.as_ptr().cast::<u8>(), path_len)
    };
    if path_bytes.first() == Some(&0) {
        let abs_name = path_bytes.get(1..).unwrap_or(&[]);
        SocketAddrUnix::new_abstract_name(abs_name)
            .ok()
            .map(SocketAddrAny::from)
    } else {
        let nul = path_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(path_bytes.len());
        let name = path_bytes.get(..nul).unwrap_or(&[]);
        SocketAddrUnix::new(name).ok().map(SocketAddrAny::from)
    }
}

/// Binds the non-blocking abstract `AF_UNIX` `SOCK_DGRAM` event receiver with `SO_PASSCRED`
/// and `SO_PASSSEC`.
/// On SELinux-enforcing Android systems, labels the socket `u:r:init:s0` via `sockcreate` so
/// PID 1 and its pre-exec children can `sendto` it without requiring custom SEPolicy rules.
pub fn bind_abstract_event_socket(
    workdir: &str,
    salt: &str,
    use_legacy: bool,
) -> io::Result<OwnedFd> {
    let name = select_event_socket_name(workdir, salt, use_legacy);
    let addr = SocketAddrUnix::new_abstract_name(name.as_bytes()).map_err(io::Error::from)?;

    let tid = rustix::thread::gettid().as_raw_nonzero();
    let mut guard = SockcreateResetGuard {
        primary: std::path::PathBuf::from("/proc/thread-self/attr/sockcreate"),
        fallback: std::path::PathBuf::from(format!("/proc/self/task/{tid}/attr/sockcreate")),
        armed: false,
    };

    let enforcing = is_selinux_enforcing();
    match write_sockcreate_once(
        &guard.primary,
        &guard.fallback,
        INIT_SECURITY_CONTEXT.as_bytes(),
    ) {
        Ok(()) => {
            guard.armed = true;
        }
        Err(e) if enforcing => return Err(e),
        Err(e) => {
            log::debug!(
                "best-effort sockcreate={} skipped on non-enforcing kernel: {}",
                INIT_SECURITY_CONTEXT,
                e
            );
        }
    }

    let sock_res = socket_with(
        AddressFamily::UNIX,
        SocketType::DGRAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .map_err(io::Error::from);

    let reset_res = guard.reset_now();
    let sock = sock_res?;
    if enforcing {
        reset_res?;
    } else if let Err(e) = reset_res {
        log::warn!("failed to reset sockcreate on non-enforcing kernel: {}", e);
    }

    sockopt::set_socket_passcred(&sock, true).map_err(io::Error::from)?;
    let passsec: libc::c_int = 1;
    // SAFETY: `sock` is a valid AF_UNIX socket fd and `passsec` is a valid `c_int`.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PASSSEC_OPT,
            (&raw const passsec).cast::<libc::c_void>(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if enforcing {
            return Err(err);
        }
        log::warn!(
            "setsockopt(SO_PASSSEC) failed on non-enforcing kernel: {}",
            err
        );
    }

    bind(&sock, &addr).map_err(io::Error::from)?;
    Ok(sock)
}

/// Outcome of attempting to read a single datagram from the abstract event socket.
pub enum RecvPoll {
    /// Socket queue is empty (`EAGAIN` / `EWOULDBLOCK`).
    Empty,
    /// Datagram was read and discarded (invalid size/magic/credentials). Caller should keep draining.
    Ignored,
    /// Verified lifecycle event ready for handling.
    Event(VerifiedInitEvent),
}

fn decode_event_path(raw: &[u8; 128]) -> String {
    let nul_pos = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let path_slice = raw.get(..nul_pos).unwrap_or(&[]);
    String::from_utf8_lossy(path_slice).into_owned()
}

/// Reads and authenticates one non-blocking datagram from `sock`.
pub fn recv_verified_event<F>(sock: BorrowedFd<'_>, ppid_of: F) -> io::Result<RecvPoll>
where
    F: Fn(i32) -> i32,
{
    let mut raw_event = [0u8; size_of::<Event>()];
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 512]);

    let (peer_addr, cred_opt, sec_opt) = loop {
        let mut peer_storage: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: raw_event.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: raw_event.len(),
        };
        let mut msghdr: libc::msghdr = unsafe { std::mem::zeroed() };
        msghdr.msg_name = (&raw mut peer_storage).cast::<libc::c_void>();
        msghdr.msg_namelen = size_of::<libc::sockaddr_un>() as libc::socklen_t;
        msghdr.msg_iov = &raw mut iov;
        msghdr.msg_iovlen = 1;
        msghdr.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
        msghdr.msg_controllen = cmsg_buf.0.len() as _;

        // SAFETY: `sock` is a valid AF_UNIX socket fd and all buffers in `msghdr` remain live.
        let n = unsafe {
            libc::recvmsg(
                sock.as_raw_fd(),
                &raw mut msghdr,
                libc::MSG_DONTWAIT | libc::MSG_TRUNC | libc::MSG_CMSG_CLOEXEC,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => return Ok(RecvPoll::Empty),
                _ => return Err(err),
            }
        }

        // Walk cmsgs before any early return so unexpected `SCM_RIGHTS` FDs are always closed.
        let mut cred_opt: Option<libc::ucred> = None;
        let mut sec_opt: Option<String> = None;
        let mut closed_rights_fds = 0usize;
        // SAFETY: `CMSG_FIRSTHDR`/`CMSG_NXTHDR` walk kernel-populated cmsgs within `cmsg_buf`.
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msghdr) };
        let hdr_len = unsafe { libc::CMSG_LEN(0) } as usize;
        while !cmsg.is_null() {
            let hdr = unsafe { *cmsg };
            let cmsg_len = hdr.cmsg_len as usize;
            if hdr.cmsg_level == libc::SOL_SOCKET && cmsg_len >= hdr_len {
                let data_len = cmsg_len - hdr_len;
                let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
                if hdr.cmsg_type == libc::SCM_RIGHTS {
                    let raw_fds = unsafe { std::slice::from_raw_parts(data_ptr, data_len) };
                    for chunk in raw_fds.chunks_exact(size_of::<libc::c_int>()) {
                        let fd =
                            unsafe { std::ptr::read_unaligned(chunk.as_ptr().cast::<libc::c_int>()) };
                        if fd >= 0 {
                            // SAFETY: `fd` was just installed into this process by `SCM_RIGHTS`.
                            unsafe {
                                libc::close(fd);
                            }
                            closed_rights_fds += 1;
                        }
                    }
                } else if hdr.cmsg_type == libc::SCM_CREDENTIALS
                    && data_len >= size_of::<libc::ucred>()
                {
                    let ucred = unsafe { std::ptr::read_unaligned(data_ptr.cast::<libc::ucred>()) };
                    cred_opt = Some(ucred);
                } else if hdr.cmsg_type == SCM_SECURITY_CMSG && data_len > 0 {
                    let raw_sec = unsafe { std::slice::from_raw_parts(data_ptr, data_len) };
                    sec_opt = Some(normalize_scm_security(raw_sec));
                }
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(&raw const msghdr, cmsg) };
        }

        let bytes = n as usize;
        if bytes != size_of::<Event>()
            || (msghdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC)) != 0
            || closed_rights_fds > 0
        {
            log::warn!(
                "init bridge ignored malformed datagram (bytes={}, flags=0x{:x}, closed_rights_fds={})",
                bytes,
                msghdr.msg_flags,
                closed_rights_fds
            );
            return Ok(RecvPoll::Ignored);
        }

        let peer = decode_peer_unix_addr(&peer_storage, msghdr.msg_namelen);
        break (peer, cred_opt, sec_opt);
    };

    let Some(cred) = cred_opt else {
        log::warn!("init bridge ignored datagram without SCM_CREDENTIALS");
        return Ok(RecvPoll::Ignored);
    };

    // SAFETY: `Event` is `#[repr(C)]` POD of integer/byte arrays of exact size 144.
    let event: Event = unsafe { std::ptr::read_unaligned(raw_event.as_ptr().cast::<Event>()) };
    let cred_pid = cred.pid;
    let cred_uid = cred.uid;

    if event.magic != MAGIC || event.version != VERSION {
        log::warn!(
            "init bridge ignored packet with bad header (magic=0x{:x} version={} cred_pid={} cred_uid={})",
            event.magic,
            event.version,
            cred_pid,
            cred_uid
        );
        return Ok(RecvPoll::Ignored);
    }

    match EventKind::from_raw(event.kind) {
        Some(EventKind::BeforeExec) => {
            let path = decode_event_path(&event.path);
            let ppid = ppid_of(cred_pid);
            // Authenticate strictly on kernel-translated `SCM_CREDENTIALS` (`cred_pid`),
            // which remains valid even if the child entered `CLONE_NEWPID` where `event.pid != cred_pid`.
            if cred_pid > 1 && ppid == 1 {
                let enforcing = is_selinux_enforcing();
                if !is_allowed_before_exec_security_context(sec_opt.as_deref(), enforcing) {
                    log::warn!(
                        "init bridge ignored BeforeExec with unexpected SCM_SECURITY: cred_pid={} event_pid={} ppid={} uid={} sec_ctx={:?} path={}",
                        cred_pid,
                        event.pid,
                        ppid,
                        cred_uid,
                        sec_opt,
                        path
                    );
                    if let Some(ref peer) = peer_addr {
                        ack_proceed(sock, peer);
                    }
                    return Ok(RecvPoll::Ignored);
                }
                if sec_opt.as_deref() != Some(INIT_SECURITY_CONTEXT) {
                    log::warn!(
                        "init bridge BeforeExec missing/non-init SCM_SECURITY on non-enforcing kernel: cred_pid={} sec_ctx={:?}",
                        cred_pid,
                        sec_opt
                    );
                }
                if event.pid != cred_pid {
                    log::debug!(
                        "init bridge BeforeExec pid namespace translation: event_pid={} -> cred_pid={} ({})",
                        event.pid,
                        cred_pid,
                        path
                    );
                }
                Ok(RecvPoll::Event(VerifiedInitEvent::BeforeExec {
                    pid: cred_pid,
                    path,
                    peer: peer_addr,
                }))
            } else {
                log::warn!(
                    "init bridge ignored BeforeExec: cred_pid={} event_pid={} ppid={} uid={} path={}",
                    cred_pid,
                    event.pid,
                    ppid,
                    cred_uid,
                    path
                );
                // Immediately release rejected senders so a child waiting in `receive_control`
                // never stalls for 1000ms.
                if let Some(ref peer) = peer_addr {
                    ack_proceed(sock, peer);
                }
                Ok(RecvPoll::Ignored)
            }
        }
        Some(EventKind::ChildReaped) => {
            if cred_pid == 1 && cred_uid == 0 {
                Ok(RecvPoll::Event(VerifiedInitEvent::ChildReaped {
                    pid: event.pid,
                    status: event.status,
                }))
            } else {
                log::debug!(
                    "init bridge ignored ChildReaped: cred_pid={} cred_uid={} event_pid={}",
                    cred_pid,
                    cred_uid,
                    event.pid
                );
                Ok(RecvPoll::Ignored)
            }
        }
        None => {
            log::warn!(
                "init bridge ignored unknown event kind={} cred_pid={} cred_uid={}",
                event.kind,
                cred_pid,
                cred_uid
            );
            Ok(RecvPoll::Ignored)
        }
    }
}

/// Sends the 1-byte `Proceed` acknowledgement back to a `BeforeExec` child.
pub fn ack_proceed<Fd: AsFd>(sock: Fd, peer: &SocketAddrAny) {
    let buf = [CONTROL_PROCEED];
    let _ = sendto(sock, &buf, SendFlags::DONTWAIT, peer);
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
    fn fnv1a_abstract_socket_name_matches_cpp_protocol() {
        let salt = "0123456789abcdef0123456789abcdef";
        let v2_name = select_event_socket_name("/data/system_de/0/.nz", salt, false);
        assert_eq!(v2_name, "5fc64b7f5a92fdac5eb33bb080992757");
        assert_eq!(v2_name.len(), 32);
        assert!(crate::utils::is_valid_salt_hex(&v2_name));

        let legacy_name = select_event_socket_name("/data/system_de/0/.nz", salt, true);
        assert_eq!(legacy_name, "sb_ev_2c60faf3474c6f76");
        assert_eq!(legacy_name.len(), 22);
    }

    #[test]
    fn binds_and_verifies_scm_credentials_roundtrip() {
        let workdir = format!("/tmp/nya_ib_unit_{}", std::process::id());
        let salt = "0123456789abcdef0123456789abcdef";
        let rx = bind_abstract_event_socket(&workdir, salt, false).unwrap();

        let name = select_event_socket_name(&workdir, salt, false);
        let dst = SocketAddrUnix::new_abstract_name(name.as_bytes()).unwrap();
        let tx = socket_with(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        let reply_name = format!("nya_ib_reply_{}", std::process::id());
        let tx_addr = SocketAddrUnix::new_abstract_name(reply_name.as_bytes()).unwrap();
        bind(&tx, &tx_addr).unwrap();

        let self_pid = std::process::id() as i32;
        let mut ev = Event {
            magic: MAGIC,
            version: VERSION,
            kind: EventKind::BeforeExec as u16,
            pid: self_pid,
            status: 0,
            path: [0u8; 128],
        };
        let sample = b"/apex/com.android.art/bin/artd";
        ev.path[..sample.len()].copy_from_slice(sample);
        let bytes: [u8; size_of::<Event>()] = unsafe { std::mem::transmute(ev) };
        sendto(&tx, &bytes, SendFlags::empty(), &dst).unwrap();

        // When ppid_of returns 1 for self_pid, BeforeExec is accepted and peer address is captured.
        match recv_verified_event(rx.as_fd(), |p| if p == self_pid { 1 } else { -1 }).unwrap() {
            RecvPoll::Event(VerifiedInitEvent::BeforeExec { pid, path, peer }) => {
                assert_eq!(pid, self_pid);
                assert_eq!(path, "/apex/com.android.art/bin/artd");
                let peer_addr = peer.expect("expected bound sender address");
                ack_proceed(&rx, &peer_addr);
                let mut ack = [0xffu8; 1];
                let n = rustix::io::read(&tx, &mut ack).unwrap();
                assert_eq!(n, 1);
                assert_eq!(ack[0], CONTROL_PROCEED);
            }
            _ => panic!("expected verified BeforeExec event"),
        }

        // Spoofed ChildReaped from non-PID-1 must be rejected.
        let spoof = Event {
            magic: MAGIC,
            version: VERSION,
            kind: EventKind::ChildReaped as u16,
            pid: 1234,
            status: 0,
            path: [0u8; 128],
        };
        let spoof_bytes: [u8; size_of::<Event>()] = unsafe { std::mem::transmute(spoof) };
        sendto(&tx, &spoof_bytes, SendFlags::empty(), &dst).unwrap();
        assert!(matches!(
            recv_verified_event(rx.as_fd(), |_| 1).unwrap(),
            RecvPoll::Ignored
        ));
        assert!(matches!(
            recv_verified_event(rx.as_fd(), |_| 1).unwrap(),
            RecvPoll::Empty
        ));
    }

    #[test]
    fn sockcreate_guard_writes_at_offset_zero_and_resets_on_drop() {
        let dir = std::env::temp_dir().join(format!("nya_sockcreate_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let missing_primary = dir.join("missing_thread_self");
        let fallback_attr = dir.join("sockcreate");
        std::fs::write(&fallback_attr, b"initial_padding_bytes").unwrap();

        {
            let mut guard = SockcreateResetGuard {
                primary: missing_primary.clone(),
                fallback: fallback_attr.clone(),
                armed: false,
            };
            write_sockcreate_once(&guard.primary, &guard.fallback, b"u:r:init:s0").unwrap();
            guard.armed = true;
            // Verify write started at offset 0 rather than appending.
            assert_eq!(
                &std::fs::read(&fallback_attr).unwrap()[..11],
                b"u:r:init:s0"
            );
            // Simulate an early error drop without calling `reset_now()`.
        }
        // Drop must have reopened at offset 0 and written `b"\n"` over byte 0.
        assert_eq!(std::fs::read(&fallback_attr).unwrap()[0], b'\n');
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn accepts_clone_newpid_before_exec_using_cred_pid() {
        let workdir = format!("/tmp/nya_ib_newpid_{}", std::process::id());
        let salt = "0123456789abcdef0123456789abcdef";
        let rx = bind_abstract_event_socket(&workdir, salt, false).unwrap();

        let name = select_event_socket_name(&workdir, salt, false);
        let dst = SocketAddrUnix::new_abstract_name(name.as_bytes()).unwrap();
        let tx = socket_with(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        let reply_name = format!("nya_ib_newpid_reply_{}", std::process::id());
        let tx_addr = SocketAddrUnix::new_abstract_name(reply_name.as_bytes()).unwrap();
        bind(&tx, &tx_addr).unwrap();

        let self_pid = std::process::id() as i32;
        let mut ev = Event {
            magic: MAGIC,
            version: VERSION,
            kind: EventKind::BeforeExec as u16,
            // Simulate a CLONE_NEWPID child reporting namespace-local PID 1 while kernel cred_pid is self_pid.
            pid: 1,
            status: 0,
            path: [0u8; 128],
        };
        let sample = b"/system/bin/app_process64";
        ev.path[..sample.len()].copy_from_slice(sample);
        let bytes: [u8; size_of::<Event>()] = unsafe { std::mem::transmute(ev) };
        sendto(&tx, &bytes, SendFlags::empty(), &dst).unwrap();

        match recv_verified_event(rx.as_fd(), |p| if p == self_pid { 1 } else { -1 }).unwrap() {
            RecvPoll::Event(VerifiedInitEvent::BeforeExec { pid, path, .. }) => {
                assert_eq!(pid, self_pid);
                assert_eq!(path, "/system/bin/app_process64");
            }
            _ => panic!("expected verified BeforeExec using kernel cred_pid"),
        }
    }

    #[test]
    fn acks_rejected_before_exec_immediately_to_avoid_child_stall() {
        let workdir = format!("/tmp/nya_ib_rej_{}", std::process::id());
        let salt = "0123456789abcdef0123456789abcdef";
        let rx = bind_abstract_event_socket(&workdir, salt, false).unwrap();

        let name = select_event_socket_name(&workdir, salt, false);
        let dst = SocketAddrUnix::new_abstract_name(name.as_bytes()).unwrap();
        let tx = socket_with(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        let reply_name = format!("nya_ib_rej_reply_{}", std::process::id());
        let tx_addr = SocketAddrUnix::new_abstract_name(reply_name.as_bytes()).unwrap();
        bind(&tx, &tx_addr).unwrap();

        let self_pid = std::process::id() as i32;
        let mut ev = Event {
            magic: MAGIC,
            version: VERSION,
            kind: EventKind::BeforeExec as u16,
            pid: self_pid,
            status: 0,
            path: [0u8; 128],
        };
        let sample = b"/system/bin/app_process64";
        ev.path[..sample.len()].copy_from_slice(sample);
        let bytes: [u8; size_of::<Event>()] = unsafe { std::mem::transmute(ev) };
        sendto(&tx, &bytes, SendFlags::empty(), &dst).unwrap();

        // ppid != 1 -> ignored, AND sender must immediately receive Proceed ack.
        assert!(matches!(
            recv_verified_event(rx.as_fd(), |_| 999).unwrap(),
            RecvPoll::Ignored
        ));
        let mut ack = [0xffu8; 1];
        let n = rustix::io::read(&tx, &mut ack).unwrap();
        assert_eq!(n, 1);
        assert_eq!(ack[0], CONTROL_PROCEED);
    }

    #[test]
    fn parses_selinux_enforce_and_validates_scm_security() {
        assert!(parse_selinux_enforce("1"));
        assert!(parse_selinux_enforce("1\n"));
        assert!(parse_selinux_enforce(" 1 \n"));
        assert!(!parse_selinux_enforce("0"));
        assert!(!parse_selinux_enforce("0\n"));
        assert!(!parse_selinux_enforce(""));

        assert_eq!(normalize_scm_security(b"u:r:init:s0\0"), "u:r:init:s0");
        assert_eq!(normalize_scm_security(b"u:r:init:s0"), "u:r:init:s0");
        assert_eq!(
            normalize_scm_security(b"u:r:vendor_daemon:s0\0extra"),
            "u:r:vendor_daemon:s0"
        );
        assert_eq!(normalize_scm_security(b"\0"), "");

        // Enforcing mode requires exact `u:r:init:s0`.
        assert!(is_allowed_before_exec_security_context(
            Some("u:r:init:s0"),
            true
        ));
        assert!(!is_allowed_before_exec_security_context(
            Some("u:r:vendor_daemon:s0"),
            true
        ));
        assert!(!is_allowed_before_exec_security_context(None, true));

        // Permissive / non-SELinux mode allows missing or non-init contexts.
        assert!(is_allowed_before_exec_security_context(
            Some("u:r:init:s0"),
            false
        ));
        assert!(is_allowed_before_exec_security_context(
            Some("u:r:unconfined:s0"),
            false
        ));
        assert!(is_allowed_before_exec_security_context(None, false));
    }
}
