#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Frozen binary protocol and credential-authenticated abstract socket receiver for `libsys_bridge.so`.
//! Wire protocol and credential-authenticated datagram design based on XiaoTong6666/NeoZygisk.

use rustix::cmsg_space;
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendFlags,
    SocketAddrAny, SocketAddrUnix, SocketFlags, SocketType, bind, recvmsg, sendto, socket_with,
    sockopt,
};
use std::io::{self, IoSliceMut};
use std::mem::{MaybeUninit, offset_of, size_of};

pub const MAGIC: u32 = 0x5342_4556; // "SBEV"
pub const VERSION: u16 = 1;
/// Exact length in `sun_path` (`\0sb_ev_` + 16 hex chars = 23 bytes).
pub const ABSTRACT_SOCKET_NAME_LEN: usize = 23;
pub const CONTROL_PROCEED: u8 = 0;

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

/// Computes the frozen 23-byte abstract socket name (`b"\0sb_ev_<16 lowercase hex>"`)
/// from `workdir` using 64-bit FNV-1a, matching `init_bridge_protocol.hpp`.
pub fn format_abstract_socket_bytes(workdir: &str) -> [u8; ABSTRACT_SOCKET_NAME_LEN] {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in workdir.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }

    let mut out = [0u8; ABSTRACT_SOCKET_NAME_LEN];
    if let Some(prefix_dst) = out.get_mut(1..7) {
        prefix_dst.copy_from_slice(b"sb_ev_");
    }
    if let Some(hex_dst) = out.get_mut(7..ABSTRACT_SOCKET_NAME_LEN) {
        for (i, slot) in hex_dst.iter_mut().enumerate() {
            let shift = (15usize.saturating_sub(i)) * 4;
            let nibble = ((hash >> shift) & 0x0f) as usize;
            *slot = HEX.get(nibble).copied().unwrap_or(b'0');
        }
    }
    out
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

/// Binds the non-blocking abstract `AF_UNIX` `SOCK_DGRAM` event receiver with `SO_PASSCRED`.
/// On SELinux-enabled Android systems, labels the socket `u:r:init:s0` via `sockcreate` so
/// PID 1 and its pre-exec children can `sendto` it without requiring custom SEPolicy rules.
pub fn bind_abstract_event_socket(workdir: &str) -> io::Result<OwnedFd> {
    let raw_name = format_abstract_socket_bytes(workdir);
    // `new_abstract_name` prepends the leading NUL byte itself (`offsetof + 1 + 22` -> 23 sun_path bytes).
    let name_no_nul = raw_name
        .get(1..ABSTRACT_SOCKET_NAME_LEN)
        .unwrap_or(&[]);
    let addr = SocketAddrUnix::new_abstract_name(name_no_nul).map_err(io::Error::from)?;

    let tid = rustix::thread::gettid().as_raw_nonzero();
    let mut guard = SockcreateResetGuard {
        primary: std::path::PathBuf::from("/proc/thread-self/attr/sockcreate"),
        fallback: std::path::PathBuf::from(format!("/proc/self/task/{tid}/attr/sockcreate")),
        armed: false,
    };

    if std::path::Path::new("/sys/fs/selinux/enforce").exists() {
        write_sockcreate_once(&guard.primary, &guard.fallback, b"u:r:init:s0")?;
        guard.armed = true;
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
    reset_res?;

    sockopt::set_socket_passcred(&sock, true).map_err(io::Error::from)?;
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
    let mut cmsg_buf = [MaybeUninit::uninit(); cmsg_space!(ScmCredentials(1))];

    let msg = loop {
        let mut iov = [IoSliceMut::new(&mut raw_event)];
        let mut anc = RecvAncillaryBuffer::new(&mut cmsg_buf);
        match recvmsg(
            sock,
            &mut iov,
            &mut anc,
            RecvFlags::DONTWAIT | RecvFlags::TRUNC,
        ) {
            Ok(m) => {
                if m.bytes != size_of::<Event>()
                    || m.flags.contains(ReturnFlags::TRUNC)
                    || m.flags.contains(ReturnFlags::CTRUNC)
                {
                    log::warn!(
                        "init bridge ignored malformed datagram (bytes={}, flags={:?})",
                        m.bytes,
                        m.flags
                    );
                    return Ok(RecvPoll::Ignored);
                }
                let mut cred_opt = None;
                for item in anc.drain() {
                    if let RecvAncillaryMessage::ScmCredentials(cred) = item {
                        cred_opt = Some(cred);
                        break;
                    }
                }
                break (m.address, cred_opt);
            }
            Err(err) if err == rustix::io::Errno::INTR => continue,
            Err(err) if err == rustix::io::Errno::AGAIN => {
                return Ok(RecvPoll::Empty);
            }
            Err(err) => return Err(io::Error::from(err)),
        }
    };

    let (peer_addr, Some(cred)) = msg else {
        log::warn!("init bridge ignored datagram without SCM_CREDENTIALS");
        return Ok(RecvPoll::Ignored);
    };

    // SAFETY: `Event` is `#[repr(C)]` POD of integer/byte arrays of exact size 144.
    let event: Event = unsafe { std::ptr::read_unaligned(raw_event.as_ptr().cast::<Event>()) };
    let cred_pid = cred.pid.as_raw_nonzero().get();
    let cred_uid = cred.uid.as_raw();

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
        let name = format_abstract_socket_bytes("/data/system_de/nyazygisk");
        assert_eq!(name[0], 0);
        assert_eq!(&name[1..7], b"sb_ev_");
        assert_eq!(name.len(), 23);
        for &ch in &name[7..] {
            assert!(ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase());
        }
    }

    #[test]
    fn binds_and_verifies_scm_credentials_roundtrip() {
        let workdir = format!("/tmp/nya_ib_unit_{}", std::process::id());
        let rx = bind_abstract_event_socket(&workdir).unwrap();

        let raw_name = format_abstract_socket_bytes(&workdir);
        let dst = SocketAddrUnix::new_abstract_name(&raw_name[1..ABSTRACT_SOCKET_NAME_LEN]).unwrap();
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
        let rx = bind_abstract_event_socket(&workdir).unwrap();

        let raw_name = format_abstract_socket_bytes(&workdir);
        let dst = SocketAddrUnix::new_abstract_name(&raw_name[1..ABSTRACT_SOCKET_NAME_LEN]).unwrap();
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
        let rx = bind_abstract_event_socket(&workdir).unwrap();

        let raw_name = format_abstract_socket_bytes(&workdir);
        let dst = SocketAddrUnix::new_abstract_name(&raw_name[1..ABSTRACT_SOCKET_NAME_LEN]).unwrap();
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
}
