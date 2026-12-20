// src/utils.rs

//! A collection of utility functions for platform-specific operations.
//!
//! This module provides helpers for:
//! - Interacting with Android properties and SELinux contexts.
//! - Low-level Unix socket and pipe I/O.
//! - A trait (`UnixStreamExt`) for simplified socket communication.

use anyhow::Result;
use rustix::net::{
    AddressFamily, SendFlags, SocketAddrUnix, SocketFlags, SocketType, bind, connect, listen,
    sendto, socket_with,
};
use rustix::thread as rustix_thread;
#[cfg(target_os = "android")]
use std::ffi::{CString, c_char};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::{
    fs,
    io::{Read, Write},
};

// --- Platform-specific Macros ---

/// Selects an expression based on the target pointer width (32-bit vs 64-bit).
#[cfg(target_pointer_width = "64")]
#[macro_export]
macro_rules! lp_select {
    ($lp32:expr, $lp64:expr) => {
        $lp64
    };
}
#[cfg(target_pointer_width = "32")]
#[macro_export]
macro_rules! lp_select {
    ($lp32:expr, $lp64:expr) => {
        $lp32
    };
}

/// Selects an expression based on the build profile (debug vs release).
#[cfg(debug_assertions)]
#[macro_export]
macro_rules! debug_select {
    ($debug:expr, $release:expr) => {
        $debug
    };
}
#[cfg(not(debug_assertions))]
#[macro_export]
macro_rules! debug_select {
    ($debug:expr, $release:expr) => {
        $release
    };
}

// --- SELinux and Android Property Utilities ---

/// Sets the SELinux context for socket creation for the current thread.
pub fn set_socket_create_context(context: &str) -> Result<()> {
    // Try the modern path first.
    let path = "/proc/thread-self/attr/sockcreate";
    if fs::write(path, context).is_ok() {
        return Ok(());
    }
    // Fallback for older kernels.
    let fallback_path = format!(
        "/proc/self/task/{}/attr/sockcreate",
        rustix_thread::gettid().as_raw_nonzero()
    );
    fs::write(fallback_path, context)?;
    Ok(())
}

/// Gets the current SELinux context of the process.
pub fn get_current_attr() -> Result<String> {
    let s = fs::read_to_string("/proc/self/attr/current")?;
    Ok(s.trim().to_string())
}

/// Retrieves an Android system property value.
#[cfg(target_os = "android")]
pub fn get_property(name: &str) -> Result<String> {
    let name = CString::new(name)?;
    let mut buf = vec![0u8; 92]; // PROP_VALUE_MAX
    let len = unsafe { __system_property_get(name.as_ptr(), buf.as_mut_ptr() as *mut c_char) };
    if len > 0 {
        let len = (len as usize).min(buf.len() - 1);
        Ok(String::from_utf8_lossy(&buf[..len]).to_string())
    } else {
        Ok(String::new())
    }
}

/// Non-Android host stub so `cargo build` / integration tests link cleanly on Linux hosts.
#[cfg(not(target_os = "android"))]
pub fn get_property(_name: &str) -> Result<String> {
    Ok(String::new())
}

/// Atomically writes `data` to `path` via a sibling temporary file and `rename`.
pub fn atomic_write_file(path: &std::path::Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{}.tmp.{}", file_name, std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp_path)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(data)?;
        file.flush()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

// --- Unix Socket and IPC Extensions ---

/// Maximum string length accepted over the daemon IPC socket (64 KiB).
const MAX_IPC_STRING_LEN: usize = 64 * 1024;

/// An extension trait for `UnixStream` to simplify reading and writing common data types.
pub trait UnixStreamExt {
    fn read_u8(&mut self) -> Result<u8>;
    fn read_u32(&mut self) -> Result<u32>;
    fn read_usize(&mut self) -> Result<usize>;
    fn read_string(&mut self) -> Result<String>;
    fn write_u8(&mut self, value: u8) -> Result<()>;
    fn write_u32(&mut self, value: u32) -> Result<()>;
    fn write_usize(&mut self, value: usize) -> Result<()>;
    fn write_string(&mut self, value: &str) -> Result<()>;
}

impl UnixStreamExt for UnixStream {
    fn read_u8(&mut self) -> Result<u8> {
        let mut buf = [0u8; 1];
        self.read_exact(&mut buf)?;
        Ok(buf[0])
    }

    fn read_u32(&mut self) -> Result<u32> {
        let mut buf = [0u8; 4];
        self.read_exact(&mut buf)?;
        Ok(u32::from_ne_bytes(buf))
    }

    fn read_usize(&mut self) -> Result<usize> {
        let mut buf = [0u8; std::mem::size_of::<usize>()];
        self.read_exact(&mut buf)?;
        Ok(usize::from_ne_bytes(buf))
    }

    fn read_string(&mut self) -> Result<String> {
        let len = self.read_usize()?;
        if len > MAX_IPC_STRING_LEN {
            anyhow::bail!("IPC string length {} exceeds limit {}", len, MAX_IPC_STRING_LEN);
        }
        let mut buf = vec![0u8; len];
        self.read_exact(&mut buf)?;
        Ok(String::from_utf8(buf)?)
    }

    fn write_u8(&mut self, value: u8) -> Result<()> {
        self.write_all(&[value])?;
        Ok(())
    }

    fn write_u32(&mut self, value: u32) -> Result<()> {
        self.write_all(&value.to_ne_bytes())?;
        Ok(())
    }

    fn write_usize(&mut self, value: usize) -> Result<()> {
        self.write_all(&value.to_ne_bytes())?;
        Ok(())
    }

    fn write_string(&mut self, value: &str) -> Result<()> {
        self.write_usize(value.len())?;
        self.write_all(value.as_bytes())?;
        Ok(())
    }
}

/// Returns the kernel-verified peer credentials (`SO_PEERCRED`) of a connected Unix socket.
pub fn peer_cred(stream: &UnixStream) -> Option<libc::ucred> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    (ret == 0).then_some(cred)
}

/// Returns the real uid of the process on the other end of a connected Unix domain
/// socket, as reported by the kernel (`SO_PEERCRED`), or `None` if it could not be
/// determined. Unlike any uid a client sends as part of its request payload, this
/// cannot be spoofed by the client.
pub fn peer_uid(stream: &UnixStream) -> Option<u32> {
    peer_cred(stream).map(|cred| cred.uid)
}

/// 64-bit FNV-1a hash used to derive abstract socket names shared with the C++ loader.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Abstract name of a daemon control stream socket for `workdir` and ABI:
/// `nz_cp{32|64}_<16 lowercase hex>` (without the leading NUL rustix adds).
pub fn daemon_socket_name_for_abi(workdir: &str, is_64bit: bool) -> String {
    let abi = if is_64bit { "64" } else { "32" };
    format!("nz_cp{}_{:016x}", abi, fnv1a64(workdir.as_bytes()))
}

/// Abstract name of the daemon control stream socket matching this process's ABI.
pub fn daemon_socket_name(workdir: &str) -> String {
    daemon_socket_name_for_abi(workdir, cfg!(target_pointer_width = "64"))
}

/// Connects to an abstract stream socket by name (without the leading NUL).
pub fn connect_abstract_stream(name: &str) -> Result<UnixStream> {
    let addr = SocketAddrUnix::new_abstract_name(name.as_bytes())?;
    let sock = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    connect(&sock, &addr)?;
    Ok(UnixStream::from(sock))
}

/// Abstract name of the monitor control datagram socket for `workdir`:
/// `nz_mo_<16 lowercase hex>`.
pub fn monitor_socket_name(workdir: &str) -> String {
    format!("nz_mo_{:016x}", fnv1a64(workdir.as_bytes()))
}

/// Creates a `UnixListener` bound to an abstract UNIX socket name (no filesystem entry).
pub fn unix_listener_abstract(name: &str) -> Result<UnixListener> {
    let addr = SocketAddrUnix::new_abstract_name(name.as_bytes())?;
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    bind(&socket, &addr)?;
    listen(&socket, 128)?;
    Ok(UnixListener::from(socket))
}

/// Sends a datagram packet to an abstract Unix socket by name (without the leading NUL).
pub fn unix_datagram_sendto(name: &str, buf: &[u8]) -> Result<()> {
    let _ = set_socket_create_context(&get_current_attr().unwrap_or_default());
    let addr = SocketAddrUnix::new_abstract_name(name.as_bytes())?;
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    connect(&socket, &addr)?;
    let res = sendto(socket, buf, SendFlags::empty(), &addr);
    let _ = set_socket_create_context("");
    res?;
    Ok(())
}

/// Hides the process command line from `/proc/<pid>/cmdline` by collapsing the kernel's
/// argv range to its end (the same ZN-style argv hiding). The kernel keeps serving the
/// original `comm`, so process names stay intact while `--workdir ...` arguments vanish.
pub fn hide_cmdline() {
    const PR_SET_MM: libc::c_int = 35;
    const PR_SET_MM_ARG_START: libc::c_ulong = 8;
    const PR_SET_MM_ARG_END: libc::c_ulong = 9;
    let Ok(stat) = fs::read_to_string("/proc/self/stat") else {
        return;
    };
    let Some(rparen) = stat.rfind(')') else {
        return;
    };
    let fields: Vec<&str> = stat[rparen + 2..].split_whitespace().collect();
    // Field 3 (state) is index 0; field 49 (arg_end) is index 46.
    let Some(arg_end) = fields
        .get(46)
        .and_then(|s| s.parse::<libc::c_ulong>().ok())
    else {
        return;
    };
    // SAFETY: plain prctl(2) calls with integer arguments; failures are harmless.
    unsafe {
        let _ = libc::prctl(PR_SET_MM, PR_SET_MM_ARG_START, arg_end, 0, 0);
        let _ = libc::prctl(PR_SET_MM, PR_SET_MM_ARG_END, arg_end, 0, 0);
    }
}

/// Checks if a Unix socket is still alive and connected using `poll`.
pub fn is_socket_alive(stream: &UnixStream) -> bool {
    let pfd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let mut pfds = [pfd];
    loop {
        // A timeout of 0 makes poll return immediately.
        let ret = unsafe { libc::poll(pfds.as_mut_ptr(), 1, 0) };
        if ret < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        // If `revents` has any flag other than POLLIN (e.g., POLLHUP, POLLERR), the socket is dead.
        return pfds[0].revents & !libc::POLLIN == 0;
    }
}

/// Receives a single file descriptor accompanied by a 1..=4 byte payload via `SCM_RIGHTS`,
/// setting `FD_CLOEXEC` atomically. Works on both `SOCK_STREAM` and `SOCK_DGRAM` Unix sockets,
/// consuming C++ `socket_utils::send_fd`'s 4-byte `int` frame without leftover bytes while
/// staying compatible with legacy 1-byte senders.
pub fn recv_fd_cloexec(sockfd: RawFd) -> std::io::Result<OwnedFd> {
    let mut dummy = [0u8; std::mem::size_of::<libc::c_int>()];
    let mut iov = libc::iovec {
        iov_base: dummy.as_mut_ptr() as *mut libc::c_void,
        iov_len: dummy.len(),
    };
    #[repr(C)]
    union ControlBuf {
        _align: libc::cmsghdr,
        buf: [u8; 64],
    }
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize };
    assert!(cmsg_space <= 64);
    let mut control = ControlBuf { buf: [0u8; 64] };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = unsafe { control.buf.as_mut_ptr() as *mut libc::c_void };
    msg.msg_controllen = cmsg_space as _;

    let n = loop {
        let ret = unsafe { libc::recvmsg(sockfd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        break ret;
    };

    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "peer closed socket while receiving fd",
        ));
    }

    let mut received: Option<OwnedFd> = None;
    let mut overflow = false;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let hdr_len = libc::CMSG_LEN(0) as usize;
                let total_len = (*cmsg).cmsg_len as usize;
                if total_len >= hdr_len {
                    let nfds = (total_len - hdr_len) / std::mem::size_of::<RawFd>();
                    let data = libc::CMSG_DATA(cmsg);
                    for i in 0..nfds {
                        let mut fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            data.add(i * std::mem::size_of::<RawFd>()),
                            &mut fd as *mut RawFd as *mut u8,
                            std::mem::size_of::<RawFd>(),
                        );
                        if fd >= 0 {
                            if received.is_none() {
                                received = Some(OwnedFd::from_raw_fd(fd));
                            } else {
                                overflow = true;
                                libc::close(fd);
                            }
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 || overflow {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "control message truncated or contained extra fds",
        ));
    }

    received.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "no SCM_RIGHTS file descriptor attached",
        )
    })
}

// --- FFI for Android System APIs ---
#[cfg(target_os = "android")]
unsafe extern "C" {
    fn __system_property_get(name: *const c_char, value: *mut c_char) -> libc::c_int;
    // Other __system_property functions could be declared here if needed.
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    fn make_socketpair(sock_type: libc::c_int) -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, sock_type | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair failed: {}", std::io::Error::last_os_error());
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn send_fd_with_payload(sockfd: RawFd, fd: RawFd, payload: &[u8]) {
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        };
        #[repr(C)]
        union ControlBuf {
            _align: libc::cmsghdr,
            buf: [u8; 64],
        }
        let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize };
        let mut control = ControlBuf { buf: [0u8; 64] };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = unsafe { control.buf.as_mut_ptr() as *mut libc::c_void };
        msg.msg_controllen = cmsg_space as _;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::copy_nonoverlapping(
                &fd as *const RawFd as *const u8,
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<RawFd>(),
            );
            msg.msg_controllen = (*cmsg).cmsg_len;
            let sent = libc::sendmsg(sockfd, &msg, libc::MSG_NOSIGNAL);
            assert_eq!(sent, payload.len() as isize);
        }
    }

    fn assert_cloexec(fd: RawFd) {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0, "received fd must have FD_CLOEXEC");
    }

    fn make_pipe_with_byte(b: u8) -> OwnedFd {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let (r, mut w) = unsafe {
            (
                OwnedFd::from_raw_fd(fds[0]),
                std::fs::File::from_raw_fd(fds[1]),
            )
        };
        w.write_all(&[b]).unwrap();
        r
    }

    #[test]
    fn recv_fd_cloexec_stream_4byte_no_desync() {
        let (tx, rx) = make_socketpair(libc::SOCK_STREAM);
        let p1 = make_pipe_with_byte(0xA1);
        let p2 = make_pipe_with_byte(0xB2);

        let dummy4 = 1i32.to_ne_bytes();
        send_fd_with_payload(tx.as_raw_fd(), p1.as_raw_fd(), &dummy4);
        let marker = [0x5Au8];
        assert_eq!(
            unsafe { libc::write(tx.as_raw_fd(), marker.as_ptr() as *const _, marker.len()) },
            1
        );
        send_fd_with_payload(tx.as_raw_fd(), p2.as_raw_fd(), &dummy4);

        let r1 = recv_fd_cloexec(rx.as_raw_fd()).expect("receive first 4-byte fd");
        assert_cloexec(r1.as_raw_fd());
        let mut tag = [0u8; 1];
        assert_eq!(
            unsafe { libc::read(rx.as_raw_fd(), tag.as_mut_ptr() as *mut _, 1) },
            1
        );
        assert_eq!(tag[0], 0x5A, "4-byte send_fd must leave no leftover framing bytes");

        let r2 = recv_fd_cloexec(rx.as_raw_fd()).expect("receive second 4-byte fd");
        assert_cloexec(r2.as_raw_fd());

        let mut b1 = [0u8; 1];
        let mut b2 = [0u8; 1];
        std::fs::File::from(r1).read_exact(&mut b1).unwrap();
        std::fs::File::from(r2).read_exact(&mut b2).unwrap();
        assert_eq!(b1[0], 0xA1);
        assert_eq!(b2[0], 0xB2);
    }

    #[test]
    fn recv_fd_cloexec_stream_legacy_1byte() {
        let (tx, rx) = make_socketpair(libc::SOCK_STREAM);
        let p = make_pipe_with_byte(0xC3);
        send_fd_with_payload(tx.as_raw_fd(), p.as_raw_fd(), &[1u8]);

        let got = recv_fd_cloexec(rx.as_raw_fd()).expect("receive legacy 1-byte fd");
        assert_cloexec(got.as_raw_fd());
        let mut b = [0u8; 1];
        std::fs::File::from(got).read_exact(&mut b).unwrap();
        assert_eq!(b[0], 0xC3);
    }

    #[test]
    fn recv_fd_cloexec_dgram_1byte_and_4byte() {
        let (tx, rx) = make_socketpair(libc::SOCK_DGRAM);
        let p1 = make_pipe_with_byte(0x11);
        let p2 = make_pipe_with_byte(0x22);

        send_fd_with_payload(tx.as_raw_fd(), p1.as_raw_fd(), &1i32.to_ne_bytes());
        send_fd_with_payload(tx.as_raw_fd(), p2.as_raw_fd(), &[1u8]);

        let r1 = recv_fd_cloexec(rx.as_raw_fd()).expect("dgram 4-byte fd");
        let r2 = recv_fd_cloexec(rx.as_raw_fd()).expect("dgram 1-byte fd");
        assert_cloexec(r1.as_raw_fd());
        assert_cloexec(r2.as_raw_fd());

        let mut b1 = [0u8; 1];
        let mut b2 = [0u8; 1];
        std::fs::File::from(r1).read_exact(&mut b1).unwrap();
        std::fs::File::from(r2).read_exact(&mut b2).unwrap();
        assert_eq!(b1[0], 0x11);
        assert_eq!(b2[0], 0x22);
    }
}
