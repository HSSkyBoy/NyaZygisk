// src/zygiskd.rs

//! The core logic for the Zygisk daemon (`zygiskd`).
//!
//! This module is responsible for:
//! - Initializing paths and communication channels.
//! - Loading Zygisk modules from the designated directory.
//! - Listening on a Unix domain socket for requests from the Zygisk injector.
//! - Handling requests such as providing module libraries, querying process flags,
//!   and managing companion processes.

use crate::constants::{self, DaemonSocketAction, ProcessFlags, ZKSU_VERSION};
use crate::exclude;
use crate::mount::MountNamespaceManager;
use crate::utils::{self, UnixStreamExt};
use crate::{lp_select, root_impl};
use anyhow::{Context as AnyhowContext, Result, bail};
use log::{debug, error, info, trace, warn};
use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::io::{Error, ErrorKind, Read, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::{
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence},
        mpsc, Arc, Mutex, OnceLock, RwLock,
    },
    thread,
    time::{Duration, Instant},
};

const AID_SYSTEM: u32 = 1000;
const AID_USER_OFFSET: u32 = 100_000;
const AID_ISOLATED_START: u32 = 90_000;
const WORKER_POOL_SIZE: usize = 32;
const WORKER_STACK_SIZE: usize = 512 * 1024;
const WORKER_QUEUE_CAPACITY: usize = 128;
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(3);
const CACHE_MOUNT_NS_IO_TIMEOUT: Duration = Duration::from_secs(10);
const COMPANION_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_UNSHARE_LOCK_WAITERS: usize = 4;
const UNSHARE_LOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const UNSHARE_LOCK_HOLD_TIMEOUT: Duration = Duration::from_secs(12);
const UNSHARE_LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(20);
const ZYGISK_MODULE_MEMFD_NAME: &str = "runtime-ext";
const ZN_MODULE_MEMFD_NAME: &str = "native-ext";
const SHM_MEMFD_NAME: &str = "gfxstats-cache";

/// Represents a loaded Zygisk module.
struct Module {
    name: String,
    lib_fd: OwnedFd,
    /// A handle to the module's companion process socket, if it exists and is running.
    companion: Mutex<Option<UnixStream>>,
}

const MAX_ZN_BROKERS: usize = 64;
const MAX_ZN_SESSIONS: usize = 256;

#[derive(Default)]
struct ZnSessionTable {
    sessions: HashMap<String, std::collections::HashSet<PathBuf>>,
    order: std::collections::VecDeque<String>,
}

impl ZnSessionTable {
    fn insert(&mut self, conn_id: String, allowed_libs: std::collections::HashSet<PathBuf>) {
        if conn_id.is_empty() || allowed_libs.is_empty() {
            return;
        }
        if let Some(existing) = self.sessions.get_mut(&conn_id) {
            *existing = allowed_libs;
            return;
        }
        while self.sessions.len() >= MAX_ZN_SESSIONS {
            if let Some(oldest) = self.order.pop_front() {
                self.sessions.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(conn_id.clone());
        self.sessions.insert(conn_id, allowed_libs);
    }

    fn contains(&self, conn_id: &str, canonical_lib: &Path) -> bool {
        !conn_id.is_empty()
            && self
                .sessions
                .get(conn_id)
                .is_some_and(|libs| libs.contains(canonical_lib))
    }

    fn clear(&mut self) {
        self.sessions.clear();
        self.order.clear();
    }

    fn prune<F>(&mut self, mut is_allowed: F)
    where
        F: FnMut(&Path) -> bool,
    {
        self.sessions.retain(|_, libs| {
            libs.retain(|p| is_allowed(p));
            !libs.is_empty()
        });
        self.order.retain(|id| self.sessions.contains_key(id));
    }
}

/// The shared context for the daemon, containing all loaded modules and a mount namespace manager
struct AppContext {
    /// The live module snapshot, replaced wholesale by `RefreshModules`.
    ///
    /// Under a temp root the daemon outlives module promotions, hot installs and whole
    /// root sessions, so the set it serves has to be replaceable. Handing each request an
    /// `Arc` of the snapshot keeps in-flight work on the set it started with, and retiring
    /// a snapshot drops its companions with it.
    modules: RwLock<Arc<Vec<Module>>>,
    /// Serializes `ZygoteRestart` and `RefreshModules` so concurrent refreshes cannot
    /// overwrite a newer module snapshot with an older scan.
    refresh_lock: Mutex<()>,
    mount_manager: Arc<MountNamespaceManager>,
    zn_companions: Mutex<HashMap<PathBuf, Arc<Mutex<Option<UnixStream>>>>>,
    /// Monotonic generation bumped whenever `zn_companions` is cleared so concurrent
    /// `dispatch_zn_companion_fd` spawns never populate a detached slot.
    zn_companions_gen: AtomicU64,
    /// Write ends of cancellation pipes for active `hyos_spawner` SOCK_DGRAM companion
    /// broker threads, keyed by `(canonical_lib, broker_id)`. Dropping an entry closes its
    /// pipe write end, waking the broker thread's `poll()` so it exits cleanly.
    zn_brokers: Mutex<HashMap<(PathBuf, u64), OwnedFd>>,
    next_zn_broker_id: AtomicU64,
    /// Per-session 128-bit `conn_id` tokens granted by `GetZnPlan`, authorizing
    /// `RequestZnCompanionSocket` calls only for the session's companion-enabled libs.
    zn_sessions: Mutex<ZnSessionTable>,
    zn_states: Mutex<HashMap<PathBuf, (u32, u32)>>,
    /// Companions spawned and not yet waited for. A companion is a child of a daemon
    /// that never exits, so one that exits stays a zombie until `reap_companions` runs.
    pending_companions: Mutex<Vec<Child>>,
}

impl AppContext {
    /// Takes a reference to the current snapshot. Held only long enough to clone the
    /// `Arc`, so a refresh is never blocked by a slow reader.
    fn modules(&self) -> Arc<Vec<Module>> {
        Arc::clone(&self.modules.read().unwrap())
    }

    fn reap_companions(&self) {
        self.pending_companions
            .lock()
            .unwrap()
            .retain_mut(|child| match child.try_wait() {
                Ok(None) => true,
                Ok(Some(status)) => {
                    if !status.success() {
                        warn!("Companion {} exited: {}", child.id(), status);
                    }
                    false
                }
                Err(e) => {
                    warn!("Cannot wait for companion {}: {}", child.id(), e);
                    false
                }
            });
    }

    fn clear_zn_companions(&self) {
        let mut table = self.zn_companions.lock().unwrap();
        self.zn_companions_gen.fetch_add(1, Ordering::AcqRel);
        table.clear();
    }

    fn prune_zn_brokers(&self) {
        let allowed_zn = collect_allowed_zn_companions();
        self.zn_brokers
            .lock()
            .unwrap()
            .retain(|(path, _), _| allowed_zn.contains(path));
    }

    /// Rescans the module directory and publishes the result.
    ///
    /// The new snapshot is built completely before anything is published, so a scan that
    /// fails leaves the daemon serving the previous set rather than an empty or partial
    /// one. Returns the number of modules now live.
    fn refresh_modules(&self) -> Result<usize> {
        let modules = load_modules().context("Failed to rescan the module directory")?;
        let count = modules.len();
        let names: Vec<_> = modules.iter().map(|m| m.name.clone()).collect();
        // The status readout is written from what the daemon reports, so a refreshed set
        // has to be reported again or the module list the user sees keeps naming the one
        // the daemon served at startup.
        if let Err(e) = send_startup_info(&modules) {
            warn!("Failed to report the refreshed module list: {:?}", e);
        }
        // The previous snapshot is dropped outside the write lock once the last in-flight
        // reader releases it, closing its library memfds and companion sockets. A companion
        // whose socket is closed has no remaining caller, so it exits on its own.
        let old_modules = std::mem::replace(&mut *self.modules.write().unwrap(), Arc::new(modules));
        drop(old_modules);
        self.clear_zn_companions();
        let allowed_zn = collect_allowed_zn_companions();
        self.zn_brokers
            .lock()
            .unwrap()
            .retain(|(path, _), _| allowed_zn.contains(path));
        self.zn_sessions
            .lock()
            .unwrap()
            .prune(|p| allowed_zn.contains(p));
        if let Some(work_dir) = TMP_PATH.get() {
            prune_stale_zn_libs_in(Path::new(work_dir), Path::new(constants::PATH_MODULES_DIR));
        }
        self.reap_companions();
        info!("Module snapshot refreshed: {} module(s) {:?}", count, names);
        Ok(count)
    }
}

// Global paths, initialized once at startup.
static TMP_PATH: OnceLock<String> = OnceLock::new();
static SELF_EXE: OnceLock<PathBuf> = OnceLock::new();
static DAEMON_LOCK: OnceLock<fs::File> = OnceLock::new();
static CONTROLLER_SOCKET: OnceLock<String> = OnceLock::new();
static DAEMON_SOCKET_NAME: OnceLock<String> = OnceLock::new();
static SHARED_MEMORY: OnceLock<SharedShm> = OnceLock::new();
static MEMFD_UNSUPPORTED: AtomicBool = AtomicBool::new(false);
static FALLBACK_FILE_SEQ: AtomicU64 = AtomicU64::new(0);
static CACHE_INVALIDATION_EPOCH: AtomicU64 = AtomicU64::new(0);
static ACTIVE_UNSHARE_LOCK_HANDLERS: AtomicUsize = AtomicUsize::new(0);

struct UnshareLockSlotGuard;

impl UnshareLockSlotGuard {
    fn try_acquire() -> Option<Self> {
        let mut cur = ACTIVE_UNSHARE_LOCK_HANDLERS.load(Ordering::Acquire);
        loop {
            if cur >= MAX_UNSHARE_LOCK_WAITERS {
                return None;
            }
            match ACTIVE_UNSHARE_LOCK_HANDLERS.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self),
                Err(next) => cur = next,
            }
        }
    }
}

impl Drop for UnshareLockSlotGuard {
    fn drop(&mut self) {
        ACTIVE_UNSHARE_LOCK_HANDLERS.fetch_sub(1, Ordering::AcqRel);
    }
}

struct SharedShm {
    _rw_fd: OwnedFd,
    ro_fd: OwnedFd,
    layout: *mut constants::ShmLayout,
    len: usize,
    write_lock: Mutex<()>,
}

unsafe impl Send for SharedShm {}
unsafe impl Sync for SharedShm {}

impl SharedShm {
    fn layout(&self) -> &constants::ShmLayout {
        // The mapping outlives this object and every shared field is accessed atomically.
        unsafe { &*self.layout }
    }
}

impl Drop for SharedShm {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.layout as *mut _, self.len);
        }
    }
}

/// The main function for the zygiskd daemon.
pub fn main(tmp_path: Option<&str>, self_exe: PathBuf) -> Result<()> {
    info!("Welcome to NyaZygisk ({}) !", ZKSU_VERSION);

    initialize_globals(tmp_path, self_exe)?;
    // Lenient at startup where a refresh is strict: the daemon serves the heartbeat, the
    // process flags and the mount namespaces too, and all of those are worth having even
    // when the module set could not be read. A later `RefreshModules` can still pick it up.
    let modules = load_modules().unwrap_or_else(|e| {
        warn!("Starting with no modules: {:?}", e);
        Vec::new()
    });
    if let Err(e) = send_startup_info(&modules) {
        warn!("Failed to send startup info to controller: {:?}", e);
    }

    let mount_manager = Arc::new(MountNamespaceManager::new(
        SELF_EXE.get().unwrap().clone(),
    ));
    let context = Arc::new(AppContext {
        modules: RwLock::new(Arc::new(modules)),
        refresh_lock: Mutex::new(()),
        mount_manager,
        zn_companions: Mutex::new(HashMap::new()),
        zn_companions_gen: AtomicU64::new(0),
        zn_brokers: Mutex::new(HashMap::new()),
        next_zn_broker_id: AtomicU64::new(1),
        zn_sessions: Mutex::new(ZnSessionTable::default()),
        zn_states: Mutex::new(HashMap::new()),
        pending_companions: Mutex::new(Vec::new()),
    });
    let listener = create_daemon_socket()?;
    spawn_config_watcher(TMP_PATH.get().unwrap().clone());

    // Bounded worker pool so a stalled client can never block accept() and bursts
    // never exhaust thread limits or panic on thread::spawn.
    let (tx, rx) = mpsc::sync_channel::<UnixStream>(WORKER_QUEUE_CAPACITY);
    let rx = Arc::new(Mutex::new(rx));
    let mut spawned_workers = 0usize;
    for i in 0..WORKER_POOL_SIZE {
        let worker_rx = Arc::clone(&rx);
        let worker_ctx = Arc::clone(&context);
        match thread::Builder::new()
            .stack_size(WORKER_STACK_SIZE)
            .spawn(move || loop {
                let stream = {
                    let guard = worker_rx.lock().unwrap();
                    match guard.recv() {
                        Ok(s) => s,
                        Err(_) => break,
                    }
                };
                if let Err(e) = handle_connection(stream, &worker_ctx) {
                    warn!("Error handling connection: {:?}", e);
                }
            })
        {
            Ok(_) => spawned_workers += 1,
            Err(e) => warn!("Failed to spawn worker thread {}: {}", i, e),
        }
    }
    drop(rx);
    if spawned_workers == 0 {
        bail!("Failed to spawn any daemon worker threads");
    }

    info!("Daemon listening on @{}", DAEMON_SOCKET_NAME.get().unwrap());

    // Main event loop: accept and dispatch incoming connections to workers.
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if let Err(e) = tx.try_send(stream) {
                    warn!("Worker queue saturated, dropping incoming connection: {}", e);
                }
            }
            Err(e) => {
                warn!("Failed to accept incoming connection: {}", e);
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOBUFS)
                ) {
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    Ok(())
}

/// Handles a single incoming connection from Zygisk on a worker thread.
fn handle_connection(mut stream: UnixStream, context: &Arc<AppContext>) -> Result<()> {
    let _ = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));

    let action = stream.read_u8()?;
    let action = DaemonSocketAction::try_from(action)
        .with_context(|| format!("Invalid daemon action code: {}", action))?;
    let peer_cred = utils::peer_cred(&stream);
    let peer = peer_cred.map(|cred| cred.uid);
    let peer_is_root_or_system_server = |s: &UnixStream| -> bool {
        match peer {
            Some(0) => true,
            Some(AID_SYSTEM) => utils::peer_is_trusted_system_server(s),
            _ => false,
        }
    };
    trace!("New daemon action: {:?} (peer_uid={:?})", action, peer);

    match action {
        DaemonSocketAction::CacheMountNamespace => {
            let pid = stream.read_u32()? as i32;
            // Only the zygote/root context legitimately calls this (for itself, or from a
            // USAP child for its parent zygote), before dropping privileges to the forked
            // child's app uid, and a late-injected system_server (uid 1000, SELinux type
            // `system_server`) for its own pid. Reject anyone else so an already-specialized
            // app can't poison another pid's cached mount namespace entry.
            let allowed = match peer_cred {
                Some(cred) if cred.uid == 0 => {
                    pid > 0
                        && (pid == cred.pid
                            || (pid > 1 && crate::monitor::proc_utils::get_ppid(cred.pid) == pid))
                }
                Some(cred) if cred.uid == AID_SYSTEM => {
                    pid > 0 && pid == cred.pid && utils::peer_is_trusted_system_server(&stream)
                }
                _ => false,
            };
            if !allowed {
                warn!(
                    "CacheMountNamespace: rejecting request from untrusted peer {:?} for pid {}",
                    peer_cred.map(|c| (c.uid, c.pid)),
                    pid
                );
                let _ = stream.write_u8(0);
            } else {
                // Temporarily raise socket timeouts around `CacheMountNamespace` to cover
                // `nsdaemon` cold-start without changing the wire format.
                let _ = stream.set_read_timeout(Some(CACHE_MOUNT_NS_IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(CACHE_MOUNT_NS_IO_TIMEOUT));
                // Re-assert unmount ownership before caching mount namespaces in case
                // late boot stages or manager settings re-enabled KernelSU kernel_umount.
                root_impl::take_over_umount();
                let res = context
                    .mount_manager
                    .ensure_clean_namespace(pid, peer == Some(0));
                match res {
                    Ok(clean_mounts) => {
                        let len = u32::try_from(clean_mounts.len()).unwrap_or(0);
                        stream.write_u8(1)?;
                        stream.write_u32(len)?;
                        if len > 0 {
                            stream.write_all(&clean_mounts[..len as usize])?;
                        }
                    }
                    Err(e) => {
                        let _ = stream.write_u8(0);
                        return Err(e);
                    }
                }
            }
        }
        DaemonSocketAction::PingHeartbeat => {
            if !peer_is_root_or_system_server(&stream) {
                warn!("PingHeartbeat: rejecting request from untrusted peer {:?}", peer);
                let _ = stream.write_u8(0);
                return Ok(());
            }
            let client_build_id = stream.read_u64()?;
            if client_build_id != constants::BUILD_ID {
                error!(
                    "PingHeartbeat: build_id mismatch (client={:#018x}, daemon={:#018x}); reboot required",
                    client_build_id,
                    constants::BUILD_ID
                );
                stream.write_u8(0)?;
                return Ok(());
            }
            let value = constants::ZYGOTE_INJECTED;
            utils::unix_datagram_sendto(CONTROLLER_SOCKET.get().unwrap(), &value.to_le_bytes())?;
            stream.write_u8(1)?;
        }
        DaemonSocketAction::ZygoteRestart => {
            if peer != Some(0) {
                warn!("ZygoteRestart: rejecting request from non-root peer {:?}", peer);
                stream.write_u8(0)?;
                return Ok(());
            }
            let _refresh_guard = context.refresh_lock.lock().unwrap();
            info!("Zygote restarted, dropping companions, resetting mount namespaces, and rescanning modules.");
            root_impl::take_over_umount();
            context.mount_manager.reset();
            let _ = exclude::force_reload();
            if root_impl::ksu_policy_cache_active() {
                let _ = root_impl::kernelsu::force_reload();
            }
            if matches!(root_impl::get(), root_impl::RootImpl::APatch) {
                let _ = root_impl::apatch::force_reload();
            }
            if matches!(root_impl::get(), root_impl::RootImpl::Magisk) {
                let _ = root_impl::magisk::reload_if_changed();
            }
            invalidate_process_flag_cache();
            // Drop the companions first and unconditionally: they served a framework that
            // no longer exists, and leaving it to the snapshot swap would strand them if
            // the rescan failed.
            for module in context.modules().iter() {
                module.companion.lock().unwrap().take();
            }
            context.clear_zn_companions();
            context.prune_zn_brokers();
            context.zn_sessions.lock().unwrap().clear();
            {
                let mut states = context.zn_states.lock().unwrap();
                states.clear();
                write_zn_state_file(&states);
            }
            // This is the only refresh a zygote restart gets, so a module installed while
            // the system was up would otherwise wait for a full reboot. A bare stop and
            // start runs no boot script at all, and `ksud soft-reboot` -- which does replay
            // post-fs-data and post-mount -- stops zygote before it does, so post-mount.sh
            // finds no live zygote and sends no rearm.
            //
            // It is also the only safe point to swap the set: a module handle is an index
            // into the list its process read at startup, and a zygote restart takes
            // system_server and every app holding one down with it.
            if let Err(e) = context.refresh_modules() {
                warn!("Serving the previous module snapshot: {:?}", e);
            }
            stream.write_u8(1)?;
        }
        DaemonSocketAction::SystemServerStarted => {
            if !peer_is_root_or_system_server(&stream) {
                warn!("SystemServerStarted: rejecting request from untrusted peer {:?}", peer);
                return Ok(());
            }
            root_impl::take_over_umount();
            let value = constants::SYSTEM_SERVER_STARTED;
            utils::unix_datagram_sendto(CONTROLLER_SOCKET.get().unwrap(), &value.to_le_bytes())?;
        }
        DaemonSocketAction::RefreshModules => {
            if peer != Some(0) {
                warn!("RefreshModules: rejecting request from non-root peer {:?}", peer);
                stream.write_u8(0)?;
                return Ok(());
            }
            let _refresh_guard = context.refresh_lock.lock().unwrap();
            let ok = match context.refresh_modules() {
                Ok(_) => 1u8,
                Err(e) => {
                    warn!("Failed to refresh the module snapshot: {:?}", e);
                    0u8
                }
            };
            stream.write_u8(ok)?;
        }
        DaemonSocketAction::GetProcessFlags => handle_get_process_flags(&mut stream)?,
        DaemonSocketAction::UpdateMountNamespace => {
            handle_update_mount_namespace(&mut stream, context)?;
        }
        DaemonSocketAction::ReadModules => {
            if !peer_is_root_or_system_server(&stream) {
                warn!("ReadModules: rejecting request from untrusted peer {:?}", peer);
                stream.write_usize(0)?;
                return Ok(());
            }
            handle_read_modules(&mut stream, context)?;
        }
        DaemonSocketAction::RequestCompanionSocket => {
            if !peer_is_root_or_system_server(&stream) {
                warn!(
                    "RequestCompanionSocket: rejecting request from untrusted peer {:?}",
                    peer
                );
                stream.write_u8(0)?;
                return Ok(());
            }
            handle_request_companion_socket(&mut stream, context)?;
        }
        DaemonSocketAction::RequestZnCompanionSocket => {
            handle_request_zn_companion_socket(&mut stream, context)?;
        }
        DaemonSocketAction::GetModuleDir => {
            if !peer_is_root_or_system_server(&stream) {
                warn!("GetModuleDir: rejecting request from untrusted peer {:?}", peer);
                stream.write_u8(0)?;
                return Ok(());
            }
            handle_get_module_dir(&mut stream, context)?;
        }
        DaemonSocketAction::GetSharedMemoryFd => {
            if peer != Some(0) {
                warn!("GetSharedMemoryFd: rejecting request from non-root peer {:?}", peer);
                stream.write_u8(0)?;
                return Ok(());
            }
            handle_get_shared_memory_fd(&mut stream)?;
        }
        DaemonSocketAction::GetZnPlan => {
            if !peer_is_root_or_system_server(&stream) {
                warn!("GetZnPlan: rejecting request from untrusted peer {:?}", peer);
                stream.write_string("")?;
                stream.write_usize(0)?;
                return Ok(());
            }
            handle_get_zn_plan(&mut stream, context, true)?;
        }
        DaemonSocketAction::ReportZnModule => {
            if !peer_is_root_or_system_server(&stream) {
                warn!("ReportZnModule: rejecting request from untrusted peer {:?}", peer);
                stream.write_u8(0)?;
                return Ok(());
            }
            handle_report_zn_module(&mut stream, context)?;
        }
        DaemonSocketAction::RegisterZnCompanionBroker => {
            if peer != Some(0) {
                warn!(
                    "RegisterZnCompanionBroker: rejecting request from non-root peer {:?}",
                    peer
                );
                stream.write_u8(0)?;
                return Ok(());
            }
            handle_register_zn_companion_broker(&mut stream, context)?;
        }
        DaemonSocketAction::GetZnFilePlan => {
            if peer != Some(0) {
                warn!("GetZnFilePlan: rejecting request from non-root peer {:?}", peer);
                stream.write_string("")?;
                stream.write_usize(0)?;
                return Ok(());
            }
            handle_get_zn_plan(&mut stream, context, false)?;
        }
        DaemonSocketAction::AcquireUnshareLock => {
            handle_acquire_unshare_lock(&mut stream)?;
        }
    }
    Ok(())
}

/// Initializes global path variables from the daemon work directory.
fn initialize_globals(tmp_path: Option<&str>, self_exe: PathBuf) -> Result<()> {
    let tmp_path = match tmp_path {
        // The normal path: the loader passes the work directory via `--workdir`.
        Some(path) if !path.is_empty() => path.to_owned(),
        Some(_) => bail!("TMP_PATH daemon argument is empty"),
        // Escape hatch for manual invocation without `--workdir`.
        None => std::env::var("TMP_PATH").context("TMP_PATH environment variable not set")?,
    };
    let _ = SELF_EXE.set(self_exe);
    TMP_PATH.set(tmp_path).unwrap();
    exclude::init(TMP_PATH.get().unwrap());

    // Prevent two daemon instances for the same ABI from racing on the control socket.
    let lock_path = format!(
        "{}/{}",
        TMP_PATH.get().unwrap(),
        lp_select!("daemon32.lock", "daemon64.lock")
    );
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("Failed to open daemon lock {}", lock_path))?;
    const MAX_LOCK_BUSY_RETRIES: u32 = 20;
    let mut busy_retries = 0u32;
    loop {
        let ret = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if ret == 0 {
            break;
        }
        let err = Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(code)
                if (code == libc::EWOULDBLOCK || code == libc::EAGAIN)
                    && busy_retries < MAX_LOCK_BUSY_RETRIES =>
            {
                busy_retries += 1;
                thread::sleep(Duration::from_millis(25));
            }
            _ => {
                bail!(
                    "Another zygiskd instance already holds {}: {}",
                    lock_path,
                    err
                );
            }
        }
    }
    let _ = DAEMON_LOCK.set(lock_file);

    let work_dir = TMP_PATH.get().unwrap();
    sweep_stale_tmp_artifacts_in(Path::new(work_dir), Path::new(constants::PATH_MODULES_DIR));
    let boot_salt = utils::read_boot_salt(work_dir);
    CONTROLLER_SOCKET
        .set(utils::monitor_socket_name_with_salt(work_dir, &boot_salt))
        .unwrap();
    DAEMON_SOCKET_NAME
        .set(utils::daemon_socket_name_with_salt(work_dir, &boot_salt))
        .unwrap();
    if let Err(e) = initialize_shared_memory() {
        warn!(
            "Failed to initialize shared memory cache (falling back to RPC): {:#}",
            e
        );
    }
    Ok(())
}

fn get_kernel_version() -> String {
    Command::new("/system/bin/uname")
        .arg("-r")
        .output()
        .ok()
        .and_then(|output| {
            if output.status.success() {
                String::from_utf8(output.stdout).ok()
            } else {
                None
            }
        })
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "Unknown".to_string())
}

fn get_device_sdk() -> String {
    utils::get_property("ro.build.version.sdk").unwrap_or_else(|_| "Unknown".to_string())
}

fn get_device_abi() -> String {
    let abi = utils::get_property("ro.product.cpu.abi").unwrap_or_else(|_| "Unknown".to_string());
    let arch = std::env::consts::ARCH;
    format!("{} ({})", abi, arch)
}

/// Sends initial status information to the controller.
fn send_startup_info(modules: &[Module]) -> Result<()> {
    let mut msg = Vec::<u8>::new();
    let info = match root_impl::get() {
        root_impl::RootImpl::APatch
        | root_impl::RootImpl::KernelSU
        | root_impl::RootImpl::Magisk => {
            msg.extend_from_slice(&constants::DAEMON_SET_INFO.to_le_bytes());
            
            let mut module_entries = Vec::new();
            for m in modules {
                module_entries.push(serde_json::json!({
                    "name": m.name,
                    "type": "zygisk",
                    "target": "zygote",
                    "companion": false
                }));
            }

            // Scan for Zygisk Next modules (zn_modules.txt)
            for (name, mod_dir) in
                crate::zn_config::iter_active_module_dirs(Path::new(constants::PATH_MODULES_DIR))
            {
                let zn_file = mod_dir.join("zn_modules.txt");
                if zn_file.exists() {
                    let (targets, has_companion) =
                        crate::zn_config::summarize_module_zn_config(&zn_file).unwrap_or_default();
                    module_entries.push(serde_json::json!({
                        "name": name,
                        "type": "next",
                        "target": if targets.is_empty() { "unknown".to_string() } else { targets.join(", ") },
                        "companion": has_companion
                    }));
                }
            }

            let modules_json =
                serde_json::to_string(&module_entries).unwrap_or_else(|_| "[]".to_string());
            let mut extra = String::new();
            if let Some(uapi) = root_impl::ksu_uapi_version() {
                extra.push_str(&format!("\nksu_uapi_version={}", uapi));
                if root_impl::ksu_policy_cache_active() {
                    extra.push_str("\nksu_policy_cache=uapi_v7");
                }
            }
            format!(
                "root_implementation={:?}\nmodules_count={}\nmodules_list={}\ndevice_kernel={}\ndevice_sdk={}\ndevice_abi={}{}",
                root_impl::get(),
                module_entries.len(),
                modules_json,
                get_kernel_version(),
                get_device_sdk(),
                get_device_abi(),
                extra
            )
        }
        _ => {
            msg.extend_from_slice(&constants::DAEMON_SET_ERROR_INFO.to_le_bytes());
            format!("root_implementation=Invalid({:?})", root_impl::get())
        }
    };
    msg.extend_from_slice(&(info.len() as u32 + 1).to_le_bytes());
    msg.extend_from_slice(info.as_bytes());
    msg.push(0); // Null terminator
    utils::unix_datagram_sendto(CONTROLLER_SOCKET.get().unwrap(), &msg)
        .context("Failed to send startup info to controller")
}

/// Returns the compile-time Android ABI for this daemon binary (immune to property spoofing).
fn get_arch() -> Result<&'static str> {
    #[cfg(target_arch = "aarch64")]
    {
        Ok("arm64-v8a")
    }
    #[cfg(target_arch = "arm")]
    {
        Ok("armeabi-v7a")
    }
    #[cfg(target_arch = "x86_64")]
    {
        Ok("x86_64")
    }
    #[cfg(target_arch = "x86")]
    {
        Ok("x86")
    }
    #[cfg(target_arch = "riscv64")]
    {
        Ok("riscv64")
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64"
    )))]
    {
        bail!("Unsupported target architecture")
    }
}

/// Scans the module directory, loads valid modules, and creates memfds for their libraries.
fn load_modules() -> Result<Vec<Module>> {
    let arch = get_arch()?;
    debug!("Daemon architecture: {arch}");

    let mut modules = Vec::new();
    match fs::read_dir(constants::PATH_MODULES_DIR) {
        Ok(_) => {}
        // No module directory at all means no modules, which is the normal state on a
        // build with no root framework. Anything else is a failure to read a directory
        // that does exist, and must be reported rather than passed off as an empty set:
        // `refresh_modules` would otherwise retire every live module and call it success.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            warn!("No module directory at {}", constants::PATH_MODULES_DIR);
            return Ok(modules);
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("Failed to read {}", constants::PATH_MODULES_DIR));
        }
    }

    for (name, mod_dir) in
        crate::zn_config::iter_active_module_dirs(Path::new(constants::PATH_MODULES_DIR))
    {
        let so_path = mod_dir.join(format!("zygisk/{arch}.so"));
        if !so_path.exists() {
            continue;
        }

        info!("Loading module `{}`...", name);
        match create_library_fd(&so_path, ZYGISK_MODULE_MEMFD_NAME) {
            Ok(lib_fd) => {
                modules.push(Module {
                    name,
                    lib_fd,
                    companion: Mutex::new(None),
                });
            }
            Err(e) => {
                warn!("Failed to create library fd for `{}`: {}", name, e);
            }
        };
    }

    Ok(modules)
}

fn is_memfd_fallback_error(err: &Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL))
        || err.raw_os_error() == Some(libc::EOPNOTSUPP)
        || err.raw_os_error() == Some(libc::ENOTSUP)
}

fn try_create_memfd(name: &str) -> std::result::Result<(memfd::Memfd, bool), Error> {
    if MEMFD_UNSUPPORTED.load(Ordering::Relaxed) {
        return Err(Error::from_raw_os_error(libc::ENOSYS));
    }
    match memfd::MemfdOptions::default().allow_sealing(true).create(name) {
        Ok(m) => Ok((m, true)),
        Err(memfd::Error::Create(e)) if e.raw_os_error() == Some(libc::EINVAL) => {
            match memfd::MemfdOptions::default().allow_sealing(false).create(name) {
                Ok(m) => Ok((m, false)),
                Err(memfd::Error::Create(e2)) => {
                    if is_memfd_fallback_error(&e2)
                        && !MEMFD_UNSUPPORTED.swap(true, Ordering::Relaxed)
                    {
                        warn!(
                            "memfd_create unsupported by kernel ({}); falling back to unlinked files in TMP_PATH",
                            e2
                        );
                    }
                    Err(e2)
                }
                Err(other) => Err(Error::other(other)),
            }
        }
        Err(memfd::Error::Create(e)) => {
            if is_memfd_fallback_error(&e) && !MEMFD_UNSUPPORTED.swap(true, Ordering::Relaxed) {
                warn!(
                    "memfd_create unsupported by kernel ({}); falling back to unlinked files in TMP_PATH",
                    e
                );
            }
            Err(e)
        }
        Err(other) => Err(Error::other(other)),
    }
}

fn is_stale_tmp_artifact_name(name: &str) -> bool {
    name == "zn_modules_state.tmp"
        || name.starts_with("runtime-ext.")
        || name.starts_with("native-ext.")
        || name.starts_with("gfxstats-cache.")
}

fn is_stale_zn_lib_staging_name(name: &str) -> bool {
    name.starts_with('.') && name.contains(".new.")
}

fn staged_zn_lib_filename(so_path: &Path) -> String {
    let file_name = so_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("module.so");
    format!("{:016x}_{}", stable_path_hash64(so_path), file_name)
}

fn collect_active_zn_lib_filenames(modules_dir: &Path) -> std::collections::HashSet<String> {
    let mut active = std::collections::HashSet::new();
    for (mod_name, mod_dir) in crate::zn_config::iter_active_module_dirs(modules_dir) {
        let zn_file = mod_dir.join("zn_modules.txt");
        let Ok(content) = fs::read_to_string(&zn_file) else {
            continue;
        };
        let Ok(canonical_mod) = fs::canonicalize(&mod_dir) else {
            continue;
        };
        for raw_line in content.lines() {
            let Some(parsed) = crate::zn_config::parse_zn_line(raw_line, Some(&mod_name)) else {
                continue;
            };
            let candidate = if parsed.lib_subpath.starts_with('/') {
                PathBuf::from(&parsed.lib_subpath)
            } else {
                mod_dir.join(&parsed.lib_subpath)
            };
            let Ok(canonical_lib) = fs::canonicalize(&candidate) else {
                continue;
            };
            if canonical_lib.starts_with(&canonical_mod) && canonical_lib != canonical_mod {
                active.insert(staged_zn_lib_filename(&canonical_lib));
            }
        }
    }
    active
}

fn prune_stale_zn_libs_in(work_dir: &Path, modules_dir: &Path) {
    let zn_libs_dir = work_dir.join("zn_libs");
    let Ok(entries) = fs::read_dir(&zn_libs_dir) else {
        return;
    };
    let active_names = modules_dir
        .exists()
        .then(|| collect_active_zn_lib_filenames(modules_dir));

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        if is_stale_zn_lib_staging_name(name)
            || active_names
                .as_ref()
                .is_some_and(|active| !active.contains(name))
        {
            let _ = fs::remove_file(&path);
        }
    }
}

fn sweep_stale_tmp_artifacts_in(work_dir: &Path, modules_dir: &Path) {
    if let Ok(entries) = fs::read_dir(work_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let os_name = entry.file_name();
            if let Some(name) = os_name.to_str()
                && is_stale_tmp_artifact_name(name)
            {
                let _ = fs::remove_file(&path);
            }
        }
    }
    prune_stale_zn_libs_in(work_dir, modules_dir);
}

struct UnlinkOnDrop(PathBuf);

impl Drop for UnlinkOnDrop {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn create_unlinked_backing_files(
    dir: &Path,
    name: &str,
    populate: impl FnOnce(&mut fs::File) -> Result<()>,
) -> Result<(fs::File, fs::File)> {
    for _attempt in 0..16 {
        let seq = FALLBACK_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("{}.{}.{}", name, std::process::id(), seq));
        let mut rw_file = match fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("Failed to create memfd fallback file {}", path.display())
                });
            }
        };
        let _unlink = UnlinkOnDrop(path.clone());
        rw_file.set_permissions(fs::Permissions::from_mode(0o644))?;
        set_system_lib_file_xattr(&path);
        populate(&mut rw_file)?;
        rw_file.flush()?;
        let ro_file = fs::File::open(&path).with_context(|| {
            format!(
                "Failed to open read-only handle for fallback file {}",
                path.display()
            )
        })?;
        return Ok((rw_file, ro_file));
    }
    bail!(
        "Failed to create unique unlinked fallback file in {} for `{}`",
        dir.display(),
        name
    );
}

fn create_library_fd_in(
    so_path: &Path,
    memfd_name: &str,
    fallback_dir: Option<&Path>,
    allow_memfd: bool,
) -> Result<OwnedFd> {
    if allow_memfd {
        match try_create_memfd(memfd_name) {
            Ok((memfd, sealing_allowed)) => {
                // Copy the library content into the memfd.
                let file = fs::File::open(so_path)?;
                let mut reader = std::io::BufReader::new(file);
                let mut writer = memfd.as_file();
                std::io::copy(&mut reader, &mut writer)?;

                if sealing_allowed {
                    // Apply seals to make the memfd immutable.
                    let mut seals = memfd::SealsHashSet::new();
                    seals.insert(memfd::FileSeal::SealShrink);
                    seals.insert(memfd::FileSeal::SealGrow);
                    seals.insert(memfd::FileSeal::SealWrite);
                    seals.insert(memfd::FileSeal::SealSeal);

                    if let Err(e) = memfd.add_seals(&seals) {
                        // Ignore errors for the sake of compatibility
                        warn!("Failed to add seals : {}", e);
                    }
                }

                let rw_fd = OwnedFd::from(memfd.into_file());
                let ro_file = fs::File::open(format!("/proc/self/fd/{}", rw_fd.as_raw_fd()))
                    .context("Failed to reopen module memfd read-only")?;
                return Ok(OwnedFd::from(ro_file));
            }
            Err(e) if is_memfd_fallback_error(&e) => {}
            Err(e) => return Err(e.into()),
        }
    }

    let dir = fallback_dir
        .ok_or_else(|| anyhow::anyhow!("TMP_PATH not initialized for memfd fallback"))?;
    let (_rw_file, ro_file) = create_unlinked_backing_files(dir, memfd_name, |writer| {
        let file = fs::File::open(so_path)?;
        let mut reader = std::io::BufReader::new(file);
        std::io::copy(&mut reader, writer)?;
        Ok(())
    })?;
    Ok(OwnedFd::from(ro_file))
}

/// Creates a sealed, read-only memfd (or unlinked fallback file on pre-3.17 kernels)
/// containing the module's shared library.
fn create_library_fd(so_path: &Path, memfd_name: &str) -> Result<OwnedFd> {
    create_library_fd_in(
        so_path,
        memfd_name,
        TMP_PATH.get().map(Path::new),
        true,
    )
}

/// Creates and binds the main daemon Unix socket.
fn create_daemon_socket() -> Result<UnixListener> {
    // The listening socket keeps the zygote SID via sockcreate so the existing
    // `zygote`/`system_server` unix_stream_socket connectto rules apply unchanged.
    utils::set_socket_create_context("u:r:zygote:s0")?;
    let listener = utils::unix_listener_abstract(DAEMON_SOCKET_NAME.get().unwrap());
    let _ = utils::set_socket_create_context("");
    listener
}

fn daemon_exe_path() -> PathBuf {
    SELF_EXE
        .get()
        .cloned()
        .or_else(|| std::env::args().next().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("zygiskd"))
}

/// Spawns a companion process for a module: this binary re-executed as
/// `companion <fd>`, holding one end of a socket pair.
fn spawn_companion(context: &AppContext, name: &str, lib_fd: RawFd) -> Result<Option<UnixStream>> {
    let (mut daemon_sock, companion_sock) = UnixStream::pair()?;
    let _ = daemon_sock.set_read_timeout(Some(COMPANION_HANDSHAKE_TIMEOUT));
    let _ = daemon_sock.set_write_timeout(Some(COMPANION_HANDSHAKE_TIMEOUT));

    let self_exe = daemon_exe_path();
    let nice_name = self_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("zygiskd");

    let companion_fd = companion_sock.as_raw_fd();
    let mut command = Command::new(&self_exe);
    command
        .arg0(format!("{}-{}", nice_name, name))
        .arg("companion")
        .arg(companion_fd.to_string());
    // The socket is the one fd that has to survive exec, and clearing the flag is all a
    // child forked from a multi-threaded process should do before it is replaced.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(companion_fd, libc::F_SETFD, 0) == -1 {
                return Err(Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = command.spawn().context("Failed to spawn companion")?;
    // The companion owns its copy now. Keeping ours would deny the read below the EOF it
    // needs when a companion dies before answering.
    drop(companion_sock);

    let handshake_res = (|| -> Result<u8> {
        daemon_sock.write_string(name)?;
        utils::send_fd(daemon_sock.as_raw_fd(), lib_fd)?;
        daemon_sock.read_u8()
    })();

    // Wait for the companion's response to know if it loaded the module successfully.
    match handshake_res {
        Ok(0) => {
            drop(daemon_sock);
            let _ = child.kill();
            let _ = child.wait();
            Ok(None) // Module has no companion entry point or failed to load.
        }
        Ok(1) => {
            let _ = daemon_sock.set_read_timeout(None);
            // Keep write timeout active so a stalled companion cannot block send_fd() forever.
            context.pending_companions.lock().unwrap().push(child);
            Ok(Some(daemon_sock))
        }
        Ok(_) => {
            drop(daemon_sock);
            let _ = child.kill();
            let _ = child.wait();
            bail!("Invalid response from companion setup")
        }
        Err(e) => {
            drop(daemon_sock);
            let _ = child.kill();
            let _ = child.wait();
            Err(e)
        }
    }
}

// --- Action Handlers ---

fn is_shm_cacheable_uid(uid: i32) -> bool {
    uid >= 0 && ((uid as u32) % AID_USER_OFFSET) < AID_ISOLATED_START
}

fn compute_process_flags(
    is_manager: bool,
    granted_root: bool,
    root_should_umount: bool,
    exclude_unmount: Option<bool>,
    root_impl: root_impl::RootImpl,
) -> ProcessFlags {
    let mut flags = ProcessFlags::empty();

    if is_manager {
        flags |= ProcessFlags::PROCESS_IS_MANAGER;
    } else {
        if granted_root {
            flags |= ProcessFlags::PROCESS_GRANTED_ROOT;
        }
        if let Some(unmount) = exclude_unmount {
            flags |= ProcessFlags::PROCESS_EXCLUDED;
            flags.set(ProcessFlags::PROCESS_ON_DENYLIST, unmount);
        } else if root_should_umount {
            flags |= ProcessFlags::PROCESS_ON_DENYLIST;
        }
    }

    match root_impl {
        root_impl::RootImpl::APatch => flags |= ProcessFlags::PROCESS_ROOT_IS_APATCH,
        root_impl::RootImpl::KernelSU => flags |= ProcessFlags::PROCESS_ROOT_IS_KSU,
        root_impl::RootImpl::Magisk => flags |= ProcessFlags::PROCESS_ROOT_IS_MAGISK,
        _ => (), // No flag for None, TooOld, or Multiple
    }

    flags
}

fn handle_get_process_flags(stream: &mut UnixStream) -> Result<()> {
    let uid = stream.read_u32()? as i32;

    // Legitimate callers ask this while still running as zygote/root, before dropping
    // privileges to `uid`. An already-specialized app connecting directly to this
    // socket would otherwise be able to probe any other uid's root-grant/denylist
    // state, so it gets an empty, uncached answer instead.
    if utils::peer_uid(stream) != Some(0) {
        warn!("GetProcessFlags: rejecting request from non-root peer for uid {}", uid);
        stream.write_u32(0)?;
        return Ok(());
    }

    let cache_epoch = CACHE_INVALIDATION_EPOCH.load(Ordering::Acquire);
    let (is_manager, raw_granted_root, raw_root_should_umount) = root_impl::query_uid_policy(uid);
    let granted_root = !is_manager && raw_granted_root;
    let exclude_unmount = if is_manager {
        None
    } else {
        u32::try_from(uid).ok().and_then(exclude::lookup)
    };
    let root_should_umount = !is_manager && exclude_unmount.is_none() && raw_root_should_umount;
    let flags = compute_process_flags(
        is_manager,
        granted_root,
        root_should_umount,
        exclude_unmount,
        *root_impl::get(),
    );

    debug!(
        "Flags for UID {}: {:?} (manager={}, root={}, exclude_unmount={:?}, root_umount={})",
        uid, flags, is_manager, granted_root, exclude_unmount, root_should_umount
    );
    stream.write_u32(flags.bits())?;
    let ksu_shell_bypass = matches!(root_impl::get(), root_impl::RootImpl::KernelSU) && uid == 2000;
    if is_shm_cacheable_uid(uid) && !ksu_shell_bypass && root_impl::is_cacheable() {
        cache_process_flags(uid as u32, flags.bits(), cache_epoch);
    }
    Ok(())
}

fn handle_update_mount_namespace(stream: &mut UnixStream, context: &AppContext) -> Result<()> {
    let is_child_zygote = stream.read_u8()? != 0;

    // Only the zygote/root context, mid-specialize, legitimately needs to setns()
    // into the cached namespaces (setns itself would fail without CAP_SYS_ADMIN for
    // anyone else), but there's no reason to hand the fd out at all to a peer that
    // isn't root.
    let Some(cred) = utils::peer_cred(stream) else {
        warn!("UpdateMountNamespace: unable to verify peer credentials");
        stream.write_u8(0)?;
        return Ok(());
    };
    if cred.uid != 0 {
        warn!("UpdateMountNamespace: rejecting request from non-root peer uid {}", cred.uid);
        stream.write_u8(0)?;
        return Ok(());
    }

    if is_child_zygote
        && cred.pid > 0
        && context.mount_manager.process_has_conflicting_fd(cred.pid)
    {
        warn!(
            "UpdateMountNamespace: skipping Clean namespace for child zygote pid {} due to conflicting open FD",
            cred.pid
        );
        stream.write_u8(0)?;
        return Ok(());
    }

    let mut ns_fd = context.mount_manager.get_clean_namespace_fd();
    if ns_fd.is_none() {
        // On-demand self-heal after daemon respawn / hotinstall / ZygoteRestart race.
        // Always seed from a validated init-owned Zygote (never `cred.pid` itself) so
        // `/proc/<app_pid>/mountinfo` is never touched.
        let ppid = crate::monitor::proc_utils::get_ppid(cred.pid);
        let seed_pid = if ppid > 1
            && crate::monitor::proc_utils::get_ppid(ppid) == 1
            && crate::monitor::proc_utils::is_zygote_cmdline(ppid)
        {
            Some(ppid)
        } else {
            crate::monitor::proc_utils::find_zygotes()
                .into_iter()
                .find(|&zpid| zpid != cred.pid)
        }
        .filter(|&zpid| zpid != cred.pid);

        if let Some(seed_pid) = seed_pid {
            warn!(
                "Clean namespace not cached yet; self-healing from zygote pid {} for requester pid {}",
                seed_pid, cred.pid
            );
            let _ = stream.set_read_timeout(Some(CACHE_MOUNT_NS_IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(CACHE_MOUNT_NS_IO_TIMEOUT));
            root_impl::take_over_umount();
            match context.mount_manager.ensure_clean_namespace(seed_pid, false) {
                Ok(_) => {
                    ns_fd = context.mount_manager.get_clean_namespace_fd();
                }
                Err(e) => {
                    warn!(
                        "On-demand clean namespace self-heal from zygote pid {} failed: {:#}",
                        seed_pid, e
                    );
                }
            }
        }
    }

    if let Some(fd) = ns_fd {
        // Namespace is cached, send the FD to the client while keeping Arc<OwnedFd> alive.
        // SUCCESS: Send Status '1', then the FD.
        stream.write_u8(1)?;
        utils::send_fd(stream.as_raw_fd(), fd.as_raw_fd())?;
    } else {
        // FAILURE: Send Status '0'.
        // Do NOT send an FD or random u32 bytes, just stop here.
        warn!("Clean namespace is not cached yet.");
        stream.write_u8(0)?;
    }
    Ok(())
}

fn handle_acquire_unshare_lock(stream: &mut UnixStream) -> Result<()> {
    if utils::peer_uid(stream) != Some(0) {
        warn!("AcquireUnshareLock: rejecting request from non-root peer");
        let _ = stream.write_u8(0);
        return Ok(());
    }

    let Some(_slot_guard) = UnshareLockSlotGuard::try_acquire() else {
        warn!(
            "AcquireUnshareLock: concurrent handler cap ({}) reached; denying",
            MAX_UNSHARE_LOCK_WAITERS
        );
        let _ = stream.write_u8(0);
        return Ok(());
    };

    let lock_path = Path::new(TMP_PATH.get().unwrap()).join(constants::UNSHARE_LOCK_NAME);
    let lock_file = match fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&lock_path)
    {
        Ok(f) => f,
        Err(e) => {
            warn!("AcquireUnshareLock: failed to open {:?}: {}", lock_path, e);
            let _ = stream.write_u8(0);
            return Ok(());
        }
    };

    let wait_deadline = Instant::now() + UNSHARE_LOCK_WAIT_TIMEOUT;
    loop {
        let ret = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if ret == 0 {
            break;
        }
        let err = Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => {}
            _ => {
                warn!("AcquireUnshareLock: flock failed on {:?}: {}", lock_path, err);
                let _ = stream.write_u8(0);
                return Ok(());
            }
        }
        let remaining = wait_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            warn!(
                "AcquireUnshareLock: timed out waiting for {:?} after {}s",
                lock_path,
                UNSHARE_LOCK_WAIT_TIMEOUT.as_secs()
            );
            let _ = stream.write_u8(0);
            return Ok(());
        }
        let sleep_ms = remaining
            .min(UNSHARE_LOCK_RETRY_INTERVAL)
            .as_millis()
            .clamp(1, i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLIN | libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR,
            revents: 0,
        };
        let pret = unsafe { libc::poll(&mut pfd, 1, sleep_ms) };
        if pret < 0 {
            if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            warn!(
                "AcquireUnshareLock: wait poll failed: {}",
                Error::last_os_error()
            );
            return Ok(());
        }
        if pret > 0
            && (pfd.revents
                & (libc::POLLIN | libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR | libc::POLLNVAL))
                != 0
        {
            return Ok(());
        }
    }

    stream.write_u8(1)?;

    // Hold the exclusive flock until the peer disconnects (EOF/HUP) or the safety ceiling
    // expires. Dropping `lock_file` releases the lock automatically, including on crash.
    let deadline = Instant::now() + UNSHARE_LOCK_HOLD_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            warn!(
                "AcquireUnshareLock: timed out after {}s; releasing lock",
                UNSHARE_LOCK_HOLD_TIMEOUT.as_secs()
            );
            break;
        }
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLIN | libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR,
            revents: 0,
        };
        let pret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if pret < 0 {
            if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            warn!(
                "AcquireUnshareLock: poll failed: {}",
                Error::last_os_error()
            );
            break;
        }
        if pret == 0 {
            warn!(
                "AcquireUnshareLock: timed out after {}s; releasing lock",
                UNSHARE_LOCK_HOLD_TIMEOUT.as_secs()
            );
            break;
        }
        if (pfd.revents & (libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            break;
        }
        if (pfd.revents & libc::POLLIN) != 0 {
            let mut b = [0u8; 1];
            let _ = stream.read(&mut b);
            break;
        }
    }

    drop(lock_file);
    Ok(())
}

fn handle_read_modules(stream: &mut UnixStream, context: &AppContext) -> Result<()> {
    // Every injected process comes through here, which is what keeps a companion that
    // died between refreshes from staying a zombie for long.
    context.reap_companions();
    // One snapshot for the whole reply, so the count written first always matches the
    // number of entries that follow even if a refresh lands mid-reply.
    let modules = context.modules();
    stream.write_usize(modules.len())?;
    for module in modules.iter() {
        stream.write_string(&module.name)?;
        utils::send_fd(stream.as_raw_fd(), module.lib_fd.as_raw_fd())?;
    }
    Ok(())
}

/// Resolves a client-supplied module index against a snapshot.
///
/// The index comes from a previous `ReadModules` reply, so a client holding one from a
/// retired snapshot can present an index this one no longer has.
fn module_at(modules: &Arc<Vec<Module>>, index: usize) -> Result<&Module> {
    modules
        .get(index)
        .with_context(|| format!("Module index {} is out of range ({})", index, modules.len()))
}

fn handle_request_companion_socket(stream: &mut UnixStream, context: &AppContext) -> Result<()> {
    let index = stream.read_usize()?;
    let modules = context.modules();
    let module = match module_at(&modules, index) {
        Ok(module) => module,
        Err(e) => {
            warn!("{}", e);
            // Tell the client no companion is available rather than dropping the
            // connection, which is what it already handles.
            stream.write_u8(0)?;
            return Ok(());
        }
    };
    let mut companion = module.companion.lock().unwrap();

    // Check if the existing companion socket is still alive.
    if let Some(sock) = companion.as_ref() {
        if !utils::is_socket_alive(sock) {
            error!(
                "Companion for module `{}` appears to have crashed.",
                module.name
            );
            companion.take();
        }
    }

    // If no companion exists, try to spawn one.
    if companion.is_none() {
        match spawn_companion(context, &module.name, module.lib_fd.as_raw_fd()) {
            Ok(Some(sock)) => {
                trace!("Spawned new companion for `{}`.", module.name);
                *companion = Some(sock);
            }
            Ok(None) => {
                warn!(
                    "Module `{}` does not have a companion entry point.",
                    module.name
                );
            }
            Err(e) => {
                warn!("Failed to spawn companion for `{}`: {}", module.name, e);
            }
        };
    }

    // Send the companion FD to the client if available.
    if let Some(sock) = companion.as_ref() {
        // Clear daemon IPC timeouts before handing the socket off to a long-lived companion.
        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(None);
        if let Err(e) = utils::send_fd(sock.as_raw_fd(), stream.as_raw_fd()) {
            error!(
                "Failed to send companion socket FD for module `{}`: {}",
                module.name, e
            );
            companion.take();
            context.reap_companions();
            let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));
            // Inform client of failure.
            stream.write_u8(0)?;
        }
        // If successful, the companion itself will notify the client.
    } else {
        // Inform client that no companion is available.
        stream.write_u8(0)?;
    }
    Ok(())
}

fn is_allowed_zn_companion(canonical_lib: &Path) -> bool {
    crate::zn_config::is_allowed_zn_companion_in(
        Path::new(constants::PATH_MODULES_DIR),
        canonical_lib,
    )
}

fn collect_allowed_zn_companions() -> std::collections::HashSet<PathBuf> {
    crate::zn_config::collect_allowed_zn_companions_in(Path::new(constants::PATH_MODULES_DIR))
}

fn is_unix_stream_socket(fd: RawFd) -> bool {
    let mut sock_type: libc::c_int = 0;
    let mut sock_type_len = size_of::<libc::c_int>() as libc::socklen_t;
    let type_ok = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&raw mut sock_type).cast::<libc::c_void>(),
            &raw mut sock_type_len,
        )
    };
    if type_ok != 0 || sock_type != libc::SOCK_STREAM {
        return false;
    }
    let mut sock_domain: libc::c_int = 0;
    let mut sock_domain_len = size_of::<libc::c_int>() as libc::socklen_t;
    let domain_ok = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&raw mut sock_domain).cast::<libc::c_void>(),
            &raw mut sock_domain_len,
        )
    };
    domain_ok == 0 && sock_domain == libc::AF_UNIX
}

/// Forwards `client_fd` to the ZN companion process for `canonical_lib`, spawning (or
/// respawning) the companion on demand. Returns `true` if the FD was handed to the
/// companion (which is then responsible for writing the 1-byte readiness ack), or `false`
/// if forwarding failed and the caller should fail the client connection.
fn dispatch_zn_companion_fd(context: &AppContext, canonical_lib: &Path, client_fd: RawFd) -> bool {
    // Acquire only a per-module mutex so spawning one ZN companion does not block others,
    // and track generation across `clear_zn_companions()` so detached slots never spawn duplicates.
    let (gen_before, slot) = {
        let mut table = context.zn_companions.lock().unwrap();
        let generation = context.zn_companions_gen.load(Ordering::Acquire);
        let slot = Arc::clone(
            table
                .entry(canonical_lib.to_path_buf())
                .or_insert_with(|| Arc::new(Mutex::new(None))),
        );
        (generation, slot)
    };
    let mut companion = slot.lock().unwrap();
    if context.zn_companions_gen.load(Ordering::Acquire) != gen_before {
        companion.take();
        return false;
    }

    if let Some(sock) = companion.as_ref() {
        if !utils::is_socket_alive(sock) {
            warn!(
                "ZN companion for `{}` appears to have crashed.",
                canonical_lib.display()
            );
            companion.take();
        }
    }

    if companion.is_none() {
        context.reap_companions();
        match spawn_zn_companion(context, canonical_lib) {
            Ok(Some(sock)) => {
                if context.zn_companions_gen.load(Ordering::Acquire) != gen_before {
                    // `zn_companions` was cleared while spawning; drop so this superseded
                    // companion exits cleanly instead of lingering in a detached slot.
                    drop(sock);
                    context.reap_companions();
                    return false;
                }
                trace!(
                    "Spawned new ZN companion for `{}`.",
                    canonical_lib.display()
                );
                *companion = Some(sock);
            }
            Ok(None) => {
                warn!(
                    "ZN module `{}` does not have a companion entry point.",
                    canonical_lib.display()
                );
            }
            Err(e) => {
                warn!(
                    "Failed to spawn ZN companion for `{}`: {}",
                    canonical_lib.display(),
                    e
                );
            }
        }
    }

    if let Some(sock) = companion.as_ref() {
        match utils::send_fd(sock.as_raw_fd(), client_fd) {
            Ok(()) => return true,
            Err(e) => {
                error!(
                    "Failed to send ZN companion FD for `{}`: {}",
                    canonical_lib.display(),
                    e
                );
                // Drop the broken companion socket so the next request can respawn cleanly.
                companion.take();
                context.reap_companions();
            }
        }
    }
    false
}

fn handle_request_zn_companion_socket(stream: &mut UnixStream, context: &AppContext) -> Result<()> {
    let conn_id = stream.read_string()?;
    let raw_lib_path = stream.read_string()?;
    let canonical_lib = match fs::canonicalize(&raw_lib_path) {
        Ok(p)
            if is_allowed_zn_companion(&p)
                && context.zn_sessions.lock().unwrap().contains(&conn_id, &p) =>
        {
            p
        }
        _ => {
            warn!(
                "RequestZnCompanionSocket: rejecting unauthorized ZN companion `{}` (conn_id_len={})",
                raw_lib_path,
                conn_id.len()
            );
            stream.write_u8(0)?;
            return Ok(());
        }
    };

    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    if !dispatch_zn_companion_fd(context, &canonical_lib, stream.as_raw_fd()) {
        let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));
        stream.write_u8(0)?;
    }
    // If dispatch succeeded, the companion itself writes the 1-byte readiness ack.
    Ok(())
}

struct ZnBrokerGuard {
    context: Arc<AppContext>,
    key: (PathBuf, u64),
}

impl Drop for ZnBrokerGuard {
    fn drop(&mut self) {
        self.context.zn_brokers.lock().unwrap().remove(&self.key);
    }
}

fn handle_register_zn_companion_broker(
    stream: &mut UnixStream,
    context: &Arc<AppContext>,
) -> Result<()> {
    let raw_lib_path = stream.read_string()?;
    let broker_fd = utils::recv_fd_cloexec(stream.as_raw_fd())
        .context("RegisterZnCompanionBroker: failed to receive broker FD")?;

    let canonical_lib = match fs::canonicalize(&raw_lib_path) {
        Ok(p) if is_allowed_zn_companion(&p) => p,
        _ => {
            warn!(
                "RegisterZnCompanionBroker: rejecting unregistered ZN companion `{}`",
                raw_lib_path
            );
            stream.write_u8(0)?;
            return Ok(());
        }
    };

    let mut sock_type: libc::c_int = 0;
    let mut sock_type_len = size_of::<libc::c_int>() as libc::socklen_t;
    let getsock_ok = unsafe {
        libc::getsockopt(
            broker_fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            &mut sock_type as *mut _ as *mut libc::c_void,
            &mut sock_type_len,
        )
    };
    if getsock_ok != 0 || sock_type != libc::SOCK_DGRAM {
        warn!(
            "RegisterZnCompanionBroker: expected SOCK_DGRAM broker FD for `{}`, got type={}",
            canonical_lib.display(),
            sock_type
        );
        stream.write_u8(0)?;
        return Ok(());
    }

    let mut pipe_fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        let err = Error::last_os_error();
        warn!(
            "RegisterZnCompanionBroker: pipe2 failed for `{}`: {}",
            canonical_lib.display(),
            err
        );
        stream.write_u8(0)?;
        return Ok(());
    }
    let cancel_read = unsafe { std::os::fd::FromRawFd::from_raw_fd(pipe_fds[0]) };
    let cancel_write = unsafe { std::os::fd::FromRawFd::from_raw_fd(pipe_fds[1]) };

    let broker_id = context.next_zn_broker_id.fetch_add(1, Ordering::Relaxed);
    let broker_key = (canonical_lib.clone(), broker_id);
    let allowed_zn = collect_allowed_zn_companions();
    {
        let mut brokers = context.zn_brokers.lock().unwrap();
        brokers.retain(|(path, _), _| allowed_zn.contains(path));
        if brokers.len() >= MAX_ZN_BROKERS {
            warn!(
                "RegisterZnCompanionBroker: broker cap ({}) reached; rejecting `{}`",
                MAX_ZN_BROKERS,
                canonical_lib.display()
            );
            stream.write_u8(0)?;
            return Ok(());
        }
        brokers.insert(broker_key.clone(), cancel_write);
    }

    let broker_ctx = Arc::clone(context);
    let broker_lib = canonical_lib.clone();
    match thread::Builder::new()
        .stack_size(WORKER_STACK_SIZE)
        .spawn(move || {
            run_zn_companion_broker(broker_fd, cancel_read, broker_lib, broker_id, broker_ctx);
        }) {
        Ok(_) => {
            info!(
                "Registered ZN companion broker #{} for `{}`",
                broker_id,
                canonical_lib.display()
            );
            stream.write_u8(1)?;
        }
        Err(e) => {
            context.zn_brokers.lock().unwrap().remove(&broker_key);
            warn!(
                "Failed to spawn ZN companion broker thread for `{}`: {}",
                canonical_lib.display(),
                e
            );
            stream.write_u8(0)?;
        }
    }
    Ok(())
}

fn run_zn_companion_broker(
    broker_fd: OwnedFd,
    cancel_read: OwnedFd,
    canonical_lib: PathBuf,
    broker_id: u64,
    context: Arc<AppContext>,
) {
    let _broker_guard = ZnBrokerGuard {
        context: Arc::clone(&context),
        key: (canonical_lib.clone(), broker_id),
    };

    let mut pfds = [
        libc::pollfd {
            fd: broker_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: cancel_read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    loop {
        pfds[0].revents = 0;
        pfds[1].revents = 0;
        let ret = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if ret < 0 {
            let err = Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            warn!(
                "ZN companion broker poll failed for `{}`: {}",
                canonical_lib.display(),
                err
            );
            break;
        }

        if pfds[1].revents != 0 {
            debug!(
                "ZN companion broker #{} for `{}` cancelled, exiting.",
                broker_id,
                canonical_lib.display()
            );
            break;
        }

        if (pfds[0].revents & (libc::POLLERR | libc::POLLNVAL | libc::POLLHUP)) != 0
            && (pfds[0].revents & libc::POLLIN) == 0
        {
            debug!(
                "ZN companion broker #{} socket closed/errored for `{}` (revents={:#x}), exiting.",
                broker_id,
                canonical_lib.display(),
                pfds[0].revents
            );
            break;
        }

        if (pfds[0].revents & libc::POLLIN) != 0 {
            match utils::recv_fd_cloexec(broker_fd.as_raw_fd()) {
                Ok(client_fd) => {
                    if !is_unix_stream_socket(client_fd.as_raw_fd()) {
                        warn!(
                            "ZN companion broker #{} for `{}` rejected non-AF_UNIX/SOCK_STREAM fd",
                            broker_id,
                            canonical_lib.display()
                        );
                        continue;
                    }
                    if !is_allowed_zn_companion(&canonical_lib) {
                        warn!(
                            "ZN companion broker #{} for `{}` is no longer allowed; closing",
                            broker_id,
                            canonical_lib.display()
                        );
                        let fail_ack: u8 = 0;
                        unsafe {
                            libc::send(
                                client_fd.as_raw_fd(),
                                &fail_ack as *const u8 as *const libc::c_void,
                                1,
                                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                            );
                        }
                        break;
                    }
                    if !dispatch_zn_companion_fd(&context, &canonical_lib, client_fd.as_raw_fd()) {
                        let fail_ack: u8 = 0;
                        unsafe {
                            libc::send(
                                client_fd.as_raw_fd(),
                                &fail_ack as *const u8 as *const libc::c_void,
                                1,
                                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                            );
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        "ZN companion broker recv_fd failed for `{}`: {}",
                        canonical_lib.display(),
                        e
                    );
                    if matches!(
                        e.raw_os_error(),
                        Some(
                            libc::EBADF
                                | libc::ECONNRESET
                                | libc::ENOTCONN
                                | libc::ESHUTDOWN
                        )
                    ) || (pfds[0].revents & (libc::POLLERR | libc::POLLNVAL | libc::POLLHUP)) != 0
                    {
                        break;
                    }
                }
            }
        }
    }
}

fn spawn_zn_companion(context: &AppContext, lib_path: &Path) -> Result<Option<UnixStream>> {
    let (mut daemon_sock, companion_sock) = UnixStream::pair()?;
    let _ = daemon_sock.set_read_timeout(Some(COMPANION_HANDSHAKE_TIMEOUT));
    let _ = daemon_sock.set_write_timeout(Some(COMPANION_HANDSHAKE_TIMEOUT));
    let self_exe = daemon_exe_path();

    let companion_fd = companion_sock.as_raw_fd();
    let mut command = Command::new(&self_exe);
    command
        .arg0("zygiskd-zn-companion")
        .arg("zn-companion")
        .arg(lib_path)
        .arg(companion_fd.to_string());
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(companion_fd, libc::F_SETFD, 0) == -1 {
                return Err(Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = command.spawn().context("Failed to spawn ZN companion")?;
    drop(companion_sock);

    match daemon_sock.read_u8() {
        Ok(0) => {
            drop(daemon_sock);
            let _ = child.kill();
            let _ = child.wait();
            Ok(None)
        }
        Ok(1) => {
            let _ = daemon_sock.set_read_timeout(None);
            // Keep write timeout active so a stalled companion cannot block send_fd() forever.
            context.pending_companions.lock().unwrap().push(child);
            Ok(Some(daemon_sock))
        }
        Ok(_) => {
            drop(daemon_sock);
            let _ = child.kill();
            let _ = child.wait();
            bail!("Invalid response from ZN companion setup")
        }
        Err(e) => {
            drop(daemon_sock);
            let _ = child.kill();
            let _ = child.wait();
            Err(e)
        }
    }
}

fn handle_get_module_dir(stream: &mut UnixStream, context: &AppContext) -> Result<()> {
    let index = stream.read_usize()?;
    let modules = context.modules();
    let module = module_at(&modules, index)?;
    let dir_path = format!("{}/{}", constants::PATH_MODULES_DIR, module.name);
    let dir = fs::File::open(dir_path)?;
    utils::send_fd(stream.as_raw_fd(), dir.as_raw_fd())?;
    Ok(())
}

struct ZnPlanModule {
    lib_path: String,
    companion: bool,
    lib_fd: OwnedFd,
}

fn is_elf_matching_arch(path: &Path) -> bool {
    let mut file = match fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    use std::io::Read;
    let mut header = [0u8; 20];
    if file.read_exact(&mut header).is_err() {
        return false;
    }
    if &header[..4] != b"\x7FELF" {
        return false;
    }
    let expected_class = if cfg!(target_pointer_width = "64") { 2 } else { 1 };
    if header[4] != expected_class {
        return false;
    }
    let expected_data = if cfg!(target_endian = "little") { 1 } else { 2 };
    if header[5] != expected_data {
        return false;
    }
    let e_machine = match header[5] {
        1 => u16::from_le_bytes([header[18], header[19]]),
        2 => u16::from_be_bytes([header[18], header[19]]),
        _ => return false,
    };
    let expected_machine: u16 = if cfg!(target_arch = "aarch64") {
        183 // EM_AARCH64
    } else if cfg!(target_arch = "arm") {
        40 // EM_ARM
    } else if cfg!(target_arch = "x86_64") {
        62 // EM_X86_64
    } else if cfg!(target_arch = "x86") {
        3 // EM_386
    } else if cfg!(target_arch = "riscv64") {
        243 // EM_RISCV
    } else {
        return false;
    };
    e_machine == expected_machine
}

fn try_set_selinux_xattr(path: &Path, ctx: &[u8]) -> std::io::Result<()> {
    let Ok(c_path) = CString::new(path.to_string_lossy().as_bytes()) else {
        return Ok(());
    };
    let rc = unsafe {
        libc::lsetxattr(
            c_path.as_ptr(),
            c"security.selinux".as_ptr(),
            ctx.as_ptr() as *const libc::c_void,
            ctx.len(),
            0,
        )
    };
    if rc != 0 {
        let err = Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS)) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

fn set_system_file_xattr(path: &Path) {
    const CTX: &[u8] = b"u:object_r:system_file:s0\0";
    if let Err(err) = try_set_selinux_xattr(path, CTX) {
        warn!("lsetxattr {} failed: {}", path.display(), err);
    }
}

fn set_system_lib_file_xattr(path: &Path) {
    const CTX: &[u8] = b"u:object_r:system_lib_file:s0\0";
    if let Err(err) = try_set_selinux_xattr(path, CTX) {
        if err.raw_os_error() == Some(libc::EINVAL) {
            // Pre-Android 10 policies may not define `system_lib_file`.
            set_system_file_xattr(path);
        } else {
            warn!(
                "lsetxattr {} -> system_lib_file failed: {}",
                path.display(),
                err
            );
        }
    }
}

fn stable_path_hash64(path: &Path) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in path.as_os_str().as_encoded_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn create_staged_library_fd_in(dir: &Path, so_path: &Path) -> Result<OwnedFd> {
    fs::create_dir_all(dir)?;
    if let Ok(c_dir) = CString::new(dir.to_string_lossy().as_bytes()) {
        // On Android (uid 0), lock the staging dir to 0o555 while still allowing
        // root to stage new files via CAP_DAC_OVERRIDE; non-root test runs keep 0o755.
        let mode = if unsafe { libc::geteuid() == 0 } {
            0o555
        } else {
            0o755
        };
        unsafe { libc::chmod(c_dir.as_ptr(), mode) };
    }
    set_system_file_xattr(dir);

    let staged_name = staged_zn_lib_filename(so_path);
    let seq = FALLBACK_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let dst = dir.join(&staged_name);
    let staging = dir.join(format!(
        ".{}.new.{}.{}",
        staged_name,
        std::process::id(),
        seq
    ));

    let stage_result = (|| -> Result<OwnedFd> {
        fs::copy(so_path, &staging)?;
        if let Ok(c_staging) = CString::new(staging.to_string_lossy().as_bytes()) {
            unsafe { libc::chmod(c_staging.as_ptr(), 0o644) };
        }
        set_system_lib_file_xattr(&staging);
        // Open before rename so concurrent staging for the same module cannot
        // swap or unlink the inode out from under our handle.
        let file = fs::File::open(&staging)?;
        fs::rename(&staging, &dst)?;
        // Re-apply context after rename for filesystems that evaluate parent rules on link/rename.
        set_system_lib_file_xattr(&dst);
        Ok(OwnedFd::from(file))
    })();

    if stage_result.is_err() {
        let _ = fs::remove_file(&staging);
    }
    stage_result
}

fn create_staged_library_fd(so_path: &Path) -> Result<OwnedFd> {
    let tmp = TMP_PATH
        .get()
        .ok_or_else(|| anyhow::anyhow!("TMP_PATH not initialized"))?;
    let dir = PathBuf::from(tmp).join("zn_libs");
    create_staged_library_fd_in(&dir, so_path)
}

fn scan_zn_modules_for_target(
    process_name: &str,
    process_path: &str,
    use_memfd: bool,
) -> Result<Vec<ZnPlanModule>> {
    let mut results = Vec::new();
    let specs = crate::zn_config::scan_matching_zn_specs_in(
        Path::new(constants::PATH_MODULES_DIR),
        process_name,
        process_path,
    );
    let mut seen_libs = std::collections::HashSet::new();

    for spec in specs {
        let canonical_lib = spec.canonical_lib;
        let companion = spec.companion;

        if !is_elf_matching_arch(&canonical_lib) {
            trace!(
                "Skipping ZN module lib `{}`: architecture mismatch",
                canonical_lib.display()
            );
            continue;
        }

        let lib_path_str = canonical_lib.to_string_lossy().into_owned();
        if seen_libs.contains(&lib_path_str) {
            continue;
        }

        let fd_res = if use_memfd {
            create_library_fd(&canonical_lib, ZN_MODULE_MEMFD_NAME)
        } else {
            create_staged_library_fd(&canonical_lib)
        };

        match fd_res {
            Ok(lib_fd) => {
                info!(
                    "ZN: prepared module `{}` for {} (companion={}, memfd={})",
                    lib_path_str, process_name, companion, use_memfd
                );
                seen_libs.insert(lib_path_str.clone());
                results.push(ZnPlanModule {
                    lib_path: lib_path_str,
                    companion,
                    lib_fd,
                });
            }
            Err(e) => {
                warn!("Failed to prepare FD for ZN module `{}`: {}", lib_path_str, e);
            }
        }
    }

    Ok(results)
}

fn generate_zn_conn_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    utils::fill_random_bytes(&mut bytes).context("Failed to generate ZN session conn_id")?;
    Ok(utils::encode_hex_lower(&bytes))
}

fn handle_get_zn_plan(
    stream: &mut UnixStream,
    context: &AppContext,
    use_memfd: bool,
) -> Result<()> {
    let process_name = stream.read_string()?;
    let process_path = stream.read_string()?;
    debug!(
        "GetZnPlan request for process: name={}, path={}, memfd={}",
        process_name, process_path, use_memfd
    );

    let matching = scan_zn_modules_for_target(&process_name, &process_path, use_memfd)?;
    let conn_id = if use_memfd {
        let id = generate_zn_conn_id()?;
        let companion_libs: std::collections::HashSet<PathBuf> = matching
            .iter()
            .filter(|m| m.companion)
            .map(|m| PathBuf::from(&m.lib_path))
            .collect();
        if !companion_libs.is_empty() {
            context
                .zn_sessions
                .lock()
                .unwrap()
                .insert(id.clone(), companion_libs);
        }
        id
    } else {
        String::new()
    };

    stream.write_string(&conn_id)?;
    stream.write_usize(matching.len())?;

    for m in matching {
        stream.write_string(&m.lib_path)?;
        stream.write_u8(if m.companion { 1 } else { 0 })?;
        utils::send_fd(stream.as_raw_fd(), m.lib_fd.as_raw_fd())?;
    }
    Ok(())
}

fn write_zn_state_file(states: &HashMap<PathBuf, (u32, u32)>) {
    let Some(tmp) = TMP_PATH.get() else { return };
    let mut lines: Vec<String> = states
        .iter()
        .map(|(path, (injected, failed))| {
            let state = if *failed > 0 { "failed" } else if *injected > 0 { "injected" } else { "unknown" };
            format!("{} {}", state, path.display())
        })
        .collect();
    lines.sort();
    let target = PathBuf::from(tmp).join("zn_modules_state");
    let content = lines.join("\n") + "\n";
    if let Err(e) = utils::atomic_write_secure_file(&target, content.as_bytes(), 0o600) {
        warn!("Failed to write {}: {}", target.display(), e);
    }
}

fn handle_report_zn_module(stream: &mut UnixStream, context: &AppContext) -> Result<()> {
    let raw_lib_path = stream.read_string()?;
    let injected = stream.read_u8()? != 0;

    // Only canonical paths inside the modules directory are tracked.
    let modules_dir = fs::canonicalize(constants::PATH_MODULES_DIR)?;
    if let Ok(lib_path) = fs::canonicalize(&raw_lib_path) {
        if lib_path.strip_prefix(&modules_dir).is_ok() {
            let mut states = context.zn_states.lock().unwrap();
            let entry = states.entry(lib_path.clone()).or_insert((0, 0));
            if injected {
                entry.0 = entry.0.saturating_add(1);
            } else {
                entry.1 = entry.1.saturating_add(1);
            }
            info!(
                "ZN: module `{}` {} (injected={}, failed={})",
                lib_path.display(),
                if injected { "injected" } else { "failed to load" },
                entry.0,
                entry.1
            );
            write_zn_state_file(&states);
        } else {
            warn!("ZN: ignoring report for `{}` outside the modules directory", lib_path.display());
        }
    } else {
        warn!("ZN: ignoring report for unresolvable path `{}`", raw_lib_path);
    }
    stream.write_u8(1)?;
    Ok(())
}

fn handle_get_shared_memory_fd(stream: &mut UnixStream) -> Result<()> {
    if let Some(shm) = SHARED_MEMORY.get() {
        stream.write_u8(1)?;
        utils::send_fd(stream.as_raw_fd(), shm.ro_fd.as_raw_fd())?;
    } else {
        stream.write_u8(0)?;
    }
    Ok(())
}

fn map_shared_memory_rw(fd: RawFd, size: usize) -> Result<*mut libc::c_void> {
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        bail!("mmap shared memory failed: {}", Error::last_os_error());
    }
    Ok(ptr)
}

fn create_shared_memory_in(fallback_dir: Option<&Path>, allow_memfd: bool) -> Result<SharedShm> {
    let size = size_of::<constants::ShmLayout>();
    let memfd_res = if allow_memfd {
        match try_create_memfd(SHM_MEMFD_NAME) {
            Ok((memfd, sealing_allowed)) => Some((memfd, sealing_allowed)),
            Err(e) if is_memfd_fallback_error(&e) => None,
            Err(e) => return Err(e.into()),
        }
    } else {
        None
    };

    let (rw_fd, ro_fd, ptr) = if let Some((memfd, sealing_allowed)) = memfd_res {
        {
            let file = memfd.as_file();
            file.set_len(size as u64)?;
        }

        let rw_fd = OwnedFd::from(memfd.into_file());
        let ptr = map_shared_memory_rw(rw_fd.as_raw_fd(), size)?;

        if sealing_allowed {
            // Apply F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_FUTURE_WRITE | F_SEAL_SEAL after our own
            // writable mapping is established, and hand out a read-only fd opened via /proc/self/fd
            // so clients can never map or write to the shared memory memfd even on kernels without
            // F_SEAL_FUTURE_WRITE.
            const F_SEAL_FUTURE_WRITE: libc::c_int = 0x0010;
            let seals_with_future =
                libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | F_SEAL_FUTURE_WRITE | libc::F_SEAL_SEAL;
            if unsafe { libc::fcntl(rw_fd.as_raw_fd(), libc::F_ADD_SEALS, seals_with_future) } != 0
            {
                let basic_seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
                if unsafe { libc::fcntl(rw_fd.as_raw_fd(), libc::F_ADD_SEALS, basic_seals) } != 0 {
                    warn!(
                        "Failed to add seals to shared memory memfd: {}",
                        Error::last_os_error()
                    );
                }
            }
        }

        let ro_fd = match fs::File::open(format!("/proc/self/fd/{}", rw_fd.as_raw_fd())) {
            Ok(f) => OwnedFd::from(f),
            Err(e) => {
                unsafe {
                    libc::munmap(ptr, size);
                }
                return Err(e).context("Failed to open read-only handle for shared memory");
            }
        };
        (rw_fd, ro_fd, ptr)
    } else {
        let dir = fallback_dir
            .ok_or_else(|| anyhow::anyhow!("TMP_PATH not initialized for shared memory fallback"))?;
        let (rw_file, ro_file) = create_unlinked_backing_files(dir, SHM_MEMFD_NAME, |file| {
            file.set_len(size as u64)?;
            Ok(())
        })?;
        let rw_fd = OwnedFd::from(rw_file);
        let ro_fd = OwnedFd::from(ro_file);
        let ptr = map_shared_memory_rw(rw_fd.as_raw_fd(), size)?;
        (rw_fd, ro_fd, ptr)
    };

    let layout = unsafe { &mut *(ptr as *mut constants::ShmLayout) };
    layout.version.store(0, Ordering::Relaxed);
    for entry in layout.entries.iter_mut() {
        entry.uid.store(u32::MAX, Ordering::Relaxed);
        entry.flags.store(0, Ordering::Relaxed);
    }

    Ok(SharedShm {
        _rw_fd: rw_fd,
        ro_fd,
        layout: ptr as *mut _,
        len: size,
        write_lock: Mutex::new(()),
    })
}

fn initialize_shared_memory() -> Result<()> {
    let shm = create_shared_memory_in(TMP_PATH.get().map(Path::new), true)?;
    SHARED_MEMORY
        .set(shm)
        .map_err(|_| anyhow::anyhow!("Shared memory already initialized"))?;
    Ok(())
}

fn invalidate_process_flag_cache_in(shm: &SharedShm, epoch: &AtomicU64) {
    let _guard = shm.write_lock.lock().unwrap();
    epoch.fetch_add(1, Ordering::AcqRel);
    let layout = shm.layout();
    let base_version = layout.version.load(Ordering::Relaxed);
    layout
        .version
        .store(base_version.wrapping_add(1), Ordering::Relaxed);
    fence(Ordering::Release);

    for entry in layout.entries.iter() {
        entry.uid.store(u32::MAX, Ordering::Relaxed);
        entry.flags.store(0, Ordering::Relaxed);
    }

    layout
        .version
        .store(base_version.wrapping_add(2), Ordering::Release);
}

/// Drops every cached entry so the next `GetProcessFlags` of each uid reaches the daemon.
fn invalidate_process_flag_cache() {
    if let Some(shm) = SHARED_MEMORY.get() {
        invalidate_process_flag_cache_in(shm, &CACHE_INVALIDATION_EPOCH);
    } else {
        CACHE_INVALIDATION_EPOCH.fetch_add(1, Ordering::AcqRel);
    }
}

const DIR_WATCH_BASE_MASK: u32 = libc::IN_CLOSE_WRITE
    | libc::IN_MOVED_TO
    | libc::IN_MOVED_FROM
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_ATTRIB
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF;
const CONFIG_DIR_WATCH_MASK: u32 = DIR_WATCH_BASE_MASK | libc::IN_MODIFY;
const PKG_DIR_WATCH_MASK: u32 = DIR_WATCH_BASE_MASK;

#[repr(C, align(8))]
struct InotifyReadBuf([u8; 4096]);

#[derive(Default)]
struct InotifyDrainOutcome {
    config_changed: bool,
    packages_changed: bool,
    magisk_db_changed: bool,
    apatch_config_changed: bool,
    overflow: bool,
}

fn add_inotify_dir_watch(inotify_fd: RawFd, dir: &str, mask: u32) -> Option<libc::c_int> {
    let Ok(c_path) = CString::new(dir) else {
        return None;
    };
    let wd = unsafe { libc::inotify_add_watch(inotify_fd, c_path.as_ptr(), mask) };
    if wd >= 0 {
        Some(wd)
    } else {
        None
    }
}

fn drain_inotify_events(
    inotify_fd: RawFd,
    config_wd: &mut Option<libc::c_int>,
    pkg_wd: &mut Option<libc::c_int>,
    magisk_db_wd: &mut Option<libc::c_int>,
    apatch_wd: &mut Option<libc::c_int>,
) -> InotifyDrainOutcome {
    let mut outcome = InotifyDrainOutcome::default();
    let mut buf = InotifyReadBuf([0u8; 4096]);
    let hdr_size = size_of::<libc::inotify_event>();

    loop {
        let n = unsafe {
            libc::read(
                inotify_fd,
                buf.0.as_mut_ptr() as *mut libc::c_void,
                buf.0.len(),
            )
        };
        if n < 0 {
            let err = Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => break,
                _ => {
                    warn!("inotify read failed: {}", err);
                    break;
                }
            }
        }
        if n == 0 {
            break;
        }

        let total = n as usize;
        let mut offset = 0usize;
        while offset + hdr_size <= total {
            let ev = unsafe {
                std::ptr::read_unaligned(
                    buf.0.as_ptr().add(offset) as *const libc::inotify_event
                )
            };
            let name_len = ev.len as usize;
            let Some(record_len) = hdr_size.checked_add(name_len) else {
                break;
            };
            if offset + record_len > total {
                break;
            }

            if (ev.mask & libc::IN_Q_OVERFLOW) != 0 {
                outcome.overflow = true;
            }

            let is_config_wd = *config_wd == Some(ev.wd);
            let is_pkg_wd = *pkg_wd == Some(ev.wd);
            let is_magisk_wd = *magisk_db_wd == Some(ev.wd);
            let is_apatch_wd = *apatch_wd == Some(ev.wd);

            if (ev.mask & (libc::IN_IGNORED | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF)) != 0 {
                if (ev.mask & libc::IN_IGNORED) == 0 {
                    unsafe {
                        libc::inotify_rm_watch(inotify_fd, ev.wd as _);
                    }
                }
                if is_config_wd {
                    *config_wd = None;
                }
                if is_pkg_wd {
                    *pkg_wd = None;
                }
                if is_magisk_wd {
                    *magisk_db_wd = None;
                }
                if is_apatch_wd {
                    *apatch_wd = None;
                }
            }

            if name_len > 0 && (is_config_wd || is_pkg_wd || is_magisk_wd || is_apatch_wd) {
                let raw_name = &buf.0[offset + hdr_size..offset + record_len];
                let end = raw_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(raw_name.len());
                let name = &raw_name[..end];
                if is_config_wd && name == exclude::CONFIG_FILE_NAME.as_bytes() {
                    outcome.config_changed = true;
                }
                if is_pkg_wd && name == exclude::PACKAGES_LIST_FILE_NAME.as_bytes() {
                    outcome.packages_changed = true;
                }
                if is_magisk_wd
                    && (name == root_impl::magisk::MAGISK_DB_FILE_NAME.as_bytes()
                        || name == root_impl::magisk::MAGISK_DB_WAL_FILE_NAME.as_bytes()
                        || name == root_impl::magisk::MAGISK_DB_JOURNAL_FILE_NAME.as_bytes())
                {
                    outcome.magisk_db_changed = true;
                }
                if is_apatch_wd && name == root_impl::apatch::APATCH_CONFIG_FILE_NAME.as_bytes() {
                    outcome.apatch_config_changed = true;
                }
            }

            offset += record_len;
        }
    }

    outcome
}

/// Watches `config.prop`'s parent directory, `/data/system` (`packages.list`), and (under
/// Magisk) `/data/adb` (`magisk.db`) via `inotify` so WebUI edits, package changes, and
/// Magisk policy/DenyList updates immediately refresh cached tables and flush the
/// shared-memory `ProcessFlags` cache only when effective state actually changes.
fn spawn_config_watcher(work_dir: String) {
    let config_dir = {
        let trimmed = work_dir.trim_end_matches('/');
        if trimmed.is_empty() {
            crate::constants::DEFAULT_WORK_DIR.to_owned()
        } else {
            trimmed.to_owned()
        }
    };
    let is_magisk = matches!(root_impl::get(), root_impl::RootImpl::Magisk);
    let is_apatch = matches!(root_impl::get(), root_impl::RootImpl::APatch);
    let is_ksu = matches!(root_impl::get(), root_impl::RootImpl::KernelSU);
    let mut ksu_event_fd = if is_ksu {
        root_impl::kernelsu::take_policy_event_fd()
    } else {
        None
    };

    let spawn_res = thread::Builder::new()
        .stack_size(WORKER_STACK_SIZE)
        .spawn(move || {
            let raw_fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
            if raw_fd < 0 {
                warn!(
                    "Failed to initialize inotify ({}), falling back to 2s mtime checks",
                    Error::last_os_error()
                );
                exclude::set_watcher_active(false);
                if is_magisk {
                    root_impl::magisk::set_watcher_active(false);
                }
                if is_apatch {
                    root_impl::apatch::set_watcher_active(false);
                }
                if is_ksu {
                    root_impl::kernelsu::set_watcher_active(false);
                    drop(ksu_event_fd.take());
                }
                loop {
                    thread::sleep(Duration::from_secs(2));
                    let mut changed = exclude::reload_if_changed();
                    if is_magisk {
                        changed |= root_impl::magisk::reload_if_changed();
                        changed |= root_impl::magisk::prune_expired();
                    }
                    if is_apatch {
                        changed |= root_impl::apatch::reload_if_changed();
                    }
                    if changed {
                        invalidate_process_flag_cache();
                        debug!("config/packages/root policy changed (fallback), cache flushed");
                    }
                }
            }

            let inotify_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let mut config_wd: Option<libc::c_int> = None;
            let mut pkg_wd: Option<libc::c_int> = None;
            let mut magisk_db_wd: Option<libc::c_int> = None;
            let mut apatch_wd: Option<libc::c_int> = None;
            let mut initial_pass = true;

            loop {
                let mut rearmed = false;
                if config_wd.is_none() {
                    if let Some(wd) = add_inotify_dir_watch(
                        inotify_fd.as_raw_fd(),
                        &config_dir,
                        CONFIG_DIR_WATCH_MASK,
                    ) {
                        config_wd = Some(wd);
                        rearmed = true;
                    }
                }
                if pkg_wd.is_none() {
                    if let Some(wd) = add_inotify_dir_watch(
                        inotify_fd.as_raw_fd(),
                        exclude::PACKAGES_LIST_DIR,
                        PKG_DIR_WATCH_MASK,
                    ) {
                        pkg_wd = Some(wd);
                        rearmed = true;
                    }
                }
                if is_magisk && magisk_db_wd.is_none() {
                    if let Some(wd) = add_inotify_dir_watch(
                        inotify_fd.as_raw_fd(),
                        root_impl::magisk::MAGISK_DB_DIR,
                        CONFIG_DIR_WATCH_MASK,
                    ) {
                        magisk_db_wd = Some(wd);
                        rearmed = true;
                    }
                }
                if is_apatch && apatch_wd.is_none() {
                    if let Some(wd) = add_inotify_dir_watch(
                        inotify_fd.as_raw_fd(),
                        root_impl::apatch::APATCH_CONFIG_DIR,
                        CONFIG_DIR_WATCH_MASK,
                    ) {
                        apatch_wd = Some(wd);
                        rearmed = true;
                    }
                }

                let exclude_armed = config_wd.is_some() && pkg_wd.is_some();
                let magisk_armed = !is_magisk || (magisk_db_wd.is_some() && pkg_wd.is_some());
                let apatch_armed = !is_apatch || apatch_wd.is_some();
                let all_armed = exclude_armed && magisk_armed && apatch_armed;
                // Disarm immediately when any watch is missing so lookups fall back to mtime
                // checks; arm (`true`) only AFTER `force_reload()` below so concurrent lookups
                // never see stale tables with `watcher_active == true`.
                if !exclude_armed {
                    exclude::set_watcher_active(false);
                }
                if is_magisk && !magisk_armed {
                    root_impl::magisk::set_watcher_active(false);
                }
                if is_apatch && !apatch_armed {
                    root_impl::apatch::set_watcher_active(false);
                }
                if is_ksu {
                    root_impl::kernelsu::set_watcher_active(ksu_event_fd.is_some());
                }

                if rearmed {
                    // Close the TOCTOU window between init (or watch loss) and
                    // `inotify_add_watch`. Flush SHM on the first pass or when effective
                    // state changed while unarmed.
                    let mut changed = exclude::force_reload();
                    if is_magisk {
                        changed |= root_impl::magisk::force_reload(true, true);
                    }
                    if is_apatch {
                        changed |= root_impl::apatch::force_reload();
                    }
                    if initial_pass || changed {
                        invalidate_process_flag_cache();
                        if !initial_pass {
                            debug!("inotify watch re-armed, process flag cache flushed");
                        }
                    }
                } else if !all_armed {
                    let mut changed = !exclude_armed && exclude::reload_if_changed();
                    if is_magisk && !magisk_armed {
                        changed |= root_impl::magisk::reload_if_changed();
                    }
                    if is_apatch && !apatch_armed {
                        changed |= root_impl::apatch::reload_if_changed();
                    }
                    if changed {
                        invalidate_process_flag_cache();
                        debug!("config/packages/root policy changed while watch unarmed, cache flushed");
                    }
                }
                exclude::set_watcher_active(exclude_armed);
                if is_magisk {
                    root_impl::magisk::set_watcher_active(magisk_armed);
                }
                if is_apatch {
                    root_impl::apatch::set_watcher_active(apatch_armed);
                }
                initial_pass = false;

                let mut pfds = [
                    libc::pollfd {
                        fd: inotify_fd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: ksu_event_fd.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let nfds: libc::nfds_t = if ksu_event_fd.is_some() { 2 } else { 1 };
                let mut timeout_ms = if all_armed { -1 } else { 2000 };
                if is_magisk && let Some(exp_ms) = root_impl::magisk::next_policy_expiry_ms() {
                    timeout_ms = if timeout_ms < 0 {
                        exp_ms
                    } else {
                        timeout_ms.min(exp_ms)
                    };
                }
                let ret = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
                if ret < 0 {
                    let err = Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    warn!("inotify poll failed: {}", err);
                    thread::sleep(Duration::from_secs(2));
                    continue;
                }
                if is_magisk && root_impl::magisk::prune_expired() {
                    invalidate_process_flag_cache();
                    debug!("magisk timed root policy expired, process flag cache flushed");
                }
                if ret == 0 {
                    continue;
                }

                if nfds == 2 && pfds[1].revents != 0 {
                    let rev = pfds[1].revents;
                    let mut disable_ksu_cache =
                        (rev & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0;
                    let mut ksu_need_reload = false;
                    if !disable_ksu_cache
                        && (rev & libc::POLLIN) != 0
                        && let Some(ref efd) = ksu_event_fd
                    {
                        match root_impl::kernelsu::drain_policy_events(efd.as_raw_fd()) {
                            Ok(_) => ksu_need_reload = true,
                            Err(err) => {
                                warn!("KSU policy event fd read failed ({}), falling back to live ioctl", err);
                                disable_ksu_cache = true;
                            }
                        }
                    }
                    if ksu_need_reload {
                        match root_impl::kernelsu::force_reload() {
                            Some(true) => {
                                invalidate_process_flag_cache();
                                debug!("KSU UAPI v7 policy changed, process flag cache flushed");
                            }
                            Some(false) => {}
                            None => {
                                warn!("KSU UAPI v7 policy reload failed, falling back to live ioctl");
                                disable_ksu_cache = true;
                            }
                        }
                    }
                    if disable_ksu_cache {
                        root_impl::kernelsu::set_watcher_active(false);
                        ksu_event_fd = None;
                        invalidate_process_flag_cache();
                    }
                }

                if (pfds[0].revents & libc::POLLIN) != 0 {
                    let outcome = drain_inotify_events(
                        inotify_fd.as_raw_fd(),
                        &mut config_wd,
                        &mut pkg_wd,
                        &mut magisk_db_wd,
                        &mut apatch_wd,
                    );
                    if outcome.config_changed
                        || outcome.packages_changed
                        || outcome.magisk_db_changed
                        || outcome.apatch_config_changed
                        || outcome.overflow
                    {
                        // Reload cached tables BEFORE flushing SHM so any immediate cache
                        // miss observes the updated state. Only wipe SHM when effective
                        // state actually changed (or on queue overflow), avoiding storm
                        // flushes on routine PackageManagerService `packages.list` writes.
                        let mut should_flush = outcome.overflow;
                        if outcome.config_changed || outcome.packages_changed || outcome.overflow {
                            should_flush |= exclude::force_reload();
                        }
                        if is_magisk
                            && (outcome.magisk_db_changed
                                || outcome.packages_changed
                                || outcome.overflow)
                        {
                            should_flush |= root_impl::magisk::force_reload(
                                outcome.magisk_db_changed || outcome.overflow,
                                outcome.packages_changed || outcome.overflow,
                            );
                        }
                        if is_apatch && (outcome.apatch_config_changed || outcome.overflow) {
                            should_flush |= root_impl::apatch::force_reload();
                        }
                        if should_flush {
                            invalidate_process_flag_cache();
                            debug!(
                                "inotify flush (config={}, packages_list={}, magisk_db={}, apatch_cfg={}, overflow={})",
                                outcome.config_changed,
                                outcome.packages_changed,
                                outcome.magisk_db_changed,
                                outcome.apatch_config_changed,
                                outcome.overflow
                            );
                        }
                    }
                }
            }
        });

    if let Err(e) = spawn_res {
        warn!("Failed to spawn config/packages watcher thread: {}", e);
    }
}

fn cache_process_flags_in(
    shm: &SharedShm,
    epoch: &AtomicU64,
    uid: u32,
    flags: u32,
    expected_epoch: u64,
) -> bool {
    let _guard = shm.write_lock.lock().unwrap();
    if epoch.load(Ordering::Acquire) != expected_epoch {
        return false;
    }
    let layout = shm.layout();
    let base_version = layout.version.load(Ordering::Relaxed);
    layout
        .version
        .store(base_version.wrapping_add(1), Ordering::Relaxed);
    // Publish the odd version before any entry update becomes visible.
    fence(Ordering::Release);

    let mask = constants::SHM_HASH_MAP_SIZE - 1;
    let mut index = (uid as usize) & mask;
    let start_index = index;
    let mut inserted = false;

    loop {
        let entry = &layout.entries[index];
        let current_uid = entry.uid.load(Ordering::Relaxed);
        if current_uid == u32::MAX || current_uid == uid {
            entry.uid.store(uid, Ordering::Relaxed);
            entry.flags.store(flags, Ordering::Relaxed);
            inserted = true;
            break;
        }

        index = (index + 1) & mask;
        if index == start_index {
            break;
        }
    }

    if !inserted {
        warn!("Shared memory cache is full; could not cache uid {}", uid);
    }

    layout
        .version
        .store(base_version.wrapping_add(2), Ordering::Release);
    inserted
}

fn cache_process_flags(uid: u32, flags: u32, expected_epoch: u64) {
    if let Some(shm) = SHARED_MEMORY.get() {
        let _ = cache_process_flags_in(shm, &CACHE_INVALIDATION_EPOCH, uid, flags, expected_epoch);
    }
}

#[cfg(test)]
mod watcher_tests {
    use super::*;

    #[test]
    fn inotify_tracks_atomic_renames_and_dir_removal() {
        let base = std::env::temp_dir().join(format!("nyazygisk_inotify_test_{}", std::process::id()));
        let cfg_dir = base.join("work");
        let pkg_dir = base.join("system");
        let adb_dir = base.join("adb");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::create_dir_all(&adb_dir).unwrap();
        let ap_dir = base.join("ap");
        fs::create_dir_all(&ap_dir).unwrap();

        let raw_fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        assert!(raw_fd >= 0);
        let inotify_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mut cfg_wd = add_inotify_dir_watch(
            inotify_fd.as_raw_fd(),
            cfg_dir.to_str().unwrap(),
            CONFIG_DIR_WATCH_MASK,
        );
        let mut pkg_wd = add_inotify_dir_watch(
            inotify_fd.as_raw_fd(),
            pkg_dir.to_str().unwrap(),
            PKG_DIR_WATCH_MASK,
        );
        let mut adb_wd = add_inotify_dir_watch(
            inotify_fd.as_raw_fd(),
            adb_dir.to_str().unwrap(),
            CONFIG_DIR_WATCH_MASK,
        );
        let mut apatch_wd = add_inotify_dir_watch(
            inotify_fd.as_raw_fd(),
            ap_dir.to_str().unwrap(),
            CONFIG_DIR_WATCH_MASK,
        );
        assert!(cfg_wd.is_some());
        assert!(pkg_wd.is_some());
        assert!(adb_wd.is_some());
        assert!(apatch_wd.is_some());

        // Unrelated temporary file in /data/system must not trigger a flush.
        fs::write(pkg_dir.join("packages.xml.tmp"), "ignore").unwrap();
        let out0 = drain_inotify_events(
            inotify_fd.as_raw_fd(),
            &mut cfg_wd,
            &mut pkg_wd,
            &mut adb_wd,
            &mut apatch_wd,
        );
        assert!(
            !out0.config_changed
                && !out0.packages_changed
                && !out0.magisk_db_changed
                && !out0.apatch_config_changed
        );

        // Atomic WebUI config.prop update via rename.
        let cfg_tmp = cfg_dir.join("config.prop.tmp");
        fs::write(&cfg_tmp, "exclude_apps=com.example.app\n").unwrap();
        fs::rename(&cfg_tmp, cfg_dir.join("config.prop")).unwrap();
        let out1 = drain_inotify_events(
            inotify_fd.as_raw_fd(),
            &mut cfg_wd,
            &mut pkg_wd,
            &mut adb_wd,
            &mut apatch_wd,
        );
        assert!(
            out1.config_changed
                && !out1.packages_changed
                && !out1.magisk_db_changed
                && !out1.apatch_config_changed
        );

        // Atomic PackageManagerService packages.list update via rename.
        let pkg_tmp = pkg_dir.join("packages.list.tmp");
        fs::write(&pkg_tmp, "com.example.app 10150 0 /data/user/0/com.example.app default none\n").unwrap();
        fs::rename(&pkg_tmp, pkg_dir.join("packages.list")).unwrap();
        let out2 = drain_inotify_events(
            inotify_fd.as_raw_fd(),
            &mut cfg_wd,
            &mut pkg_wd,
            &mut adb_wd,
            &mut apatch_wd,
        );
        assert!(
            !out2.config_changed
                && out2.packages_changed
                && !out2.magisk_db_changed
                && !out2.apatch_config_changed
        );

        // Magisk SQLite WAL update in /data/adb.
        fs::write(adb_dir.join("magisk.db-wal"), "wal").unwrap();
        let out3 = drain_inotify_events(
            inotify_fd.as_raw_fd(),
            &mut cfg_wd,
            &mut pkg_wd,
            &mut adb_wd,
            &mut apatch_wd,
        );
        assert!(
            !out3.config_changed
                && !out3.packages_changed
                && out3.magisk_db_changed
                && !out3.apatch_config_changed
        );

        // APatch package_config update in /data/adb/ap.
        fs::write(
            ap_dir.join("package_config"),
            "pkg,exclude,allow,uid,to_uid,sctx\ncom.example.app,0,1,10150,0,u:r:magisk:s0\n",
        )
        .unwrap();
        let out4 = drain_inotify_events(
            inotify_fd.as_raw_fd(),
            &mut cfg_wd,
            &mut pkg_wd,
            &mut adb_wd,
            &mut apatch_wd,
        );
        assert!(
            !out4.config_changed
                && !out4.packages_changed
                && !out4.magisk_db_changed
                && out4.apatch_config_changed
        );

        // Removing the watched directory clears `cfg_wd` so the watcher can re-arm.
        fs::remove_dir_all(&cfg_dir).unwrap();
        let _ = drain_inotify_events(
            inotify_fd.as_raw_fd(),
            &mut cfg_wd,
            &mut pkg_wd,
            &mut adb_wd,
            &mut apatch_wd,
        );
        assert!(cfg_wd.is_none());
        assert!(pkg_wd.is_some());
        assert!(adb_wd.is_some());
        assert!(apatch_wd.is_some());

        let _ = fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod memfd_fallback_tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn unlinked_library_fallback_is_readable_unlinked_and_readonly() {
        let base = std::env::temp_dir().join(format!(
            "nyazygisk_memfd_lib_test_{}",
            std::process::id()
        ));
        let tmp_dir = base.join("work");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&tmp_dir).unwrap();

        let src_so = base.join("module.so");
        let payload = b"\x7fELFdummy-zygisk-module-payload";
        fs::write(&src_so, payload).unwrap();

        let fd = create_library_fd_in(&src_so, ZYGISK_MODULE_MEMFD_NAME, Some(&tmp_dir), false)
            .expect("unlinked fallback library fd should succeed");

        assert_eq!(
            fs::read_dir(&tmp_dir).unwrap().count(),
            0,
            "fallback library file must be unlinked before returning"
        );

        let write_byte = 0u8;
        let rc = unsafe {
            libc::write(
                fd.as_raw_fd(),
                &write_byte as *const u8 as *const libc::c_void,
                1,
            )
        };
        assert_eq!(rc, -1);
        assert_eq!(Error::last_os_error().raw_os_error(), Some(libc::EBADF));

        let mut ro_file = fs::File::from(fd);
        let mut read_back = Vec::new();
        ro_file.read_to_end(&mut read_back).unwrap();
        assert_eq!(read_back.as_slice(), payload);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn unlinked_shm_fallback_shares_updates_and_denies_client_write() {
        let base = std::env::temp_dir().join(format!(
            "nyazygisk_memfd_shm_test_{}",
            std::process::id()
        ));
        let tmp_dir = base.join("work");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&tmp_dir).unwrap();

        let shm = create_shared_memory_in(Some(&tmp_dir), false)
            .expect("unlinked fallback shared memory should succeed");

        assert_eq!(
            fs::read_dir(&tmp_dir).unwrap().count(),
            0,
            "fallback shared memory file must be unlinked before returning"
        );

        let rw_layout = shm.layout();
        rw_layout.entries[0].uid.store(10123, Ordering::Relaxed);
        rw_layout.entries[0].flags.store(0x55, Ordering::Relaxed);
        rw_layout.version.store(2, Ordering::Release);

        let ro_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                shm.len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                shm.ro_fd.as_raw_fd(),
                0,
            )
        };
        assert_ne!(ro_ptr, libc::MAP_FAILED);
        let ro_layout = unsafe { &*(ro_ptr as *const constants::ShmLayout) };
        assert_eq!(ro_layout.version.load(Ordering::Acquire), 2);
        assert_eq!(ro_layout.entries[0].uid.load(Ordering::Relaxed), 10123);
        assert_eq!(ro_layout.entries[0].flags.load(Ordering::Relaxed), 0x55);
        unsafe {
            libc::munmap(ro_ptr, shm.len);
        }

        let bad_rw_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                shm.len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                shm.ro_fd.as_raw_fd(),
                0,
            )
        };
        assert_eq!(bad_rw_ptr, libc::MAP_FAILED);
        assert_eq!(Error::last_os_error().raw_os_error(), Some(libc::EACCES));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn shm_cache_rejects_negative_and_isolated_uids() {
        assert!(!is_shm_cacheable_uid(-1));
        assert!(!is_shm_cacheable_uid(i32::MIN));
        assert!(is_shm_cacheable_uid(0));
        assert!(is_shm_cacheable_uid(AID_SYSTEM as i32));
        assert!(is_shm_cacheable_uid(10_000));
        assert!(is_shm_cacheable_uid(19_999));
        assert!(is_shm_cacheable_uid(89_999));
        assert!(!is_shm_cacheable_uid(90_000));
        assert!(!is_shm_cacheable_uid(99_000));
        assert!(!is_shm_cacheable_uid(99_999));
        assert!(is_shm_cacheable_uid(110_123));
        assert!(!is_shm_cacheable_uid(190_000));
        assert!(!is_shm_cacheable_uid(199_123));
        assert!(!is_shm_cacheable_uid(1_099_999));
    }

    #[test]
    fn concurrent_staged_library_fd_no_race_or_basename_collision() {
        let base = std::env::temp_dir().join(format!(
            "nyazygisk_zn_stage_test_{}",
            std::process::id()
        ));
        let mod_a = base.join("mod_a");
        let mod_b = base.join("mod_b");
        let stage_dir = base.join("zn_libs");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&mod_a).unwrap();
        fs::create_dir_all(&mod_b).unwrap();

        let so_a = mod_a.join("libzn.so");
        let so_b = mod_b.join("libzn.so");
        let payload_a = b"MODULE_A_ELF_PAYLOAD_11111111";
        let payload_b = b"MODULE_B_ELF_PAYLOAD_22222222";
        fs::write(&so_a, payload_a).unwrap();
        fs::write(&so_b, payload_b).unwrap();

        let mut handles = Vec::new();
        for i in 0..8 {
            let dir = stage_dir.clone();
            let path = if i % 2 == 0 { so_a.clone() } else { so_b.clone() };
            let expected: &'static [u8] = if i % 2 == 0 { payload_a } else { payload_b };
            handles.push(std::thread::spawn(move || {
                for _ in 0..16 {
                    let fd = create_staged_library_fd_in(&dir, &path)
                        .expect("concurrent staging must succeed");
                    let mut buf = Vec::new();
                    fs::File::from(fd).read_to_end(&mut buf).unwrap();
                    assert_eq!(buf.as_slice(), expected);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        // Only the two stable hashed destination files should remain, with no leaked .new files.
        let entries: Vec<String> = fs::read_dir(&stage_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries.len(),
            2,
            "expected exactly two hashed dst files, found: {:?}",
            entries
        );
        assert!(
            entries.iter().all(|name| !name.contains(".new.")),
            "staging temp files leaked: {:?}",
            entries
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn stale_artifact_sweep_preserves_protected_files_and_prunes_expired_zn_libs() {
        // Protected runtime markers and locks must NEVER match stale patterns.
        for protected in [
            ".salt",
            ".bridge_v2",
            ".injecting",
            ".abort_msg",
            ".ul",
            "daemon64.lock",
            "daemon32.lock",
            "init_monitor.lock",
            "config.prop",
            "zn_modules_state",
        ] {
            assert!(
                !is_stale_tmp_artifact_name(protected),
                "protected file `{protected}` must never match stale tmp pattern"
            );
            assert!(
                !is_stale_zn_lib_staging_name(protected),
                "protected file `{protected}` must never match stale zn_libs staging pattern"
            );
        }

        assert!(is_stale_tmp_artifact_name("runtime-ext.123.0"));
        assert!(is_stale_tmp_artifact_name("native-ext.456.1"));
        assert!(is_stale_tmp_artifact_name("gfxstats-cache.789.2"));
        assert!(is_stale_tmp_artifact_name("zn_modules_state.tmp"));
        assert!(is_stale_zn_lib_staging_name(".0123456789abcdef_foo.so.new.12.0"));
        assert!(!is_stale_zn_lib_staging_name("0123456789abcdef_foo.so"));

        let base = std::env::temp_dir().join(format!(
            "nyazygisk_stale_sweep_test_{}",
            std::process::id()
        ));
        let work = base.join("work");
        let zn_libs = work.join("zn_libs");
        let mods = base.join("modules");
        let active_mod = mods.join("mod_live");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&zn_libs).unwrap();
        fs::create_dir_all(active_mod.join("lib64")).unwrap();

        let active_so = active_mod.join("lib64/live.so");
        fs::write(&active_so, b"\x7FELF").unwrap();
        fs::write(
            active_mod.join("zn_modules.txt"),
            "name=zygote64 lib64/live.so\n",
        )
        .unwrap();
        let active_staged_name = staged_zn_lib_filename(&fs::canonicalize(&active_so).unwrap());

        for name in [".salt", ".bridge_v2", ".injecting", ".abort_msg", "daemon64.lock"] {
            fs::write(work.join(name), b"keep").unwrap();
        }
        for name in [
            "runtime-ext.99.0",
            "native-ext.99.1",
            "gfxstats-cache.99.2",
            "zn_modules_state.tmp",
        ] {
            fs::write(work.join(name), b"stale").unwrap();
        }
        fs::write(zn_libs.join(&active_staged_name), b"live").unwrap();
        fs::write(zn_libs.join("deadbeef00000000_old.so"), b"expired").unwrap();
        fs::write(zn_libs.join(".deadbeef00000000_old.so.new.1.0"), b"staging").unwrap();

        sweep_stale_tmp_artifacts_in(&work, &mods);

        for name in [".salt", ".bridge_v2", ".injecting", ".abort_msg", "daemon64.lock"] {
            assert!(work.join(name).exists(), "`{name}` must be preserved");
        }
        for name in [
            "runtime-ext.99.0",
            "native-ext.99.1",
            "gfxstats-cache.99.2",
            "zn_modules_state.tmp",
        ] {
            assert!(!work.join(name).exists(), "`{name}` must be swept");
        }
        assert!(zn_libs.join(&active_staged_name).exists());
        assert!(!zn_libs.join("deadbeef00000000_old.so").exists());
        assert!(!zn_libs.join(".deadbeef00000000_old.so.new.1.0").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn zn_session_table_validates_caps_and_prunes() {
        let mut table = ZnSessionTable::default();
        let lib_a = PathBuf::from("/data/adb/modules/m1/lib64/a.so");
        let lib_b = PathBuf::from("/data/adb/modules/m2/lib64/b.so");

        // Empty conn_id or empty lib set must never be stored.
        table.insert(String::new(), std::collections::HashSet::from([lib_a.clone()]));
        table.insert("deadbeef".to_string(), std::collections::HashSet::new());
        assert!(table.sessions.is_empty());
        assert!(!table.contains("", &lib_a));
        assert!(!table.contains("deadbeef", &lib_a));

        // Fill past MAX_ZN_SESSIONS and verify oldest session is evicted cleanly.
        for i in 0..=MAX_ZN_SESSIONS {
            let id = format!("sess_{i:04}");
            table.insert(id, std::collections::HashSet::from([lib_a.clone(), lib_b.clone()]));
        }
        assert_eq!(table.sessions.len(), MAX_ZN_SESSIONS);
        assert!(!table.contains("sess_0000", &lib_a));
        assert!(table.contains("sess_0001", &lib_a));
        assert!(table.contains(&format!("sess_{:04}", MAX_ZN_SESSIONS), &lib_b));

        // Pruning drops disallowed libs and removes sessions that become empty.
        table.prune(|p| p == lib_a.as_path());
        assert!(table.contains("sess_0001", &lib_a));
        assert!(!table.contains("sess_0001", &lib_b));

        table.prune(|_| false);
        assert!(table.sessions.is_empty());
        assert!(table.order.is_empty());

        // Clear empties all sessions.
        table.insert("fresh".to_string(), std::collections::HashSet::from([lib_a.clone()]));
        assert!(table.contains("fresh", &lib_a));
        table.clear();
        assert!(!table.contains("fresh", &lib_a));
    }

    #[test]
    fn compute_process_flags_gives_exclude_unmount_precedence() {
        // exclude_unmount=Some(false) clears PROCESS_ON_DENYLIST even when root says unmount.
        let opt_out = compute_process_flags(
            false,
            false,
            true,
            Some(false),
            root_impl::RootImpl::KernelSU,
        );
        assert_eq!(
            opt_out,
            ProcessFlags::PROCESS_EXCLUDED | ProcessFlags::PROCESS_ROOT_IS_KSU
        );

        // exclude_unmount=Some(true) forces PROCESS_ON_DENYLIST even when root does not unmount.
        let opt_in = compute_process_flags(
            false,
            false,
            false,
            Some(true),
            root_impl::RootImpl::Magisk,
        );
        assert_eq!(
            opt_in,
            ProcessFlags::PROCESS_EXCLUDED
                | ProcessFlags::PROCESS_ON_DENYLIST
                | ProcessFlags::PROCESS_ROOT_IS_MAGISK
        );

        // Granted root is preserved alongside PROCESS_EXCLUDED.
        let excluded_root = compute_process_flags(
            false,
            true,
            true,
            Some(false),
            root_impl::RootImpl::APatch,
        );
        assert_eq!(
            excluded_root,
            ProcessFlags::PROCESS_GRANTED_ROOT
                | ProcessFlags::PROCESS_EXCLUDED
                | ProcessFlags::PROCESS_ROOT_IS_APATCH
        );

        // Non-excluded apps preserve root_should_umount verbatim.
        let deny_only = compute_process_flags(
            false,
            false,
            true,
            None,
            root_impl::RootImpl::KernelSU,
        );
        assert_eq!(
            deny_only,
            ProcessFlags::PROCESS_ON_DENYLIST | ProcessFlags::PROCESS_ROOT_IS_KSU
        );

        let clean = compute_process_flags(
            false,
            false,
            false,
            None,
            root_impl::RootImpl::KernelSU,
        );
        assert_eq!(clean, ProcessFlags::PROCESS_ROOT_IS_KSU);

        // Manager ignores root grant, denylist, and exclusion.
        let manager = compute_process_flags(
            true,
            true,
            true,
            Some(true),
            root_impl::RootImpl::Magisk,
        );
        assert_eq!(
            manager,
            ProcessFlags::PROCESS_IS_MANAGER | ProcessFlags::PROCESS_ROOT_IS_MAGISK
        );
    }

    #[test]
    fn cache_invalidation_epoch_blocks_stale_shm_writes() {
        let base = std::env::temp_dir().join(format!(
            "nyazygisk_shm_epoch_test_{}",
            std::process::id()
        ));
        let tmp_dir = base.join("work");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&tmp_dir).unwrap();

        let shm = create_shared_memory_in(Some(&tmp_dir), false)
            .expect("unlinked fallback shared memory should succeed");
        let epoch = AtomicU64::new(0);
        let uid = 10150u32;
        let idx = (uid as usize) & (constants::SHM_HASH_MAP_SIZE - 1);

        // Worker samples epoch before policy query and caches when epoch still matches.
        let sampled_before = epoch.load(Ordering::Acquire);
        assert!(cache_process_flags_in(&shm, &epoch, uid, 0x11, sampled_before));
        assert_eq!(shm.layout().entries[idx].uid.load(Ordering::Relaxed), uid);
        assert_eq!(shm.layout().entries[idx].flags.load(Ordering::Relaxed), 0x11);

        // Another worker sampled `sampled_before` before an invalidation raced in.
        invalidate_process_flag_cache_in(&shm, &epoch);
        assert_eq!(shm.layout().entries[idx].uid.load(Ordering::Relaxed), u32::MAX);
        assert_eq!(epoch.load(Ordering::Acquire), sampled_before + 1);

        // Stale write using pre-invalidation epoch must be rejected without touching SHM.
        assert!(!cache_process_flags_in(&shm, &epoch, uid, 0x11, sampled_before));
        assert_eq!(shm.layout().entries[idx].uid.load(Ordering::Relaxed), u32::MAX);

        // Fresh write using current epoch succeeds.
        let sampled_after = epoch.load(Ordering::Acquire);
        assert!(cache_process_flags_in(&shm, &epoch, uid, 0x22, sampled_after));
        assert_eq!(shm.layout().entries[idx].uid.load(Ordering::Relaxed), uid);
        assert_eq!(shm.layout().entries[idx].flags.load(Ordering::Relaxed), 0x22);

        let _ = fs::remove_dir_all(&base);
    }
}

