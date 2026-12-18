//! The worker has no JVM. Answer owner queries here even if Android suspends
//! the UI. Only VpnService protection needs a round trip to the Java host.
use arc_swap::ArcSwapOption;
use concord_ffi::remote::{self, Protect};
use std::collections::HashMap;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::OnceLock;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};

pub struct Worker {
    packages: RwLock<HashMap<u32, String>>,
    protect: ArcSwapOption<Protect>,
    root: AtomicBool,
}
pub static WORKER: OnceLock<Worker> = OnceLock::new();
impl Worker {
    fn root() -> Self {
        Self {
            packages: RwLock::new(HashMap::new()),
            protect: ArcSwapOption::empty(),
            root: AtomicBool::new(true),
        }
    }

    pub(crate) fn transparent(&self) -> bool {
        self.root.load(Ordering::Acquire)
    }

    pub fn protect(&self, fd: RawFd) -> bool {
        self.root.load(Ordering::Acquire)
            || self.protect.load().as_ref().is_some_and(|p| p.call(fd))
    }

    pub fn package(&self, uid: u32) -> Option<String> {
        let packages = self.packages.read().ok()?;
        packages.get(&uid).cloned()
    }

    fn replace_packages(&self, next: HashMap<u32, String>) {
        let mut packages = self.packages.write().unwrap_or_else(|e| e.into_inner());
        *packages = next;
    }
}

fn parse_packages(body: &[u8]) -> HashMap<u32, String> {
    String::from_utf8_lossy(body)
        .lines()
        .filter_map(|line| {
            let (uid, pkg) = line.split_once(' ')?;
            Some((uid.parse::<u32>().ok()?, pkg.to_string()))
        })
        .collect()
}

fn run(mut socket: UnixStream) -> io::Result<()> {
    socket.write_all(b"R")?;
    let body = remote::read_frame(&socket, 4 * 1024 * 1024)?;
    let packages = parse_packages(&body);
    let worker = WORKER.get_or_init(|| Worker::root());
    worker.replace_packages(packages);
    worker.root.store(false, Ordering::Release);
    let worker = WORKER.get().ok_or(io::ErrorKind::NotConnected)?;
    remote::serve(
        socket,
        |host| worker.protect.store(host.map(std::sync::Arc::new)),
        |root| worker.root.store(root, Ordering::Release),
    )
}

/// # Safety
/// The native launcher transfers ownership of its authenticated stream.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn concord_worker(fd: RawFd) -> i32 {
    // SAFETY: called once after uid drop, with the launcher's connected fd.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    // SAFETY: no VM and no thread callback in the worker.
    if unsafe { crate::concord_start(None, std::ptr::null_mut()) } != 0 {
        return -1;
    }
    match run(stream) {
        Ok(()) => 0,
        Err(err) => {
            crate::logcat::error(&format!("worker: {err}"));
            -1
        }
    }
}

#[cfg(target_os = "android")]
fn peer_uid(socket: &UnixStream) -> io::Result<u32> {
    let (credentials, result) = unsafe {
        // SAFETY: getsockopt initializes one ucred in a zeroed buffer of that exact size.
        let mut credentials: libc::ucred = std::mem::zeroed();
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &mut length,
        );
        (credentials, result)
    };
    if result == 0 {
        Ok(credentials.uid)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// # Safety: the native launcher transfers a bound, root-owned listener.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn concord_daemon(listen_fd: RawFd, owner: u32) -> i32 {
    // SAFETY: the native launcher transfers one bound root listener and this runs once.
    let listener = unsafe { UnixListener::from_raw_fd(listen_fd) };
    serve_daemon(listener, owner)
}

#[cfg(target_os = "android")]
fn serve_daemon(listener: UnixListener, owner: u32) -> i32 {
    let worker = WORKER.get_or_init(Worker::root);
    // SAFETY: no JVM or thread callback runs in this process.
    if unsafe { crate::concord_start(None, std::ptr::null_mut()) } != 0 {
        return -1;
    }
    // Keep the daemon between UI sessions only while it owns a transparent
    // socket broker. ADOPT sets this for eBPF, CLEAR resets it on explicit stop.
    worker.root.store(false, Ordering::Release);
    crate::abi::watch_uplink();
    for incoming in listener.incoming() {
        let Ok(mut socket) = incoming else { continue };
        if peer_uid(&socket).ok() != Some(owner) {
            continue;
        }
        let result = (|| -> io::Result<()> {
            socket.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
            let ready = if worker.root.load(Ordering::Acquire) {
                b"R"
            } else {
                b"I"
            };
            socket.write_all(ready)?;
            let body = remote::read_frame(&socket, 4 * 1024 * 1024)?;
            socket.set_read_timeout(None)?;
            worker.replace_packages(parse_packages(&body));
            remote::serve(
                socket,
                |host| worker.protect.store(host.map(std::sync::Arc::new)),
                |root| worker.root.store(root, Ordering::Release),
            )
        })();
        worker.protect.store(None);
        if !worker.root.load(Ordering::Acquire) {
            break;
        }
        if let Err(err) = result {
            crate::logcat::error(&format!("root daemon client: {err}"));
        }
    }
    0
}
