//! The worker has no JVM. Answer owner queries here even if Android suspends
//! the UI. Only VpnService protection needs a round trip to the Java host.
use arc_swap::ArcSwapOption;
use concord_ffi::remote::{self, Protect};
use std::collections::HashMap;
use std::io::{self, Write};
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

pub struct Worker {
    pub packages: HashMap<u32, String>,
    protect: ArcSwapOption<Protect>,
    root: AtomicBool,
}
pub static WORKER: OnceLock<Worker> = OnceLock::new();
impl Worker {
    pub fn protect(&self, fd: RawFd) -> bool {
        self.root.load(Ordering::Acquire)
            || self.protect.load().as_ref().is_some_and(|p| p.call(fd))
    }
}

fn run(mut socket: UnixStream) -> io::Result<()> {
    socket.write_all(b"R")?;
    let body = remote::read_frame(&socket, 4 * 1024 * 1024)?;
    let packages = String::from_utf8_lossy(&body)
        .lines()
        .filter_map(|line| {
            let (uid, pkg) = line.split_once(' ')?;
            Some((uid.parse::<u32>().ok()?, pkg.to_string()))
        })
        .collect();
    WORKER
        .set(Worker {
            packages,
            protect: ArcSwapOption::empty(),
            root: AtomicBool::new(false),
        })
        .map_err(|_| io::ErrorKind::AlreadyExists)?;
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
