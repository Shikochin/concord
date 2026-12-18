use std::net::{IpAddr, Ipv4Addr};
#[cfg(target_os = "android")]
use std::{
    io,
    io::Read,
    os::fd::FromRawFd,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Path {
    v4: Option<Ipv4Addr>,
    v6: Option<u64>,
}

impl Path {
    fn from_sources(v4: Option<IpAddr>, v6: Option<IpAddr>) -> Self {
        Self {
            v4: match v4 {
                Some(IpAddr::V4(ip)) => Some(ip),
                _ => None,
            },
            v6: match v6 {
                Some(IpAddr::V6(ip)) => Some((u128::from(ip) >> 64) as u64),
                _ => None,
            },
        }
    }

    fn changed(&mut self, next: Self) -> bool {
        if next == Self::default() {
            return false;
        }
        let old = std::mem::replace(self, next);
        old != Self::default() && old != next
    }
}

#[cfg(target_os = "android")]
fn current() -> Path {
    #[expect(
        clippy::disallowed_methods,
        reason = "local route lookup in the root daemon, no packets sent"
    )]
    fn source(bind: &str, destination: &str) -> Option<IpAddr> {
        let socket = std::net::UdpSocket::bind(bind).ok()?;
        socket.connect(destination).ok()?;
        Some(socket.local_addr().ok()?.ip())
    }
    Path::from_sources(
        source("0.0.0.0:0", "192.0.2.1:9"),
        source("[::]:0", "[2001:db8::1]:9"),
    )
}

#[cfg(target_os = "android")]
static UPDATES: AtomicU64 = AtomicU64::new(0);

#[cfg(target_os = "android")]
pub(crate) fn network_updated() {
    UPDATES.fetch_add(1, Ordering::Relaxed);
}

#[cfg(target_os = "android")]
fn subscribe() -> io::Result<tokio::io::unix::AsyncFd<std::fs::File>> {
    use std::os::fd::AsRawFd;
    // SAFETY: a successful socket transfers a unique fd and bind reads only the initialized sockaddr.
    let socket = unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = std::fs::File::from_raw_fd(fd);
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as _;
        // IPv4/IPv6 address, route and policy rule groups from rtnetlink.h.
        addr.nl_groups = 0x10 | 0x40 | 0x80 | 0x100 | 0x400 | 0x40000;
        if libc::bind(
            socket.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of_val(&addr) as _,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        socket
    };
    // SAFETY: the nonblocking File owns the fd exclusively for the full registration.
    unsafe { tokio::io::unix::AsyncFd::register(socket) }.map_err(Into::into)
}

#[cfg(target_os = "android")]
pub(crate) async fn watch(engine: std::sync::Arc<concord_engine::Engine>) {
    use tokio::time::{sleep, timeout};
    let mut events = subscribe()
        .map_err(|e| crate::logcat::error(&format!("uplink fallback: {e}")))
        .ok();
    let mut path = current();
    loop {
        let idle = Duration::from_secs(300);
        let mut generation = UPDATES.load(Ordering::Relaxed);
        if let Some(fd) = &events {
            match timeout(idle, fd.readable()).await {
                Ok(Ok(mut ready)) => {
                    generation = UPDATES.load(Ordering::Relaxed);
                    sleep(Duration::from_millis(800)).await;
                    loop {
                        match ready.try_io(|s| s.get_ref().read(&mut [0u8; 1])) {
                            Err(_) => break,
                            Ok(Ok(n)) if n > 0 => (),
                            _ => {
                                ready.clear_ready();
                                break;
                            }
                        }
                    }
                }
                Ok(Err(_)) => {
                    events = None;
                    continue;
                }
                Err(_) => (),
            }
        } else {
            sleep(idle).await;
        }
        if path.changed(current())
            && crate::worker::WORKER.get().is_some_and(|w| w.transparent())
            && engine.is_running()
            && generation == UPDATES.load(Ordering::Relaxed)
        {
            crate::logcat::info("root uplink changed, resetting stale connections");
            engine.reset_network();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ignores_privacy_rotation_and_remembers_the_last_online_path() {
        let path = |v6: &str| Path::from_sources(None, Some(v6.parse().unwrap()));
        let mut active = Path::default();
        assert!(!active.changed(path("2001:db8::1")));
        assert!(!active.changed(path("2001:db8::2")));
        assert!(!active.changed(Path::default()));
        assert!(active.changed(path("2001:db8:1::1")));
        assert!(active.changed(Path::from_sources(Some(Ipv4Addr::LOCALHOST.into()), None)));
    }
}
