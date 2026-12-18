//! Only the Android root helper may apply IP_TRANSPARENT. Each request carries
//! one unbound socket and, only for a UDP reply, its original destination.
use socket2::Socket;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::time::Duration;

pub struct Broker(Mutex<UnixStream>);

impl Broker {
    pub fn new(channel: UnixStream) -> io::Result<Self> {
        let timeout = Some(Duration::from_secs(2));
        channel.set_read_timeout(timeout)?;
        channel.set_write_timeout(timeout)?;
        Ok(Self(Mutex::new(channel)))
    }

    pub fn prepare(&self, socket: &Socket, bind: Option<SocketAddr>) -> io::Result<()> {
        let mut channel = self
            .0
            .lock()
            .map_err(|_| io::Error::other("broker poisoned"))?;
        let mut request = [0u8; 22];
        if let Some(addr) = bind {
            request[..2].copy_from_slice(&addr.port().to_be_bytes());
            match addr.ip() {
                IpAddr::V4(ip) => request[2..6].copy_from_slice(&ip.octets()),
                IpAddr::V6(ip) => {
                    request[2..18].copy_from_slice(&ip.octets());
                    if let SocketAddr::V6(v6) = addr {
                        request[18..].copy_from_slice(&v6.scope_id().to_ne_bytes());
                    }
                }
            }
        }
        let mut iov = libc::iovec {
            iov_base: request.as_mut_ptr().cast(),
            iov_len: request.len(),
        };
        let mut control = [0usize; 8];
        // SAFETY: aligned ancillary storage fits one fd on both Android ABIs.
        // All buffers and both borrowed descriptors remain live through sendmsg.
        let sent = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(size_of::<i32>() as _) as _;
            let header = libc::CMSG_FIRSTHDR(&msg);
            (*header).cmsg_len = libc::CMSG_LEN(size_of::<i32>() as _) as _;
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            libc::CMSG_DATA(header)
                .cast::<i32>()
                .write_unaligned(socket.as_raw_fd());
            libc::sendmsg(channel.as_raw_fd(), &msg, libc::MSG_NOSIGNAL)
        };
        let mut code = [0];
        if sent != request.len() as isize || channel.read_exact(&mut code).is_err() {
            // A delayed response must never acknowledge a different socket.
            let _ = channel.shutdown(std::net::Shutdown::Both);
            return Err(io::Error::other("root socket broker disconnected"));
        }
        if code[0] == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(code[0].into()))
        }
    }
}
