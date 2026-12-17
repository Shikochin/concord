//! Android worker transport. The private control socket lives for one app
//! process. Each Dart/JNI session gets its own stream so a suspended subscriber
//! cannot block a Tokio worker or stall other sessions.
use crate::{Receiver, hub};
use concord_common::sync::lock;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, OnceLock, mpsc};
use std::thread;
use std::time::Duration;

const OPEN: u8 = 1;
const ADOPT: u8 = 2;
const PROTECT: u8 = 3;
const CLEAR: u8 = 4;
const TIMEOUT: Duration = Duration::from_secs(3);

fn send_fd(socket: &UnixStream, command: u8, fd: RawFd) -> io::Result<()> {
    let mut byte = command;
    let mut iov = libc::iovec {
        iov_base: (&raw mut byte).cast(),
        iov_len: 1,
    };
    let mut control = [0usize; 8];
    // SAFETY: control is cmsghdr-aligned and large enough for one descriptor.
    // The iovec and ancillary buffer are borrowed only for this syscall.
    let n = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as _;
        let h = libc::CMSG_FIRSTHDR(&msg);
        (*h).cmsg_len = libc::CMSG_LEN(4) as _;
        (*h).cmsg_level = libc::SOL_SOCKET;
        (*h).cmsg_type = libc::SCM_RIGHTS;
        libc::CMSG_DATA(h).cast::<i32>().write_unaligned(fd);
        libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL)
    };
    if n != 1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn receive_fd(socket: &UnixStream) -> io::Result<(u8, OwnedFd)> {
    let mut byte = 0u8;
    let mut iov = libc::iovec {
        iov_base: (&raw mut byte).cast(),
        iov_len: 1,
    };
    let mut control = [0usize; 8];
    // SAFETY: recvmsg writes into live buffers. Take ownership only of the
    // single descriptor delivered through a checked SCM_RIGHTS header.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as _;
        if libc::recvmsg(socket.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) != 1 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let h = libc::CMSG_FIRSTHDR(&msg);
        if h.is_null()
            || (*h).cmsg_level != libc::SOL_SOCKET
            || (*h).cmsg_type != libc::SCM_RIGHTS
            || (*h).cmsg_len as usize != libc::CMSG_LEN(4) as usize
            || msg.msg_flags & libc::MSG_CTRUNC != 0
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let fd = libc::CMSG_DATA(h).cast::<i32>().read_unaligned();
        Ok((byte, OwnedFd::from_raw_fd(fd)))
    }
}

pub fn write_frame(mut socket: &UnixStream, data: &[u8]) -> io::Result<()> {
    let len = u32::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    socket.write_all(&len.to_be_bytes())?;
    socket.write_all(data)
}
pub fn read_frame(mut socket: &UnixStream, limit: u32) -> io::Result<Vec<u8>> {
    let mut head = [0; 4];
    socket.read_exact(&mut head)?;
    let len = u32::from_be_bytes(head);
    if len > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; len as usize];
    socket.read_exact(&mut body)?;
    Ok(body)
}

struct Queue(mpsc::SyncSender<Vec<u8>>);
impl Receiver for Queue {
    fn deliver(&mut self, data: Vec<u8>) -> bool {
        self.0.try_send(data).is_ok()
    }
}

fn writer(stream: &UnixStream) -> io::Result<Queue> {
    let socket = stream.try_clone()?;
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(256);
    thread::Builder::new()
        .name("core-writer".into())
        .spawn(move || {
            for data in rx {
                if write_frame(&socket, &data).is_err() {
                    break;
                }
            }
            let _ = socket.shutdown(Shutdown::Both);
        })?;
    Ok(Queue(tx))
}

pub struct Client {
    control: Mutex<UnixStream>,
    sessions: Mutex<HashMap<u64, (Queue, UnixStream)>>,
}
static CLIENT: OnceLock<Client> = OnceLock::new();
pub fn client() -> Option<&'static Client> {
    CLIENT.get()
}

pub fn connect(stream: UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    CLIENT
        .set(Client {
            control: Mutex::new(stream),
            sessions: Mutex::default(),
        })
        .map_err(|_| io::ErrorKind::AlreadyExists.into())
}

impl Client {
    fn request(&self, cmd: u8, fd: RawFd) -> io::Result<u64> {
        let mut stream = lock(&self.control);
        send_fd(&stream, cmd, fd)?;
        let mut buf = [0; 8];
        if let Err(err) = stream.read_exact(&mut buf) {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(err);
        }
        Ok(u64::from_be_bytes(buf))
    }

    pub fn open(&'static self, mut receiver: Box<dyn Receiver>) -> io::Result<u64> {
        let (socket, peer) = UnixStream::pair()?;
        let id = self.request(OPEN, peer.as_raw_fd())?;
        let tx = writer(&socket)?;
        lock(&self.sessions).insert(id, (tx, socket.try_clone()?));
        if let Err(err) = thread::Builder::new()
            .name("core-replies".into())
            .spawn(move || {
                while let Ok(data) = read_frame(&socket, 1024 * 1024 * 1024) {
                    if !receiver.deliver(data) {
                        break;
                    }
                }
                self.close(id);
            })
        {
            self.close(id);
            return Err(err);
        }
        Ok(id)
    }

    pub fn send(&self, id: u64, data: &[u8]) -> bool {
        lock(&self.sessions)
            .get_mut(&id)
            .is_some_and(|(tx, _)| tx.deliver(data.to_vec()))
    }
    pub fn close(&self, id: u64) {
        if let Some((_, socket)) = lock(&self.sessions).remove(&id) {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
    pub fn adopt(&self, fd: OwnedFd) -> u64 {
        self.request(ADOPT, fd.as_raw_fd()).unwrap_or(0)
    }

    pub fn host(&self, protect: Option<Box<dyn Fn(RawFd) -> bool + Send>>) -> io::Result<()> {
        let (mut local, peer) = UnixStream::pair()?;
        let Some(protect) = protect else {
            self.request(CLEAR, peer.as_raw_fd())?;
            return Ok(());
        };
        self.request(PROTECT, peer.as_raw_fd())?;
        thread::Builder::new()
            .name("vpn-protect".into())
            .spawn(move || {
                while let Ok((PROTECT, fd)) = receive_fd(&local) {
                    if local
                        .write_all(&[u8::from(protect(fd.as_raw_fd()))])
                        .is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(())
    }
}

pub struct Protect(Mutex<UnixStream>);
impl Protect {
    pub fn call(&self, fd: RawFd) -> bool {
        let mut channel = lock(&self.0);
        let mut answer = [0];
        if send_fd(&channel, PROTECT, fd).is_err() || channel.read_exact(&mut answer).is_err() {
            let _ = channel.shutdown(Shutdown::Both);
            return false;
        }
        answer[0] == 1
    }
}

pub fn serve(
    mut control: UnixStream,
    mut host: impl FnMut(Option<Protect>),
    mut root: impl FnMut(bool),
) -> io::Result<()> {
    let hub = hub().ok_or(io::ErrorKind::NotConnected)?;
    while let Ok((cmd, fd)) = receive_fd(&control) {
        let answer = match cmd {
            OPEN => {
                let socket = UnixStream::from(fd);
                let id = hub.open(Box::new(writer(&socket)?));
                thread::Builder::new()
                    .name("core-requests".into())
                    .spawn(move || {
                        while let Ok(data) = read_frame(&socket, 64 * 1024 * 1024) {
                            if !hub.send(id, &data) {
                                break;
                            }
                        }
                        hub.close(id);
                    })?;
                id
            }
            ADOPT => {
                let file = std::fs::File::from(fd);
                root(file.metadata()?.file_type().is_socket());
                hub.adopt_fd(file.into())
            }
            PROTECT => {
                let channel = UnixStream::from(fd);
                channel.set_read_timeout(Some(TIMEOUT))?;
                channel.set_write_timeout(Some(TIMEOUT))?;
                host(Some(Protect(Mutex::new(channel))));
                1
            }
            CLEAR => {
                root(false);
                host(None);
                1
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        control.write_all(&answer.to_be_bytes())?;
    }
    Ok(())
}
