use super::Engine;
use crate::dns_server::DnsServer;
use concord_common::Tasks;
use concord_inbound::{
    ListenSpec, ListenerId, Listeners, NamedListener, Service, TproxyDatagram, Transparent,
};
use concord_platform::android_broker::Broker;
use socket2::{Domain, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use tokio::net::{TcpStream, UdpSocket};

struct AndroidTransparent(Broker);

impl Transparent for AndroidTransparent {
    fn original_dst(&self, conn: &TcpStream) -> io::Result<SocketAddr> {
        concord_platform::original_dst(conn)
    }
    fn make_transparent(&self, socket: &Socket, _: bool) -> io::Result<()> {
        self.0.prepare(socket, None)
    }
    fn prepare_udp(&self, socket: &Socket, _: bool) -> io::Result<()> {
        self.0.prepare(socket, None)
    }
    fn recv_udp(&self, socket: &UdpSocket, buf: &mut [u8]) -> io::Result<TproxyDatagram> {
        concord_platform::recv_original_dst(socket, buf)
    }
    fn reply_socket(&self, from: SocketAddr, to: SocketAddr) -> io::Result<std::net::UdpSocket> {
        let socket = Socket::new(Domain::for_address(from), Type::DGRAM, None)?;
        socket.set_reuse_address(true)?;
        self.0.prepare(&socket, Some(from))?;
        socket.connect(&to.into())?;
        socket.set_nonblocking(true)?;
        Ok(socket.into())
    }
}

pub(super) struct Root {
    listeners: Listeners,
    pub(super) dns: DnsServer,
    tasks: Tasks,
}

impl Root {
    pub(super) async fn start(
        engine: &Engine,
        channel: UnixStream,
        ipv6: bool,
    ) -> io::Result<Self> {
        let runtime = engine
            .shared
            .tunnel
            .runtime()
            .ok_or_else(|| io::Error::other("no proxy runtime"))?;
        let listeners =
            Listeners::with_transparent(Arc::new(AndroidTransparent(Broker::new(channel)?)));
        let mut binds = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 15770))];
        if ipv6 {
            binds.push(SocketAddr::from((Ipv6Addr::LOCALHOST, 15770)));
        }
        let listener = NamedListener {
            id: ListenerId::Default("android-root"),
            name: "root".into(),
            label: "Root TProxy".into(),
            binds,
            routing_mark: 0,
            special: None,
            service: Service::TProxy { udp: true },
        };
        let direct_dns = NamedListener {
            id: ListenerId::Default("android-direct-dns"),
            name: "Direct DNS".into(),
            label: "Direct DNS".into(),
            binds: vec![
                SocketAddr::from((Ipv4Addr::LOCALHOST, 15772)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 15772)),
            ],
            routing_mark: 0,
            special: None,
            service: Service::TProxy { udp: true },
        };
        let spec = ListenSpec {
            allow_lan: true,
            ..Default::default()
        };
        let dns = DnsServer::start(
            "127.0.0.1:15771",
            0,
            runtime,
            &engine.own,
            engine.shared.dns_endpoint.clone(),
        )?;
        let errors = listeners
            .reconcile_with(
                &spec,
                vec![listener, direct_dns],
                dns.root_handler(engine.shared.tunnel.clone()),
                None,
                engine.shared.proxy_tasks.tasks(),
            )
            .await;
        let root = Self {
            listeners,
            dns,
            tasks: engine.own.clone(),
        };
        if let Some(error) = errors.into_iter().next() {
            root.stop().await;
            return Err(io::Error::other(error));
        }
        Ok(root)
    }
    pub(super) async fn stop(self) {
        self.listeners.stop_all(&self.tasks).await;
        self.dns.stop().await;
    }
}
