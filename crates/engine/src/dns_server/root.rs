use super::{DnsServer, admission_quota, serve_stream_for, udp_answer};
use arc_swap::ArcSwap;
use concord_common::quota::Quota;
use concord_common::{
    BoxStream, FlowHandler, FlowMeta, Initiator, Tasks, UdpFlow, UdpPayload, UdpReply,
};
use concord_tunnel::{Runtime, Tunnel};
use std::sync::Arc;

// Android kernels without IPv6 NAT still deliver port 53 through TPROXY.
struct RootFlows {
    tunnel: Tunnel,
    config: Arc<ArcSwap<Runtime>>,
    tasks: Tasks,
    quota: Arc<Quota>,
}

impl DnsServer {
    pub(crate) fn root_handler(&self, tunnel: Tunnel) -> Arc<dyn FlowHandler> {
        Arc::new(RootFlows {
            tunnel,
            config: self.config.clone(),
            tasks: self.tasks.clone(),
            quota: admission_quota(),
        })
    }
}

fn source(name: &str) -> Initiator {
    if name == "Direct DNS" {
        Initiator::Direct
    } else {
        Initiator::App
    }
}

impl FlowHandler for RootFlows {
    fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream) {
        if meta.dst.port() != 53 {
            return self.tunnel.handle_tcp(meta, stream);
        }
        let Some(permit) = self.quota.try_acquire_owned(1) else {
            return;
        };
        let initiator = source(&meta.inbound.name);
        let config = self.config.clone();
        self.tasks.spawn(async move {
            let _permit = permit;
            let _ = serve_stream_for(stream, &config, initiator).await;
        });
    }

    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        if flow.dst.port() != 53 {
            return self.tunnel.handle_udp(flow, payload, reply);
        }
        let Some(permit) = self.quota.try_acquire_owned(1) else {
            return;
        };
        let config = self.config.load_full();
        let query = payload.into_packet();
        let reply = reply.clone();
        let initiator = source(&flow.inbound.name);
        let dst = flow.dst;
        self.tasks.spawn(async move {
            let _permit = permit;
            if let Some(answer) = udp_answer(&config, query.as_slice(), initiator).await {
                let _ = reply.write_back(&answer, &dst).await;
            }
        });
    }

    fn udp_round(&self, round: &mut dyn FnMut()) {
        self.tunnel.udp_round(round);
    }
}
