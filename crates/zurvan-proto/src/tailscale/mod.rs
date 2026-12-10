pub mod control;
pub mod derp;
pub mod disco;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Host, Inbound, Network, Outbound, PacketConn,
    Result, SessionMeta, ZurvanError,
};
use zurvan_tun::{TunNetStack, TunStackConfig, TunUdpSession};

use crate::inbound::SessionHandler;
use crate::wireguard::{
    WG_TYPE_HANDSHAKE_INIT, WG_TYPE_TRANSPORT_DATA, WgHandshakeResponder, WgTransportSession,
    WireGuardOutbound, WireGuardOutboundConfig, WireGuardPeerConfig,
};

pub use control::{
    DEFAULT_CONTROL_URL, DerpMap, DerpNode, DerpRegion, MagicDnsConfig, MapRequest, NetMap,
    RegisterRequest, TS2021_MSG_HANDSHAKE_INIT, TS2021_MSG_HANDSHAKE_RESP, TS2021_MSG_TRANSPORT,
    TS2021_PROTOCOL_VERSION, TailscaleControlConfig, TailscaleNodeState, TailscalePeer,
    Ts2021NoiseStream, decode_ts2021_frame, encode_ts2021_frame, fetch_control_public_key,
    format_ts_key, parse_control_url, parse_map_response_json, parse_ts_key,
    sync_control_plane_once,
};
pub use derp::{
    DERP_FRAME_CLIENT_INFO, DERP_FRAME_KEEP_ALIVE, DERP_FRAME_NOTE_PREFERRED,
    DERP_FRAME_PEER_GONE, DERP_FRAME_PEER_PRESENT, DERP_FRAME_PING, DERP_FRAME_PONG,
    DERP_FRAME_RECV_PACKET, DERP_FRAME_SEND_PACKET, DERP_FRAME_SERVER_INFO, DERP_FRAME_SERVER_KEY,
    DERP_MAGIC, DerpFrame, build_derp_upgrade_request, decode_derp_frame, encode_derp_frame,
    read_derp_frame, write_derp_frame,
};
pub use disco::{
    DISCO_MAGIC, DISCO_TYPE_CALL_ME_MAYBE, DISCO_TYPE_PING, DISCO_TYPE_PONG, DiscoEndpointTable,
    DiscoMessage, PeerEndpointState, decode_disco_message, encode_disco_message, is_disco_packet,
};

#[derive(Debug, Clone)]
pub struct TailscaleInboundConfig {
    pub tag: String,
    pub bind_addr: SocketAddr,
    pub control_url: String,
    pub auth_key: Option<String>,
    pub hostname: String,
    pub state_dir: Option<PathBuf>,
    pub ephemeral: bool,
    pub advertise_exit_node: bool,
    pub advertise_routes: Vec<String>,
    pub accept_routes: bool,
}

impl Default for TailscaleInboundConfig {
    fn default() -> Self {
        Self {
            tag: "tailscale-in".to_owned(),
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 41641),
            control_url: DEFAULT_CONTROL_URL.to_owned(),
            auth_key: None,
            hostname: "zurvan-exit".to_owned(),
            state_dir: None,
            ephemeral: false,
            advertise_exit_node: true,
            advertise_routes: Vec::new(),
            accept_routes: false,
        }
    }
}

struct TsUdpPacketConn {
    peer: SocketAddr,
    target: Address,
    session: Mutex<TunUdpSession>,
}

impl PacketConn for TsUdpPacketConn {
    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<(usize, Address)>> {
        Box::pin(async move {
            let mut guard = self.session.lock().await;
            let Some(pkt) = guard.recv().await else {
                return Err(ZurvanError::Closed("tailscale UDP session closed"));
            };
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, self.target.clone()))
        })
    }

    fn send_to<'a>(&'a self, buf: &'a [u8], _target: &'a Address) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let guard = self.session.lock().await;
            guard.send_reply(buf).await?;
            Ok(buf.len())
        })
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.peer)
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

pub struct TailscaleInbound {
    config: TailscaleInboundConfig,
    state: TailscaleNodeState,
    netmap: Arc<RwLock<NetMap>>,
    disco: Arc<RwLock<DiscoEndpointTable>>,
    handler: Arc<dyn SessionHandler>,
}

impl std::fmt::Debug for TailscaleInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailscaleInbound")
            .field("tag", &self.config.tag)
            .field("bind_addr", &self.config.bind_addr)
            .field("control_url", &self.config.control_url)
            .field("advertise_exit_node", &self.config.advertise_exit_node)
            .finish_non_exhaustive()
    }
}

impl TailscaleInbound {
    pub fn new(config: TailscaleInboundConfig, handler: Arc<dyn SessionHandler>) -> Result<Self> {
        let state = TailscaleNodeState::load_or_generate(config.state_dir.as_deref())?;
        let initial_map = NetMap {
            self_node_key: state.node_public_key(),
            ..NetMap::default()
        };
        Ok(Self {
            config,
            state,
            netmap: Arc::new(RwLock::new(initial_map)),
            disco: Arc::new(RwLock::new(DiscoEndpointTable::new())),
            handler,
        })
    }

    pub const fn node_state(&self) -> &TailscaleNodeState {
        &self.state
    }

    pub fn update_netmap(&self, netmap: NetMap) {
        if let Ok(mut d) = self.disco.write() {
            for peer in &netmap.peers {
                d.upsert_peer(peer.node_key, peer.home_derp, peer.endpoints.first().copied());
            }
        }
        if let Ok(mut guard) = self.netmap.write() {
            *guard = netmap;
        }
    }

    pub fn control_config(&self) -> TailscaleControlConfig {
        TailscaleControlConfig {
            control_url: self.config.control_url.clone(),
            auth_key: self.config.auth_key.clone(),
            hostname: self.config.hostname.clone(),
            ephemeral: self.config.ephemeral,
            advertise_exit_node: self.config.advertise_exit_node,
            advertise_routes: self.config.advertise_routes.clone(),
        }
    }
}

impl Inbound for TailscaleInbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    #[allow(clippy::too_many_lines)]
    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let sock = Arc::new(UdpSocket::bind(self.config.bind_addr).await?);
            let local_addr = sock.local_addr()?;
            info!(
                tag = %self.config.tag,
                addr = %local_addr,
                control_url = %self.config.control_url,
                exit_node = self.config.advertise_exit_node,
                node_key = %format_ts_key("nodekey:", &self.state.node_public_key()),
                "Tailscale inbound listening"
            );

            let ctrl_cfg = self.control_config();
            let ctrl_state = self.state.clone();
            let ctrl_netmap = Arc::clone(&self.netmap);
            let ctrl_disco = Arc::clone(&self.disco);
            let ctrl_cancel = cancel.child_token();
            let advertised_ep = if local_addr.ip().is_unspecified() {
                parse_control_url(&self.config.control_url)
                    .ok()
                    .and_then(|(_, h, _)| h.parse::<IpAddr>().ok())
                    .map(|ip| vec![SocketAddr::new(ip, local_addr.port()).to_string()])
                    .unwrap_or_default()
            } else {
                vec![local_addr.to_string()]
            };
            let ctrl_task = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(60));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        () = ctrl_cancel.cancelled() => break,
                        _ = ticker.tick() => {
                            match sync_control_plane_once(
                                &ctrl_cfg,
                                &ctrl_state,
                                advertised_ep.clone(),
                                Duration::from_secs(15),
                            ).await {
                                Ok(nm) => {
                                    info!(
                                        addrs = ?nm.self_addresses,
                                        peers = nm.peers.len(),
                                        "Tailscale inbound synced NetMap from control plane"
                                    );
                                    if let Ok(mut d) = ctrl_disco.write() {
                                        for peer in &nm.peers {
                                            d.upsert_peer(peer.node_key, peer.home_derp, peer.endpoints.first().copied());
                                        }
                                    }
                                    if let Ok(mut g) = ctrl_netmap.write() {
                                        *g = nm;
                                    }
                                }
                                Err(err) => {
                                    warn!(error = %err, "Tailscale inbound control plane sync failed");
                                }
                            }
                        }
                    }
                }
            });

            let (stack, mut channels) = TunNetStack::new(TunStackConfig {
                tcp_mss: 1200,
                ..TunStackConfig::default()
            });
            let stack = Arc::new(stack);
            let sessions: Arc<Mutex<HashMap<u32, (SocketAddr, WgTransportSession)>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let last_peer_idx: Arc<Mutex<Option<u32>>> = Arc::new(Mutex::new(None));

            let egress_sock = Arc::clone(&sock);
            let egress_sessions = Arc::clone(&sessions);
            let egress_last_idx = Arc::clone(&last_peer_idx);
            let egress_cancel = cancel.child_token();
            let mut egress_rx = channels.egress_packets;
            let egress_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        () = egress_cancel.cancelled() => break,
                        maybe_pkt = egress_rx.recv() => {
                            let Some(pkt) = maybe_pkt else { break };
                            let idx = *egress_last_idx.lock().await;
                            let Some(idx) = idx else { continue };
                            let mut map = egress_sessions.lock().await;
                            if let Some((peer_addr, sess)) = map.get_mut(&idx)
                                && let Ok(enc) = sess.encrypt_transport_packet(&pkt)
                            {
                                let _ = egress_sock.send_to(&enc, *peer_addr).await;
                            }
                        }
                    }
                }
            });

            let mut buf = vec![0_u8; 65_535];
            let mut rto_tick = tokio::time::interval(Duration::from_millis(200));
            rto_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    _ = rto_tick.tick() => {
                        let _ = stack.retransmit_expired(Instant::now(), Duration::from_millis(200));
                    }
                    maybe_tcp = channels.tcp_accept.recv() => {
                        let Some(stream) = maybe_tcp else { break };
                        let meta = SessionMeta::new(
                            Network::Tcp,
                            stream.peer_addr(),
                            Address::from_socket_addr(stream.target_addr()),
                            self.config.tag.as_str(),
                        );
                        let h = Arc::clone(&self.handler);
                        let tok = cancel.child_token();
                        tokio::spawn(async move {
                            if let Err(err) = h.handle_tcp(meta, Box::new(stream), tok).await {
                                debug!(error = %err, "tailscale TCP session ended");
                            }
                        });
                    }
                    maybe_udp = channels.udp_accept.recv() => {
                        let Some(udp_sess) = maybe_udp else { break };
                        let peer = udp_sess.peer_addr();
                        let target = Address::from_socket_addr(udp_sess.target_addr());
                        let meta = SessionMeta::new(
                            Network::Udp,
                            peer,
                            target.clone(),
                            self.config.tag.as_str(),
                        );
                        let conn = TsUdpPacketConn {
                            peer,
                            target,
                            session: Mutex::new(udp_sess),
                        };
                        let h = Arc::clone(&self.handler);
                        let tok = cancel.child_token();
                        tokio::spawn(async move {
                            if let Err(err) = h.handle_udp(meta, Box::new(conn), tok).await {
                                debug!(error = %err, "tailscale UDP session ended");
                            }
                        });
                    }
                    recv_res = sock.recv_from(&mut buf) => {
                        let (n, peer_addr) = match recv_res {
                            Ok(pair) => pair,
                            Err(err) => {
                                warn!(tag = %self.config.tag, error = %err, "tailscale UDP recv failed");
                                continue;
                            }
                        };
                        let pkt = &buf[..n];
                        if pkt.len() < 4 {
                            continue;
                        }
                        if is_disco_packet(pkt) {
                            debug!(peer = %peer_addr, len = n, "received tailscale DISCO probe");
                            continue;
                        }
                        let msg_type = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
                        match msg_type {
                            WG_TYPE_HANDSHAKE_INIT => {
                                if let Ok(responder) = WgHandshakeResponder::new(
                                    self.state.node_private_key,
                                    None,
                                    [0; 3],
                                    None,
                                ) {
                                    let local_idx = rand::random::<u32>().max(1);
                                    if let Ok((resp_bytes, sess)) =
                                        responder.handle_initiation(pkt, local_idx)
                                    {
                                        let _ = sock.send_to(&resp_bytes, peer_addr).await;
                                        sessions.lock().await.insert(local_idx, (peer_addr, sess));
                                        *last_peer_idx.lock().await = Some(local_idx);
                                    }
                                }
                            }
                            WG_TYPE_TRANSPORT_DATA if pkt.len() >= 16 => {
                                let rx_idx = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
                                let mut map = sessions.lock().await;
                                if let Some((stored_peer, sess)) = map.get_mut(&rx_idx) {
                                    *stored_peer = peer_addr;
                                    if let Ok(ip_pkt) = sess.decrypt_transport_packet(pkt)
                                        && !ip_pkt.is_empty()
                                    {
                                        *last_peer_idx.lock().await = Some(rx_idx);
                                        let _ = stack.ingest_packet(&ip_pkt);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }

            ctrl_task.abort();
            egress_task.abort();
            let _ = ctrl_task.await;
            let _ = egress_task.await;
            Ok(())
        })
    }
}

#[derive(Debug, Clone)]
pub struct TailscaleOutboundConfig {
    pub tag: String,
    pub control_url: String,
    pub auth_key: Option<String>,
    pub hostname: String,
    pub state_dir: Option<PathBuf>,
    pub ephemeral: bool,
    pub exit_node: Option<String>,
    pub exit_node_allow_lan_access: bool,
    pub accept_routes: bool,
    pub udp_timeout: Duration,
}

impl Default for TailscaleOutboundConfig {
    fn default() -> Self {
        Self {
            tag: "tailscale".to_owned(),
            control_url: DEFAULT_CONTROL_URL.to_owned(),
            auth_key: None,
            hostname: "zurvan-client".to_owned(),
            state_dir: None,
            ephemeral: false,
            exit_node: None,
            exit_node_allow_lan_access: false,
            accept_routes: true,
            udp_timeout: Duration::from_secs(60),
        }
    }
}

pub struct TailscaleOutbound {
    config: TailscaleOutboundConfig,
    state: TailscaleNodeState,
    netmap: Arc<RwLock<NetMap>>,
    disco: Arc<RwLock<DiscoEndpointTable>>,
    peer_outbounds: dashmap::DashMap<[u8; 32], Arc<WireGuardOutbound>>,
    sync_lock: Arc<Mutex<()>>,
}

impl std::fmt::Debug for TailscaleOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailscaleOutbound")
            .field("tag", &self.config.tag)
            .field("control_url", &self.config.control_url)
            .field("exit_node", &self.config.exit_node)
            .finish_non_exhaustive()
    }
}

impl TailscaleOutbound {
    pub fn new(config: TailscaleOutboundConfig) -> Result<Self> {
        let state = TailscaleNodeState::load_or_generate(config.state_dir.as_deref())?;
        let initial_map = NetMap {
            self_node_key: state.node_public_key(),
            ..NetMap::default()
        };
        Ok(Self {
            config,
            state,
            netmap: Arc::new(RwLock::new(initial_map)),
            disco: Arc::new(RwLock::new(DiscoEndpointTable::new())),
            peer_outbounds: dashmap::DashMap::new(),
            sync_lock: Arc::new(Mutex::new(())),
        })
    }

    pub async fn sync_now(&self) -> Result<()> {
        let _guard = self.sync_lock.lock().await;
        let ctrl_cfg = TailscaleControlConfig {
            control_url: self.config.control_url.clone(),
            auth_key: self.config.auth_key.clone(),
            hostname: self.config.hostname.clone(),
            ephemeral: self.config.ephemeral,
            advertise_exit_node: false,
            advertise_routes: Vec::new(),
        };
        let nm = sync_control_plane_once(&ctrl_cfg, &self.state, Vec::new(), Duration::from_secs(15)).await?;
        info!(
            tag = %self.config.tag,
            addrs = ?nm.self_addresses,
            peers = nm.peers.len(),
            "Tailscale outbound synced NetMap from control plane"
        );
        self.update_netmap(nm);
        Ok(())
    }

    async fn ensure_synced(&self) -> Result<()> {
        if !self.netmap.read().map_or(true, |m| m.peers.is_empty()) {
            return Ok(());
        }
        let _guard = self.sync_lock.lock().await;
        if !self.netmap.read().map_or(true, |m| m.peers.is_empty()) {
            return Ok(());
        }
        let ctrl_cfg = TailscaleControlConfig {
            control_url: self.config.control_url.clone(),
            auth_key: self.config.auth_key.clone(),
            hostname: self.config.hostname.clone(),
            ephemeral: self.config.ephemeral,
            advertise_exit_node: false,
            advertise_routes: Vec::new(),
        };
        let nm =
            sync_control_plane_once(&ctrl_cfg, &self.state, Vec::new(), Duration::from_secs(15))
                .await?;
        info!(
            tag = %self.config.tag,
            addrs = ?nm.self_addresses,
            peers = nm.peers.len(),
            "Tailscale outbound synced NetMap from control plane"
        );
        self.update_netmap(nm);
        Ok(())
    }

    pub const fn node_state(&self) -> &TailscaleNodeState {
        &self.state
    }

    pub fn update_netmap(&self, netmap: NetMap) {
        if let Ok(mut d) = self.disco.write() {
            for peer in &netmap.peers {
                d.upsert_peer(peer.node_key, peer.home_derp, peer.endpoints.first().copied());
            }
        }
        if let Ok(mut guard) = self.netmap.write() {
            *guard = netmap;
        }
    }

    pub fn resolve_magic_dns(&self, domain: &str) -> Vec<IpAddr> {
        self.netmap
            .read()
            .map(|m| m.resolve_magic_dns(domain))
            .unwrap_or_default()
    }

    fn get_or_build_peer_wg_outbound(
        &self,
        dest: &Address,
    ) -> Result<(Arc<WireGuardOutbound>, Address)> {
        let map = self
            .netmap
            .read()
            .map_err(|_| ZurvanError::Other("tailscale netmap lock poisoned".into()))?;
        let (lookup_ip, effective_dest) = match &dest.host {
            Host::Ip(ip) => (*ip, dest.clone()),
            Host::Domain(domain) => {
                let ips = map.resolve_magic_dns(domain);
                if let Some(&first) = ips.first() {
                    (
                        first,
                        Address::from_socket_addr(SocketAddr::new(first, dest.port)),
                    )
                } else {
                    (IpAddr::V4(Ipv4Addr::UNSPECIFIED), dest.clone())
                }
            }
        };
        let peer = map
            .select_peer_for_ip(lookup_ip, self.config.exit_node.as_deref())
            .ok_or_else(|| {
                ZurvanError::Protocol(format!(
                    "no tailscale peer or exit_node available for {dest}"
                ))
            })?;
        if let Some(existing) = self.peer_outbounds.get(&peer.node_key) {
            return Ok((Arc::clone(existing.value()), effective_dest));
        }
        let endpoint = self
            .disco
            .read()
            .ok()
            .and_then(|d| d.best_direct_endpoint(&peer.node_key, Duration::from_secs(60)))
            .or_else(|| peer.endpoints.first().copied())
            .ok_or_else(|| {
                ZurvanError::Protocol(format!(
                    "tailscale peer '{}' has no reachable direct endpoint",
                    peer.name
                ))
            })?;
        let local_v4 = map
            .self_addresses
            .iter()
            .find_map(|ip| match ip {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            })
            .unwrap_or(Ipv4Addr::new(100, 64, 0, 2));
        let wg_cfg = WireGuardOutboundConfig {
            tag: self.config.tag.clone(),
            server: endpoint.ip().to_string(),
            server_port: endpoint.port(),
            peer: WireGuardPeerConfig {
                private_key: zurvan_crypto::SecretKey::new(self.state.node_private_key),
                peer_public_key: peer.node_key,
                preshared_key: None,
                reserved: [0; 3],
                mtu: 1280,
                keepalive_secs: 25,
                amnezia: None,
            },
            local_addresses: vec![format!("{local_v4}/32")],
            connect_timeout: Duration::from_secs(10),
        };
        let wg = Arc::new(WireGuardOutbound::new(wg_cfg)?);
        self.peer_outbounds.insert(peer.node_key, Arc::clone(&wg));
        Ok((wg, effective_dest))
    }
}

impl Outbound for TailscaleOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            self.ensure_synced().await?;
            let (wg, effective_dest) = self.get_or_build_peer_wg_outbound(&meta.destination)?;
            let mut next_meta = meta.clone();
            next_meta.destination = effective_dest;
            wg.dial_tcp(&next_meta).await
        })
    }

    fn dial_udp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move {
            self.ensure_synced().await?;
            let (wg, effective_dest) = self.get_or_build_peer_wg_outbound(&meta.destination)?;
            let mut next_meta = meta.clone();
            next_meta.destination = effective_dest;
            wg.dial_udp(&next_meta).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tailscale_control_derp_disco_and_netmap_roundtrip() {
        let state = TailscaleNodeState::generate();
        let node_str = format_ts_key("nodekey:", &state.node_public_key());
        assert_eq!(parse_ts_key(&node_str).unwrap(), state.node_public_key());

        let ctrl_cfg = TailscaleControlConfig {
            advertise_exit_node: true,
            hostname: "zurvan-node".to_owned(),
            ..TailscaleControlConfig::default()
        };
        let reg = ctrl_cfg.build_register_request(&state);
        assert!(reg.advertise_routes.iter().any(|r| r == "0.0.0.0/0"));
        assert!(reg.advertise_routes.iter().any(|r| r == "::/0"));

        let ts_frame = encode_ts2021_frame(TS2021_MSG_TRANSPORT, b"hello-ts2021").unwrap();
        let (kind, body) = decode_ts2021_frame(&ts_frame).unwrap();
        assert_eq!(kind, TS2021_MSG_TRANSPORT);
        assert_eq!(body, b"hello-ts2021");

        let (mut c, mut s) = tokio::io::duplex(4096);
        let peer_k = [0x42_u8; 32];
        let sent = DerpFrame::SendPacket {
            dst_key: peer_k,
            payload: b"wg-encrypted".to_vec(),
        };
        write_derp_frame(&mut c, &sent).await.unwrap();
        let got = read_derp_frame(&mut s).await.unwrap();
        assert_eq!(got, sent);

        let disco_msg = DiscoMessage::Pong {
            tx_id: [7; 12],
            src: "203.0.113.9:41641".parse().unwrap(),
        };
        let enc_disco = encode_disco_message(&disco_msg);
        assert_eq!(decode_disco_message(&enc_disco).unwrap(), disco_msg);

        let mut table = DiscoEndpointTable::new();
        table.upsert_peer(peer_k, 1, None);
        table.record_pong(
            peer_k,
            "203.0.113.9:41641".parse().unwrap(),
            Duration::from_millis(12),
        );
        assert_eq!(
            table.best_direct_endpoint(&peer_k, Duration::from_secs(30)),
            Some("203.0.113.9:41641".parse().unwrap())
        );

        let peer_ip: IpAddr = "100.64.0.10".parse().unwrap();
        let map = NetMap {
            self_addresses: vec!["100.64.0.2".parse().unwrap()],
            self_node_key: state.node_public_key(),
            peers: vec![TailscalePeer {
                id: 1,
                name: "exit-eu.tailnet.ts.net".to_owned(),
                node_key: peer_k,
                disco_key: [0x11; 32],
                addresses: vec![peer_ip],
                allowed_ips: vec!["10.20.0.0/16".parse().unwrap()],
                endpoints: vec!["198.51.100.5:41641".parse().unwrap()],
                home_derp: 1,
                is_exit_node: true,
            }],
            derp_map: DerpMap::default(),
            dns: MagicDnsConfig {
                suffix: "tailnet.ts.net".to_owned(),
                resolvers: vec!["100.100.100.100".parse().unwrap()],
            },
        };
        assert_eq!(map.resolve_magic_dns("exit-eu"), vec![peer_ip]);
        assert_eq!(
            map.select_peer_for_ip("10.20.1.5".parse().unwrap(), None)
                .map(|p| p.id),
            Some(1)
        );
        assert_eq!(
            map.select_peer_for_ip("8.8.8.8".parse().unwrap(), Some("exit-eu"))
                .map(|p| p.id),
            Some(1)
        );
    }
}
