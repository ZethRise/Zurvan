use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt as _;
use zurvan_common::{
    BoxFuture, BoxedPacketConn, BoxedStream, Dialer, Outbound, Result, SessionMeta, ZurvanError,
};

use crate::dial_tcp_or_detour;

pub const OPENVPN_P_DATA_V2: u8 = 9;
pub const CSTP_MAGIC: [u8; 4] = [b'S', b'T', b'F', 0x01];
pub const CSTP_TYPE_DATA: u8 = 0x00;
pub const CSTP_TYPE_DPD_REQ: u8 = 0x03;
pub const CSTP_TYPE_DPD_RESP: u8 = 0x04;
pub const CSTP_TYPE_KEEPALIVE: u8 = 0x07;

pub fn encode_openvpn_data_v2(key_id: u8, peer_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.push((OPENVPN_P_DATA_V2 << 3) | (key_id & 0x07));
    let p = peer_id.to_be_bytes();
    out.push(p[1]);
    out.push(p[2]);
    out.push(p[3]);
    out.extend_from_slice(payload);
    out
}

pub fn decode_openvpn_data_v2(pkt: &[u8]) -> Result<(u8, u32, &[u8])> {
    if pkt.len() < 4 {
        return Err(ZurvanError::Protocol("OpenVPN DATA_V2 packet too short".into()));
    }
    let opcode = pkt[0] >> 3;
    if opcode != OPENVPN_P_DATA_V2 {
        return Err(ZurvanError::Protocol(format!(
            "unexpected OpenVPN opcode: {opcode}"
        )));
    }
    let key_id = pkt[0] & 0x07;
    let peer_id = u32::from_be_bytes([0, pkt[1], pkt[2], pkt[3]]);
    Ok((key_id, peer_id, &pkt[4..]))
}

pub fn encode_cstp_frame(kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(payload.len())
        .map_err(|_| ZurvanError::Protocol("CSTP payload exceeds u16".into()))?;
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&CSTP_MAGIC);
    out.extend_from_slice(&len.to_be_bytes());
    out.push(kind);
    out.push(0x00);
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn decode_cstp_frame(buf: &[u8]) -> Result<(u8, &[u8])> {
    if buf.len() < 8 || buf[..4] != CSTP_MAGIC {
        return Err(ZurvanError::Protocol("invalid CSTP frame header".into()));
    }
    let len = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
    if buf.len() < 8 + len {
        return Err(ZurvanError::Protocol("truncated CSTP payload".into()));
    }
    Ok((buf[6], &buf[8..8 + len]))
}

#[derive(Debug, Clone)]
pub struct OpenVpnOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub sni: String,
    pub connect_timeout: Duration,
}

pub struct OpenVpnOutbound {
    config: OpenVpnOutboundConfig,
    dialer: Option<Arc<dyn Dialer>>,
}

impl std::fmt::Debug for OpenVpnOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenVpnOutbound")
            .field("tag", &self.config.tag)
            .field("server", &self.config.server)
            .finish_non_exhaustive()
    }
}

impl OpenVpnOutbound {
    pub const fn new(config: OpenVpnOutboundConfig) -> Self {
        Self {
            config,
            dialer: None,
        }
    }

    #[must_use]
    pub fn with_dialer(mut self, dialer: Arc<dyn Dialer>) -> Self {
        self.dialer = Some(dialer);
        self
    }
}

impl Outbound for OpenVpnOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let tcp = dial_tcp_or_detour(
                self.dialer.as_ref(),
                &self.config.server,
                self.config.server_port,
                self.config.connect_timeout,
            )
            .await?;
            let utls = zurvan_tls::UtlsClient::new(zurvan_tls::UtlsClientOptions::default());
            let tls = utls.connect(tcp, &self.config.sni).await?;
            Ok(Box::new(tls) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async {
            Err(ZurvanError::Other(
                "OpenVPN UDP data channel requires tun-level endpoint mode".into(),
            ))
        })
    }
}

#[derive(Debug, Clone)]
pub struct OpenConnectOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub sni: String,
    pub cookie: String,
    pub connect_timeout: Duration,
}

pub struct OpenConnectOutbound {
    config: OpenConnectOutboundConfig,
    dialer: Option<Arc<dyn Dialer>>,
}

impl std::fmt::Debug for OpenConnectOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenConnectOutbound")
            .field("tag", &self.config.tag)
            .field("server", &self.config.server)
            .finish_non_exhaustive()
    }
}

impl OpenConnectOutbound {
    pub const fn new(config: OpenConnectOutboundConfig) -> Self {
        Self {
            config,
            dialer: None,
        }
    }

    #[must_use]
    pub fn with_dialer(mut self, dialer: Arc<dyn Dialer>) -> Self {
        self.dialer = Some(dialer);
        self
    }
}

impl Outbound for OpenConnectOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let tcp = dial_tcp_or_detour(
                self.dialer.as_ref(),
                &self.config.server,
                self.config.server_port,
                self.config.connect_timeout,
            )
            .await?;
            let utls = zurvan_tls::UtlsClient::new(zurvan_tls::UtlsClientOptions {
                alpn: vec![b"http/1.1".to_vec()],
            });
            let mut tls = utls.connect(tcp, &self.config.sni).await?;
            let req = format!(
                "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: {}\r\nCookie: webvpn={}\r\nX-CSTP-Version: 1\r\n\r\n",
                self.config.sni, self.config.cookie
            );
            tls.write_all(req.as_bytes()).await?;
            tls.flush().await?;
            Ok(Box::new(tls) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async {
            Err(ZurvanError::Other(
                "OpenConnect DTLS requires endpoint datagram mode".into(),
            ))
        })
    }
}
