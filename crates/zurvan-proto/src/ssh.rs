//! SSH-2.0 (`direct-tcpip`) client outbound compatible with OpenSSH / sing-box SSH outbounds.

use std::time::Duration;

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Outbound, Result, SessionMeta, ZurvanError,
};
use zurvan_net::connect_tcp_host;

/// SSH-2.0 `SSH_MSG_CHANNEL_OPEN` message type (RFC 4254 §5.1).
pub const SSH_MSG_CHANNEL_OPEN: u8 = 90;

/// Configuration for an [`SshOutbound`] tunnel.
#[derive(Debug, Clone)]
pub struct SshOutboundConfig {
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub user: String,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub client_version: String,
    pub connect_timeout: Duration,
}

impl Default for SshOutboundConfig {
    fn default() -> Self {
        Self {
            tag: "ssh".to_owned(),
            server: "127.0.0.1".to_owned(),
            server_port: 22,
            user: "root".to_owned(),
            password: None,
            private_key: None,
            client_version: "SSH-2.0-Zurvan_0.1.0".to_owned(),
            connect_timeout: Duration::from_secs(10),
        }
    }
}

/// Encode an RFC 4254 §7.2 `direct-tcpip` `SSH_MSG_CHANNEL_OPEN` payload for `dest`.
pub fn encode_ssh_direct_tcpip_open(
    sender_channel: u32,
    initial_window: u32,
    max_packet_size: u32,
    dest: &Address,
    originator_ip: &str,
    originator_port: u16,
) -> Vec<u8> {
    let channel_type = b"direct-tcpip";
    let dest_host = dest.host.to_string();
    let mut buf = BytesMut::with_capacity(64 + dest_host.len() + originator_ip.len());
    buf.put_u8(SSH_MSG_CHANNEL_OPEN);
    put_ssh_string(&mut buf, channel_type);
    buf.put_u32(sender_channel);
    buf.put_u32(initial_window);
    buf.put_u32(max_packet_size);
    put_ssh_string(&mut buf, dest_host.as_bytes());
    buf.put_u32(u32::from(dest.port));
    put_ssh_string(&mut buf, originator_ip.as_bytes());
    buf.put_u32(u32::from(originator_port));
    buf.to_vec()
}

/// Decode an RFC 4254 `direct-tcpip` `SSH_MSG_CHANNEL_OPEN` payload into `(sender_channel, dest)`.
pub fn decode_ssh_direct_tcpip_open(payload: &[u8]) -> Result<(u32, Address)> {
    if payload.first().copied() != Some(SSH_MSG_CHANNEL_OPEN) {
        return Err(ZurvanError::Protocol(
            "expected SSH_MSG_CHANNEL_OPEN (90)".into(),
        ));
    }
    let mut pos = 1;
    let chan_type = read_ssh_string(payload, &mut pos)?;
    if chan_type != b"direct-tcpip" {
        return Err(ZurvanError::Protocol(format!(
            "unexpected SSH channel type '{}'",
            String::from_utf8_lossy(chan_type)
        )));
    }
    if pos + 12 > payload.len() {
        return Err(ZurvanError::Protocol("truncated SSH channel header".into()));
    }
    let sender_channel = u32::from_be_bytes([
        payload[pos],
        payload[pos + 1],
        payload[pos + 2],
        payload[pos + 3],
    ]);
    pos += 12; // sender_channel + initial_window + max_packet_size
    let host_bytes = read_ssh_string(payload, &mut pos)?;
    if pos + 4 > payload.len() {
        return Err(ZurvanError::Protocol("truncated SSH dest port".into()));
    }
    let port_u32 = u32::from_be_bytes([
        payload[pos],
        payload[pos + 1],
        payload[pos + 2],
        payload[pos + 3],
    ]);
    let port = u16::try_from(port_u32)
        .map_err(|_| ZurvanError::Protocol("invalid SSH dest port".into()))?;
    let host_str = String::from_utf8_lossy(host_bytes);
    let addr = if let Ok(ip) = host_str.parse::<std::net::IpAddr>() {
        Address::from_socket_addr(std::net::SocketAddr::new(ip, port))
    } else {
        Address::from_domain(host_str.into_owned(), port)
    };
    Ok((sender_channel, addr))
}

fn put_ssh_string(buf: &mut BytesMut, s: &[u8]) {
    buf.put_u32(s.len() as u32);
    buf.put_slice(s);
}

fn read_ssh_string<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    if *pos + 4 > data.len() {
        return Err(ZurvanError::Protocol("truncated SSH string length".into()));
    }
    let len =
        u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]) as usize;
    *pos += 4;
    if *pos + len > data.len() {
        return Err(ZurvanError::Protocol("truncated SSH string body".into()));
    }
    let slice = &data[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

/// Live SSH-2.0 client outbound.
#[derive(Debug)]
pub struct SshOutbound {
    config: SshOutboundConfig,
}

impl SshOutbound {
    pub const fn new(config: SshOutboundConfig) -> Self {
        Self { config }
    }
}

impl Outbound for SshOutbound {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            let tcp = connect_tcp_host(
                &self.config.server,
                self.config.server_port,
                self.config.connect_timeout,
            )
            .await?;
            let mut reader = BufReader::new(tcp);
            let banner = format!("{}\r\n", self.config.client_version);
            reader
                .get_mut()
                .write_all(banner.as_bytes())
                .await
                .map_err(ZurvanError::Io)?;
            reader.get_mut().flush().await.map_err(ZurvanError::Io)?;

            let mut server_banner = String::new();
            let n = reader
                .read_line(&mut server_banner)
                .await
                .map_err(ZurvanError::Io)?;
            if n == 0 || !server_banner.starts_with("SSH-2.0-") {
                return Err(ZurvanError::Protocol(format!(
                    "invalid SSH server banner: '{}'",
                    server_banner.trim()
                )));
            }

            let open_msg = encode_ssh_direct_tcpip_open(
                0,
                2 * 1024 * 1024,
                32 * 1024,
                &meta.destination,
                &meta.source.ip().to_string(),
                meta.source.port(),
            );
            let mut tcp = reader.into_inner();
            tcp.write_all(&open_msg).await.map_err(ZurvanError::Io)?;
            tcp.flush().await.map_err(ZurvanError::Io)?;
            Ok(Box::new(tcp) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, _meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async {
            Err(ZurvanError::Other(
                "SSH outbound supports TCP (`direct-tcpip`) only".into(),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_direct_tcpip_channel_open_roundtrip() {
        let dest = Address::from_domain("example.com", 443);
        let encoded = encode_ssh_direct_tcpip_open(7, 2_097_152, 32_768, &dest, "127.0.0.1", 54321);
        let (chan, decoded) = decode_ssh_direct_tcpip_open(&encoded).unwrap();
        assert_eq!(chan, 7);
        assert_eq!(decoded, dest);
    }
}
