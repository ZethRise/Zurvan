//! Block / reject outbound supporting silent drop, TCP RST, and DNS NXDOMAIN responses.

use std::time::Duration;

use socket2::SockRef;
use tokio::net::TcpStream;
use zurvan_common::{
    BoxFuture, BoxedPacketConn, BoxedStream, Outbound, Result, SessionMeta, ZurvanError,
};

/// Rejection behavior for [`BlockOutbound`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlockMode {
    /// Silently drop / close the session without sending an active reset.
    #[default]
    Silent,
    /// Actively reject TCP connections with `RST` (`SO_LINGER(0)`).
    Rst,
    /// Respond to blocked DNS queries with `NXDOMAIN`.
    Nxdomain,
}

/// Outbound that rejects matched traffic according to its configured [`BlockMode`].
#[derive(Debug, Clone)]
pub struct BlockOutbound {
    tag: String,
    mode: BlockMode,
}

impl BlockOutbound {
    /// Creates a new [`BlockOutbound`].
    pub fn new(tag: impl Into<String>, mode: BlockMode) -> Self {
        Self {
            tag: tag.into(),
            mode,
        }
    }

    /// Returns the configured [`BlockMode`].
    pub const fn mode(&self) -> BlockMode {
        self.mode
    }
}

impl Outbound for BlockOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn dial_tcp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            Err(ZurvanError::Protocol(format!(
                "blocked TCP session {} to {} (mode: {:?})",
                meta.id, meta.destination, self.mode
            )))
        })
    }

    fn dial_udp<'a>(&'a self, meta: &'a SessionMeta) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async move {
            Err(ZurvanError::Protocol(format!(
                "blocked UDP session {} to {} (mode: {:?})",
                meta.id, meta.destination, self.mode
            )))
        })
    }
}

/// Configures `SO_LINGER(0)` on `stream` and drops it so the OS emits an immediate TCP `RST`.
pub fn reject_tcp_with_rst(stream: TcpStream) -> Result<()> {
    let sock_ref = SockRef::from(&stream);
    sock_ref.set_linger(Some(Duration::ZERO))?;
    drop(stream);
    Ok(())
}

/// Builds a minimal RFC 1035 DNS `NXDOMAIN` (RCODE = 3) response packet from a raw DNS query.
///
/// Returns `None` if `query` is shorter than a 12-byte DNS header.
pub fn build_nxdomain_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut resp = query.to_vec();
    // Byte 2: set QR=1 (response), preserve OPCODE & RD.
    resp[2] = (resp[2] & 0x79) | 0x80;
    // Byte 3: set RA=1 and RCODE=3 (NXDOMAIN).
    resp[3] = 0x83;
    // Zero ANCOUNT, NSCOUNT, ARCOUNT (bytes 6..12), keeping QDCOUNT (bytes 4..6).
    resp[6..12].fill(0);
    Some(resp)
}
