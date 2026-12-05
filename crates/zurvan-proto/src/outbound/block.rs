use std::time::Duration;

use socket2::SockRef;
use tokio::net::TcpStream;
use zurvan_common::{
    BoxFuture, BoxedPacketConn, BoxedStream, Outbound, Result, SessionMeta, ZurvanError,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlockMode {
    #[default]
    Silent,

    Rst,

    Nxdomain,
}

#[derive(Debug, Clone)]
pub struct BlockOutbound {
    tag: String,
    mode: BlockMode,
}

impl BlockOutbound {
    pub fn new(tag: impl Into<String>, mode: BlockMode) -> Self {
        Self {
            tag: tag.into(),
            mode,
        }
    }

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

pub fn reject_tcp_with_rst(stream: TcpStream) -> Result<()> {
    let sock_ref = SockRef::from(&stream);
    sock_ref.set_linger(Some(Duration::ZERO))?;
    drop(stream);
    Ok(())
}

pub fn build_nxdomain_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut resp = query.to_vec();

    resp[2] = (resp[2] & 0x79) | 0x80;

    resp[3] = 0x83;

    resp[6..12].fill(0);
    Some(resp)
}
