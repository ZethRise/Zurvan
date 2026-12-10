use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zurvan_common::{Result, ZurvanError};

pub const DERP_FRAME_SERVER_KEY: u8 = 0x01;
pub const DERP_FRAME_CLIENT_INFO: u8 = 0x02;
pub const DERP_FRAME_SERVER_INFO: u8 = 0x03;
pub const DERP_FRAME_SEND_PACKET: u8 = 0x04;
pub const DERP_FRAME_RECV_PACKET: u8 = 0x05;
pub const DERP_FRAME_KEEP_ALIVE: u8 = 0x06;
pub const DERP_FRAME_NOTE_PREFERRED: u8 = 0x07;
pub const DERP_FRAME_PEER_GONE: u8 = 0x08;
pub const DERP_FRAME_PEER_PRESENT: u8 = 0x09;
pub const DERP_FRAME_PING: u8 = 0x12;
pub const DERP_FRAME_PONG: u8 = 0x13;

pub const DERP_MAGIC: [u8; 8] = *b"DERP\x81\x9f\x94\x91";

const MAX_DERP_FRAME_LEN: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerpFrame {
    ServerKey([u8; 32]),
    ClientInfo { node_key: [u8; 32], payload: Vec<u8> },
    ServerInfo(Vec<u8>),
    SendPacket { dst_key: [u8; 32], payload: Vec<u8> },
    RecvPacket { src_key: [u8; 32], payload: Vec<u8> },
    KeepAlive,
    NotePreferred(bool),
    PeerGone([u8; 32]),
    PeerPresent([u8; 32]),
    Ping([u8; 8]),
    Pong([u8; 8]),
}

pub fn encode_derp_frame(frame: &DerpFrame) -> Result<Vec<u8>> {
    let (kind, body): (u8, Vec<u8>) = match frame {
        DerpFrame::ServerKey(k) => {
            let mut b = Vec::with_capacity(40);
            b.extend_from_slice(&DERP_MAGIC);
            b.extend_from_slice(k);
            (DERP_FRAME_SERVER_KEY, b)
        }
        DerpFrame::ClientInfo { node_key, payload } => {
            let mut b = Vec::with_capacity(32 + payload.len());
            b.extend_from_slice(node_key);
            b.extend_from_slice(payload);
            (DERP_FRAME_CLIENT_INFO, b)
        }
        DerpFrame::ServerInfo(info) => (DERP_FRAME_SERVER_INFO, info.clone()),
        DerpFrame::SendPacket { dst_key, payload } => {
            let mut b = Vec::with_capacity(32 + payload.len());
            b.extend_from_slice(dst_key);
            b.extend_from_slice(payload);
            (DERP_FRAME_SEND_PACKET, b)
        }
        DerpFrame::RecvPacket { src_key, payload } => {
            let mut b = Vec::with_capacity(32 + payload.len());
            b.extend_from_slice(src_key);
            b.extend_from_slice(payload);
            (DERP_FRAME_RECV_PACKET, b)
        }
        DerpFrame::KeepAlive => (DERP_FRAME_KEEP_ALIVE, Vec::new()),
        DerpFrame::NotePreferred(pref) => (DERP_FRAME_NOTE_PREFERRED, vec![u8::from(*pref)]),
        DerpFrame::PeerGone(k) => (DERP_FRAME_PEER_GONE, k.to_vec()),
        DerpFrame::PeerPresent(k) => (DERP_FRAME_PEER_PRESENT, k.to_vec()),
        DerpFrame::Ping(data) => (DERP_FRAME_PING, data.to_vec()),
        DerpFrame::Pong(data) => (DERP_FRAME_PONG, data.to_vec()),
    };
    let len = u32::try_from(body.len())
        .map_err(|_| ZurvanError::Protocol("DERP frame body too large".into()))?;
    let mut out = BytesMut::with_capacity(5 + body.len());
    out.put_u8(kind);
    out.put_u32(len);
    out.put_slice(&body);
    Ok(out.to_vec())
}

pub fn decode_derp_frame(kind: u8, body: &[u8]) -> Result<DerpFrame> {
    match kind {
        DERP_FRAME_SERVER_KEY => {
            if body.len() < 40 || body[..8] != DERP_MAGIC {
                return Err(ZurvanError::Protocol("invalid DERP ServerKey frame".into()));
            }
            let mut key = [0_u8; 32];
            key.copy_from_slice(&body[8..40]);
            Ok(DerpFrame::ServerKey(key))
        }
        DERP_FRAME_CLIENT_INFO => {
            if body.len() < 32 {
                return Err(ZurvanError::Protocol("truncated DERP ClientInfo".into()));
            }
            let mut node_key = [0_u8; 32];
            node_key.copy_from_slice(&body[..32]);
            Ok(DerpFrame::ClientInfo {
                node_key,
                payload: body[32..].to_vec(),
            })
        }
        DERP_FRAME_SERVER_INFO => Ok(DerpFrame::ServerInfo(body.to_vec())),
        DERP_FRAME_SEND_PACKET => {
            if body.len() < 32 {
                return Err(ZurvanError::Protocol("truncated DERP SendPacket".into()));
            }
            let mut dst_key = [0_u8; 32];
            dst_key.copy_from_slice(&body[..32]);
            Ok(DerpFrame::SendPacket {
                dst_key,
                payload: body[32..].to_vec(),
            })
        }
        DERP_FRAME_RECV_PACKET => {
            if body.len() < 32 {
                return Err(ZurvanError::Protocol("truncated DERP RecvPacket".into()));
            }
            let mut src_key = [0_u8; 32];
            src_key.copy_from_slice(&body[..32]);
            Ok(DerpFrame::RecvPacket {
                src_key,
                payload: body[32..].to_vec(),
            })
        }
        DERP_FRAME_KEEP_ALIVE => Ok(DerpFrame::KeepAlive),
        DERP_FRAME_NOTE_PREFERRED => Ok(DerpFrame::NotePreferred(
            body.first().copied().unwrap_or(0) != 0,
        )),
        DERP_FRAME_PEER_GONE => {
            if body.len() < 32 {
                return Err(ZurvanError::Protocol("truncated DERP PeerGone".into()));
            }
            let mut key = [0_u8; 32];
            key.copy_from_slice(&body[..32]);
            Ok(DerpFrame::PeerGone(key))
        }
        DERP_FRAME_PEER_PRESENT => {
            if body.len() < 32 {
                return Err(ZurvanError::Protocol("truncated DERP PeerPresent".into()));
            }
            let mut key = [0_u8; 32];
            key.copy_from_slice(&body[..32]);
            Ok(DerpFrame::PeerPresent(key))
        }
        DERP_FRAME_PING => {
            if body.len() < 8 {
                return Err(ZurvanError::Protocol("truncated DERP Ping".into()));
            }
            let mut data = [0_u8; 8];
            data.copy_from_slice(&body[..8]);
            Ok(DerpFrame::Ping(data))
        }
        DERP_FRAME_PONG => {
            if body.len() < 8 {
                return Err(ZurvanError::Protocol("truncated DERP Pong".into()));
            }
            let mut data = [0_u8; 8];
            data.copy_from_slice(&body[..8]);
            Ok(DerpFrame::Pong(data))
        }
        other => Err(ZurvanError::Protocol(format!(
            "unknown DERP frame type: {other:#x}"
        ))),
    }
}

pub async fn write_derp_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &DerpFrame) -> Result<()> {
    let encoded = encode_derp_frame(frame)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_derp_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<DerpFrame> {
    let mut hdr = [0_u8; 5];
    reader.read_exact(&mut hdr).await?;
    let kind = hdr[0];
    let len = usize::try_from(u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]))
        .map_err(|_| ZurvanError::Protocol("DERP frame length overflow".into()))?;
    if len > MAX_DERP_FRAME_LEN {
        return Err(ZurvanError::LimitExceeded(format!(
            "DERP frame length {len} exceeds limit"
        )));
    }
    let mut body = vec![0_u8; len];
    if len > 0 {
        reader.read_exact(&mut body).await?;
    }
    decode_derp_frame(kind, &body)
}

pub fn build_derp_upgrade_request(host: &str) -> String {
    format!(
        "GET /derp HTTP/1.1\r\nHost: {host}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n"
    )
}
