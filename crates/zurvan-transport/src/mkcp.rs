use bytes::{BufMut, BytesMut};
use zurvan_common::{Result, ZurvanError};

pub const MKCP_CMD_PUSH: u8 = 81;
pub const MKCP_CMD_ACK: u8 = 82;
pub const MKCP_CMD_WASK: u8 = 83;
pub const MKCP_CMD_WINS: u8 = 84;
pub const MKCP_HEADER_LEN: usize = 24;

#[derive(Debug, Clone)]
pub struct MkcpConfig {
    pub mtu: u16,
    pub tti_ms: u16,
    pub uplink_capacity_mbps: u32,
    pub downlink_capacity_mbps: u32,
    pub congestion: bool,
    pub read_buffer_mb: u32,
    pub write_buffer_mb: u32,
    pub seed: Option<String>,
}

impl Default for MkcpConfig {
    fn default() -> Self {
        Self {
            mtu: 1350,
            tti_ms: 50,
            uplink_capacity_mbps: 5,
            downlink_capacity_mbps: 20,
            congestion: false,
            read_buffer_mb: 2,
            write_buffer_mb: 2,
            seed: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MkcpSegment {
    pub conv: u32,
    pub cmd: u8,
    pub frg: u8,
    pub wnd: u16,
    pub ts: u32,
    pub sn: u32,
    pub una: u32,
    pub payload: Vec<u8>,
}

pub fn encode_mkcp_segment(seg: &MkcpSegment) -> Result<Vec<u8>> {
    let len = u32::try_from(seg.payload.len())
        .map_err(|_| ZurvanError::Protocol("mKCP payload exceeds u32".into()))?;
    let mut out = BytesMut::with_capacity(MKCP_HEADER_LEN + seg.payload.len());
    out.put_u32_le(seg.conv);
    out.put_u8(seg.cmd);
    out.put_u8(seg.frg);
    out.put_u16_le(seg.wnd);
    out.put_u32_le(seg.ts);
    out.put_u32_le(seg.sn);
    out.put_u32_le(seg.una);
    out.put_u32_le(len);
    out.put_slice(&seg.payload);
    Ok(out.to_vec())
}

pub fn decode_mkcp_segment(buf: &[u8]) -> Result<(MkcpSegment, usize)> {
    if buf.len() < MKCP_HEADER_LEN {
        return Err(ZurvanError::Protocol("mKCP segment truncated".into()));
    }
    let conv = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let cmd = buf[4];
    let frg = buf[5];
    let wnd = u16::from_le_bytes([buf[6], buf[7]]);
    let ts = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let sn = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let una = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    let len = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]) as usize;
    if buf.len() < MKCP_HEADER_LEN + len {
        return Err(ZurvanError::Protocol("mKCP payload truncated".into()));
    }
    Ok((
        MkcpSegment {
            conv,
            cmd,
            frg,
            wnd,
            ts,
            sn,
            una,
            payload: buf[MKCP_HEADER_LEN..MKCP_HEADER_LEN + len].to_vec(),
        },
        MKCP_HEADER_LEN + len,
    ))
}
