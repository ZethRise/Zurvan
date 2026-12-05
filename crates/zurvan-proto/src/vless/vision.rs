//! XTLS-Vision (`xtls-rprx-vision`) flow engine eliminating TLS-in-TLS detection and unlocking
//! Linux `splice(2)` direct-copy mode once inner TLS 1.3 ApplicationData (`0x17 0x03 0x03`) begins.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use rand::Rng as _;
use rand::RngCore as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zurvan_common::{ProxyStream, Result, ZurvanError};

/// Canonical XTLS-Vision flow identifier.
pub const FLOW_XTLS_RPRX_VISION: &str = "xtls-rprx-vision";

/// Vision padding command bytes (matching Xray-core specification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VisionCommand {
    /// Continue reading Vision-padded blocks.
    PaddingContinue = 0x00,
    /// Final padded block; subsequent traffic is normal unpadded stream.
    PaddingEnd = 0x01,
    /// Final padded block; switch immediately to direct raw-copy / kernel `splice(2)` mode!
    PaddingDirect = 0x02,
}

impl VisionCommand {
    fn from_byte(b: u8) -> io::Result<Self> {
        match b {
            0x00 => Ok(Self::PaddingContinue),
            0x01 => Ok(Self::PaddingEnd),
            0x02 => Ok(Self::PaddingDirect),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown Vision command byte: {other:#x}"),
            )),
        }
    }
}

/// Validates that `xtls-rprx-vision` is only paired with raw TCP + TLS/REALITY (rejecting XHTTP/WS/gRPC).
pub fn validate_vision_transport(
    flow: &str,
    transport_name: &str,
    tls_or_reality: bool,
) -> Result<()> {
    if flow != FLOW_XTLS_RPRX_VISION {
        return Ok(());
    }
    if !matches!(transport_name, "tcp" | "raw" | "") {
        return Err(ZurvanError::Protocol(format!(
            "xtls-rprx-vision requires raw TCP transport, cannot pair with '{transport_name}'"
        )));
    }
    if !tls_or_reality {
        return Err(ZurvanError::Protocol(
            "xtls-rprx-vision requires outer TLS or REALITY security".to_owned(),
        ));
    }
    Ok(())
}

/// Inspects an inner stream chunk to detect TLS 1.3 handshake vs encrypted `ApplicationData` (`0x17 0x03 0x03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InnerTlsState {
    Unknown,
    Handshake,
    ApplicationData,
}

/// Classifies the opening bytes of an inner payload for XTLS-Vision state transitions.
pub fn inspect_inner_tls(buf: &[u8]) -> InnerTlsState {
    if buf.len() >= 3 && buf[0] == 0x17 && buf[1] == 0x03 && buf[2] == 0x03 {
        InnerTlsState::ApplicationData
    } else if buf.len() >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 {
        InnerTlsState::Handshake
    } else {
        InnerTlsState::Unknown
    }
}

/// Bidirectional XTLS-Vision stream wrapper performing early-handshake padding/unpadding and
/// automatically transitioning to direct zero-overhead mode on inner TLS 1.3 ApplicationData.
#[derive(Debug)]
pub struct VisionStream<S> {
    inner: S,
    uuid: [u8; 16],
    // Write-side state
    tx_direct: bool,
    tx_uuid_sent: bool,
    tx_blocks_padded: u8,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    // Read-side state
    rx_direct: bool,
    rx_uuid_checked: bool,
    rx_header: [u8; 5],
    rx_header_pos: usize,
    rx_uuid_buf: [u8; 16],
    rx_uuid_pos: usize,
    rx_content_rem: usize,
    rx_padding_rem: usize,
    rx_pending_cmd: Option<VisionCommand>,
}

impl<S> VisionStream<S> {
    /// Wraps `inner` with the `xtls-rprx-vision` state machine bound to `uuid`.
    pub const fn new(inner: S, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            uuid,
            tx_direct: false,
            tx_uuid_sent: false,
            tx_blocks_padded: 0,
            tx_buf: Vec::new(),
            tx_pos: 0,
            rx_direct: false,
            rx_uuid_checked: false,
            rx_header: [0; 5],
            rx_header_pos: 0,
            rx_uuid_buf: [0; 16],
            rx_uuid_pos: 0,
            rx_content_rem: 0,
            rx_padding_rem: 0,
            rx_pending_cmd: None,
        }
    }

    /// Returns `true` once both read and write directions have transitioned to direct raw-copy mode.
    pub const fn is_direct_mode(&self) -> bool {
        self.tx_direct && self.rx_direct
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.rx_direct {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            // 1. Drain any remaining content bytes of the current padded block directly into `buf`.
            if this.rx_content_rem > 0 {
                let max_read = this.rx_content_rem.min(buf.remaining());
                let mut sub = buf.take(max_read);
                match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = sub.filled().len();
                        buf.advance(n);
                        this.rx_content_rem -= n;
                        return Poll::Ready(Ok(()));
                    }
                }
            }

            // 2. Discard trailing random padding bytes of the completed block.
            while this.rx_padding_rem > 0 {
                let mut discard = [0_u8; 512];
                let take = this.rx_padding_rem.min(discard.len());
                let mut rbuf = ReadBuf::new(&mut discard[..take]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF while skipping Vision padding",
                            )));
                        }
                        this.rx_padding_rem -= n;
                    }
                }
            }

            // 3. Apply transition command from the just-completed block.
            if let Some(cmd) = this.rx_pending_cmd.take()
                && matches!(
                    cmd,
                    VisionCommand::PaddingEnd | VisionCommand::PaddingDirect
                )
            {
                this.rx_direct = true;
                continue;
            }

            // 4. Read leading 16-byte UUID on the very first Vision block.
            if !this.rx_uuid_checked {
                while this.rx_uuid_pos < 16 {
                    let mut rbuf = ReadBuf::new(&mut this.rx_uuid_buf[this.rx_uuid_pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(())); // Clean EOF before any Vision block
                            }
                            this.rx_uuid_pos += n;
                        }
                    }
                }
                if this.rx_uuid_buf != this.uuid {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Vision leading UUID mismatch",
                    )));
                }
                this.rx_uuid_checked = true;
            }

            // 5. Read 5-byte block header: [cmd(1)][content_len(2)][padding_len(2)]
            while this.rx_header_pos < 5 {
                let mut rbuf = ReadBuf::new(&mut this.rx_header[this.rx_header_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        this.rx_header_pos += n;
                    }
                }
            }

            let cmd = VisionCommand::from_byte(this.rx_header[0])?;
            let content_len =
                usize::from(u16::from_be_bytes([this.rx_header[1], this.rx_header[2]]));
            let padding_len =
                usize::from(u16::from_be_bytes([this.rx_header[3], this.rx_header[4]]));
            this.rx_header_pos = 0;
            this.rx_content_rem = content_len;
            this.rx_padding_rem = padding_len;
            this.rx_pending_cmd = Some(cmd);
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        // Drain any buffered Vision-padded block first.
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on Vision stream",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;

        if this.tx_direct {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(u16::MAX as usize);
        let tls_state = inspect_inner_tls(&buf[..chunk_len]);
        this.tx_blocks_padded = this.tx_blocks_padded.saturating_add(1);

        let cmd = match tls_state {
            InnerTlsState::ApplicationData => {
                this.tx_direct = true;
                VisionCommand::PaddingDirect
            }
            InnerTlsState::Handshake if this.tx_blocks_padded < 6 => VisionCommand::PaddingContinue,
            _ => {
                this.tx_direct = true;
                VisionCommand::PaddingEnd
            }
        };

        let pad_len: u16 = if chunk_len < 900 {
            rand::thread_rng().gen_range(128..=512)
        } else {
            rand::thread_rng().gen_range(16..=128)
        };

        let extra_uuid = if this.tx_uuid_sent { 0 } else { 16 };
        this.tx_buf
            .reserve(extra_uuid + 5 + chunk_len + usize::from(pad_len));
        if !this.tx_uuid_sent {
            this.tx_buf.extend_from_slice(&this.uuid);
            this.tx_uuid_sent = true;
        }
        this.tx_buf.push(cmd as u8);
        this.tx_buf
            .extend_from_slice(&(chunk_len as u16).to_be_bytes());
        this.tx_buf.extend_from_slice(&pad_len.to_be_bytes());
        this.tx_buf.extend_from_slice(&buf[..chunk_len]);
        let pad_start = this.tx_buf.len();
        this.tx_buf.resize(pad_start + usize::from(pad_len), 0);
        rand::thread_rng().fill_bytes(&mut this.tx_buf[pad_start..]);

        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on Vision stream",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        if this.tx_pos == this.tx_buf.len() {
            this.tx_buf.clear();
            this.tx_pos = 0;
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero during Vision flush",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: ProxyStream> ProxyStream for VisionStream<S> {
    #[cfg(unix)]
    fn splice_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
        // Unlock kernel `splice(2)` once both directions are in direct raw-copy mode and drained!
        if self.is_direct_mode() && self.tx_pos == self.tx_buf.len() {
            self.inner.splice_raw_fd()
        } else {
            None
        }
    }
}
