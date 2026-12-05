//! Zero-copy Mixed inbound multiplexing SOCKS5 and HTTP/1.1 on a single port.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use zurvan_common::{BoxFuture, BoxedStream, Inbound, Result, ZurvanError};
use zurvan_net::{TcpListenerFactory, TcpListenerOptions};

use crate::inbound::http::serve_http_stream;
use crate::inbound::socks5::serve_socks5_stream;
use crate::inbound::{AuthStore, PrefixedStream, SessionHandler};

/// Mixed inbound that peeks the first byte (`0x05` -> SOCKS5, ASCII verb -> HTTP/1.1)
/// with zero copying of the remaining stream.
pub struct MixedInbound {
    tag: String,
    listen: SocketAddr,
    auth: Arc<AuthStore>,
    handler: Arc<dyn SessionHandler>,
    listener_options: TcpListenerOptions,
}

impl std::fmt::Debug for MixedInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MixedInbound")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("auth_enabled", &!self.auth.is_empty())
            .finish_non_exhaustive()
    }
}

impl MixedInbound {
    /// Creates a new Mixed (SOCKS5 + HTTP) inbound listener.
    pub fn new(
        tag: impl Into<String>,
        listen: SocketAddr,
        auth: AuthStore,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen,
            auth: Arc::new(auth),
            handler,
            listener_options: TcpListenerOptions::default(),
        }
    }

    /// Overrides the TCP listener tuning options.
    #[must_use]
    pub fn with_listener_options(mut self, options: TcpListenerOptions) -> Self {
        self.listener_options = options;
        self
    }
}

impl Inbound for MixedInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener =
                TcpListenerFactory::new(self.listener_options.clone()).bind_tokio(self.listen)?;
            let local_ip = listener.local_addr()?.ip();

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    accept = listener.accept() => {
                        let (stream, peer) = accept?;
                        let _ = stream.set_nodelay(true);
                        let tag = self.tag.clone();
                        let auth = Arc::clone(&self.auth);
                        let handler = Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            let _ = serve_mixed_stream(
                                Box::new(stream),
                                peer,
                                local_ip,
                                &tag,
                                &auth,
                                &handler,
                                conn_cancel,
                            )
                            .await;
                        });
                    }
                }
            }
            Ok(())
        })
    }
}

/// Peeks the first byte of `stream` and dispatches transparently to SOCKS5 or HTTP/1.1.
pub async fn serve_mixed_stream(
    mut stream: BoxedStream,
    peer_addr: SocketAddr,
    local_ip: IpAddr,
    inbound_tag: &str,
    auth: &AuthStore,
    handler: &Arc<dyn SessionHandler>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut first = [0_u8; 1];
    let n = stream.read(&mut first).await?;
    if n == 0 {
        return Err(ZurvanError::Closed("EOF before mixed protocol detection"));
    }

    let prefixed: BoxedStream = Box::new(PrefixedStream::new(first.to_vec(), stream));
    if first[0] == 0x05 {
        serve_socks5_stream(
            prefixed,
            peer_addr,
            local_ip,
            inbound_tag,
            auth,
            handler,
            cancel,
        )
        .await
    } else if first[0].is_ascii_uppercase() {
        serve_http_stream(prefixed, peer_addr, inbound_tag, auth, handler, cancel).await
    } else {
        Err(ZurvanError::Protocol(format!(
            "unrecognized mixed inbound leading byte: {:#x}",
            first[0]
        )))
    }
}
