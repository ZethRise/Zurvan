//! Live VLESS v0 server inbound supporting raw TCP, TLS 1.3, REALITY (with transparent probe
//! fallback), and `xtls-rprx-vision`.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use tracing::debug;
use zurvan_common::{BoxFuture, BoxedStream, Inbound, Network, Result, SessionMeta, ZurvanError};
use zurvan_net::{TcpListenerFactory, TcpListenerOptions};
use zurvan_tls::{RealityAcceptOutcome, RealityServer, TlsServer};

use crate::inbound::SessionHandler;
use crate::vless::codec::{
    VlessCommand, VlessResponse, VlessUserTable, read_vless_request, write_vless_response,
};
use crate::vless::vision::{FLOW_XTLS_RPRX_VISION, VisionStream};

/// Server-side transport security for [`VlessInbound`].
pub enum VlessServerSecurity {
    None,
    Tls(Arc<TlsServer>),
    Reality(Arc<RealityServer>),
}

impl std::fmt::Debug for VlessServerSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Tls(_) => f.write_str("Tls"),
            Self::Reality(_) => f.write_str("Reality"),
        }
    }
}

/// Live VLESS v0 server inbound listener.
pub struct VlessInbound {
    tag: String,
    listen: SocketAddr,
    users: Arc<VlessUserTable>,
    security: Arc<VlessServerSecurity>,
    handler: Arc<dyn SessionHandler>,
    listener_options: TcpListenerOptions,
}

impl std::fmt::Debug for VlessInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessInbound")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("security", &self.security)
            .finish_non_exhaustive()
    }
}

impl VlessInbound {
    /// Create a new VLESS server inbound listener.
    pub fn new(
        tag: impl Into<String>,
        listen: SocketAddr,
        users: VlessUserTable,
        security: VlessServerSecurity,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen,
            users: Arc::new(users),
            security: Arc::new(security),
            handler,
            listener_options: TcpListenerOptions::default(),
        }
    }
}

impl Inbound for VlessInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let listener =
                TcpListenerFactory::new(self.listener_options.clone()).bind_tokio(self.listen)?;

            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    res = listener.accept() => {
                        let (tcp, peer) = res?;
                        let _ = tcp.set_nodelay(true);
                        let tag = self.tag.clone();
                        let users = Arc::clone(&self.users);
                        let security = Arc::clone(&self.security);
                        let handler = Arc::clone(&self.handler);
                        let conn_cancel = cancel.child_token();

                        tokio::spawn(async move {
                            if let Err(err) = serve_vless_connection(
                                tag,
                                peer,
                                tcp,
                                users,
                                security,
                                handler,
                                conn_cancel,
                            )
                            .await
                            {
                                debug!(peer = %peer, error = %err, "VLESS inbound session ended");
                            }
                        });
                    }
                }
            }
            Ok(())
        })
    }
}

async fn serve_vless_connection(
    tag: String,
    peer: SocketAddr,
    tcp: tokio::net::TcpStream,
    users: Arc<VlessUserTable>,
    security: Arc<VlessServerSecurity>,
    handler: Arc<dyn SessionHandler>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut stream: BoxedStream = match security.as_ref() {
        VlessServerSecurity::None => Box::new(tcp),
        VlessServerSecurity::Tls(tls) => Box::new(tls.accept(tcp).await?),
        VlessServerSecurity::Reality(reality) => {
            match reality
                .handle_connection(Box::new(tcp), cancel.clone())
                .await?
            {
                RealityAcceptOutcome::Authorized(s) => s,
                RealityAcceptOutcome::FallbackCompleted { .. } => return Ok(()),
            }
        }
    };

    let req = read_vless_request(&mut stream).await?;
    let user_entry = users
        .get(&req.uuid)
        .ok_or_else(|| ZurvanError::Protocol("unauthorized VLESS UUID".to_owned()))?;
    let user_id = Arc::clone(&user_entry.name);
    if req.command != VlessCommand::Tcp {
        return Err(ZurvanError::Protocol(format!(
            "VLESS inbound command {:?} not yet enabled",
            req.command
        )));
    }
    let dest = req.destination.ok_or_else(|| {
        ZurvanError::InvalidAddress("VLESS request missing destination".to_owned())
    })?;

    write_vless_response(&mut stream, &VlessResponse::default()).await?;

    let final_stream: BoxedStream = if req.addons.flow == FLOW_XTLS_RPRX_VISION {
        Box::new(VisionStream::new(stream, req.uuid))
    } else {
        stream
    };

    let meta = SessionMeta::new(Network::Tcp, peer, dest, tag).with_user(user_id);
    handler.handle_tcp(meta, final_stream, cancel).await
}
