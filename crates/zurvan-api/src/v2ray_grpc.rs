use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use zurvan_common::{Result, ZurvanError};

use crate::management::{ControlPlane, DynamicUser};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V2RayServiceKind {
    StatsService,
    HandlerService,
    LoggerService,
    RoutingService,
}

impl V2RayServiceKind {
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim() {
            "StatsService" => Some(Self::StatsService),
            "HandlerService" => Some(Self::HandlerService),
            "LoggerService" => Some(Self::LoggerService),
            "RoutingService" => Some(Self::RoutingService),
            _ => None,
        }
    }
}

pub fn encode_grpc_frame(payload: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(payload.len())
        .map_err(|_| ZurvanError::Protocol("gRPC frame payload overflow".into()))?;
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn decode_grpc_frame(frame: &[u8]) -> Result<(&[u8], usize)> {
    if frame.len() < 5 {
        return Err(ZurvanError::Protocol("gRPC frame header truncated".into()));
    }
    let len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    if frame.len() < 5 + len {
        return Err(ZurvanError::Protocol("gRPC frame body truncated".into()));
    }
    Ok((&frame[5..5 + len], 5 + len))
}

fn put_pb_varint(out: &mut BytesMut, mut v: u64) {
    while v >= 0x80 {
        out.put_u8(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.put_u8(v as u8);
}

fn read_pb_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0_u64;
    let mut shift = 0_u32;
    while *pos < buf.len() && shift < 64 {
        let b = buf[*pos];
        *pos += 1;
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn put_pb_string(out: &mut BytesMut, field: u32, s: &str) {
    if s.is_empty() {
        return;
    }
    put_pb_varint(out, u64::from((field << 3) | 2));
    put_pb_varint(out, s.len() as u64);
    out.put_slice(s.as_bytes());
}

fn put_pb_bytes(out: &mut BytesMut, field: u32, data: &[u8]) {
    put_pb_varint(out, u64::from((field << 3) | 2));
    put_pb_varint(out, data.len() as u64);
    out.put_slice(data);
}

fn put_pb_int64(out: &mut BytesMut, field: u32, v: i64) {
    if v == 0 {
        return;
    }
    put_pb_varint(out, u64::from(field << 3));
    put_pb_varint(out, v.cast_unsigned());
}

fn encode_pb_stat(name: &str, value: i64) -> Vec<u8> {
    let mut out = BytesMut::new();
    put_pb_string(&mut out, 1, name);
    put_pb_int64(&mut out, 2, value);
    out.to_vec()
}

fn parse_pb_query_stats(req: &[u8]) -> (String, bool) {
    let mut pos = 0;
    let mut pattern = String::new();
    let mut reset = false;
    while pos < req.len() {
        let Some(tag) = read_pb_varint(req, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (1, 2) => {
                if let Some(len) = read_pb_varint(req, &mut pos) {
                    let len = len as usize;
                    if pos + len <= req.len() {
                        pattern = String::from_utf8_lossy(&req[pos..pos + len]).into_owned();
                        pos += len;
                    } else {
                        break;
                    }
                }
            }
            (2, 0) => {
                if let Some(v) = read_pb_varint(req, &mut pos) {
                    reset = v != 0;
                }
            }
            (_, 0) => {
                let _ = read_pb_varint(req, &mut pos);
            }
            (_, 2) => {
                if let Some(len) = read_pb_varint(req, &mut pos) {
                    pos = pos.saturating_add(len as usize);
                }
            }
            _ => break,
        }
    }
    (pattern, reset)
}

fn parse_pb_alter_inbound(req: &[u8]) -> (String, String, String, bool) {
    let mut pos = 0;
    let mut tag_name = "default".to_owned();
    let mut email = String::new();
    let mut cred = String::new();
    let mut is_remove = false;
    while pos < req.len() {
        let Some(tag) = read_pb_varint(req, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (1, 2) => {
                if let Some(len) = read_pb_varint(req, &mut pos) {
                    let len = len as usize;
                    if pos + len <= req.len() {
                        tag_name = String::from_utf8_lossy(&req[pos..pos + len]).into_owned();
                        pos += len;
                    }
                }
            }
            (2, 2) => {
                if let Some(len) = read_pb_varint(req, &mut pos) {
                    let len = len as usize;
                    if pos + len <= req.len() {
                        let sub = &req[pos..pos + len];
                        let s = String::from_utf8_lossy(sub);
                        if s.contains("RemoveUserOperation") {
                            is_remove = true;
                        }
                        let mut sp = 0;
                        while sp < sub.len() {
                            let Some(st) = read_pb_varint(sub, &mut sp) else {
                                break;
                            };
                            if (st & 0x7) == 2 {
                                if let Some(slen) = read_pb_varint(sub, &mut sp) {
                                    let slen = slen as usize;
                                    if sp + slen <= sub.len() {
                                        let piece = &sub[sp..sp + slen];
                                        if let Ok(txt) = std::str::from_utf8(piece)
                                            && !txt.contains("Operation")
                                            && !txt.is_empty()
                                        {
                                            if email.is_empty() {
                                                txt.clone_into(&mut email);
                                            } else if cred.is_empty() {
                                                txt.clone_into(&mut cred);
                                            }
                                        }
                                        sp += slen;
                                    } else {
                                        break;
                                    }
                                }
                            } else if st.trailing_zeros() >= 3 {
                                let _ = read_pb_varint(sub, &mut sp);
                            } else {
                                break;
                            }
                        }
                        pos += len;
                    }
                }
            }
            (_, 0) => {
                let _ = read_pb_varint(req, &mut pos);
            }
            (_, 2) => {
                if let Some(len) = read_pb_varint(req, &mut pos) {
                    pos = pos.saturating_add(len as usize);
                }
            }
            _ => break,
        }
    }
    if email.is_empty() {
        "user".clone_into(&mut email);
    }
    (tag_name, email, cred, is_remove)
}

#[derive(Debug)]
pub struct V2RayApiDispatcher {
    control_plane: Arc<ControlPlane>,
    services: Vec<V2RayServiceKind>,
}

impl V2RayApiDispatcher {
    pub const fn new(control_plane: Arc<ControlPlane>, services: Vec<V2RayServiceKind>) -> Self {
        Self {
            control_plane,
            services,
        }
    }

    pub fn has_service(&self, svc: &V2RayServiceKind) -> bool {
        self.services.contains(svc)
    }

    #[allow(clippy::too_many_lines)]
    pub fn handle_rpc(&self, path: &str, req_body: &[u8]) -> Result<Vec<u8>> {
        let is_json = req_body.first().is_some_and(|b| *b == b'{');
        match path {
            "/xray.app.stats.command.StatsService/QueryStats"
            | "/v2ray.core.app.stats.command.StatsService/QueryStats" => {
                if !self.has_service(&V2RayServiceKind::StatsService) {
                    return Err(ZurvanError::Protocol("StatsService not enabled".into()));
                }
                if is_json {
                    let reset = serde_json::from_slice::<serde_json::Value>(req_body)
                        .ok()
                        .and_then(|v| v.get("reset").and_then(serde_json::Value::as_bool))
                        .unwrap_or(false);
                    let stats = self.control_plane.query_user_stats(reset);
                    serde_json::to_vec(&serde_json::json!({ "stat": stats }))
                        .map_err(|e| ZurvanError::Protocol(format!("StatsService encode: {e}")))
                } else {
                    let (pattern, reset) = parse_pb_query_stats(req_body);
                    let stats = self.control_plane.query_user_stats(reset);
                    let mut out = BytesMut::new();
                    for s in stats {
                        let up_name = format!("user>>>{}>>>traffic>>>uplink", s.name);
                        let down_name = format!("user>>>{}>>>traffic>>>downlink", s.name);
                        if pattern.is_empty() || up_name.contains(&pattern) {
                            let enc = encode_pb_stat(&up_name, s.bytes_up.cast_signed());
                            put_pb_bytes(&mut out, 1, &enc);
                        }
                        if pattern.is_empty() || down_name.contains(&pattern) {
                            let enc = encode_pb_stat(&down_name, s.bytes_down.cast_signed());
                            put_pb_bytes(&mut out, 1, &enc);
                        }
                    }
                    Ok(out.to_vec())
                }
            }
            "/xray.app.stats.command.StatsService/GetStats"
            | "/v2ray.core.app.stats.command.StatsService/GetStats" => {
                if !self.has_service(&V2RayServiceKind::StatsService) {
                    return Err(ZurvanError::Protocol("StatsService not enabled".into()));
                }
                let (name, reset) = parse_pb_query_stats(req_body);
                let stats = self.control_plane.query_user_stats(reset);
                let val = stats
                    .iter()
                    .find(|s| name.contains(&s.name))
                    .map_or(0_i64, |s| {
                        if name.contains("downlink") {
                            s.bytes_down.cast_signed()
                        } else {
                            s.bytes_up.cast_signed()
                        }
                    });
                let mut out = BytesMut::new();
                let enc = encode_pb_stat(&name, val);
                put_pb_bytes(&mut out, 1, &enc);
                Ok(out.to_vec())
            }
            "/xray.app.stats.command.StatsService/GetSysStats"
            | "/v2ray.core.app.stats.command.StatsService/GetSysStats" => {
                if !self.has_service(&V2RayServiceKind::StatsService) {
                    return Err(ZurvanError::Protocol("StatsService not enabled".into()));
                }
                let snap = self.control_plane.health();
                let mut out = BytesMut::new();
                put_pb_int64(
                    &mut out,
                    1,
                    i64::try_from(snap.active_connections).unwrap_or(i64::MAX),
                );
                Ok(out.to_vec())
            }
            "/xray.app.proxyman.command.HandlerService/AlterInbound"
            | "/v2ray.core.app.proxyman.command.HandlerService/AlterInbound" => {
                if !self.has_service(&V2RayServiceKind::HandlerService) {
                    return Err(ZurvanError::Protocol("HandlerService not enabled".into()));
                }
                if is_json {
                    let v: serde_json::Value = serde_json::from_slice(req_body)
                        .map_err(|e| ZurvanError::Protocol(format!("HandlerService decode: {e}")))?;
                    let id = v
                        .get("email")
                        .or_else(|| v.get("id"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("user")
                        .to_owned();
                    let inbound_tag = v
                        .get("tag")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("default")
                        .to_owned();
                    let cred = v
                        .get("uuid")
                        .or_else(|| v.get("password"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    self.control_plane.add_user(DynamicUser {
                        id,
                        inbound_tag,
                        credential: cred,
                    });
                    Ok(b"{}".to_vec())
                } else {
                    let (inbound_tag, id, credential, is_remove) = parse_pb_alter_inbound(req_body);
                    if is_remove {
                        let _ = self.control_plane.remove_user(&id);
                    } else {
                        self.control_plane.add_user(DynamicUser {
                            id,
                            inbound_tag,
                            credential,
                        });
                    }
                    Ok(Vec::new())
                }
            }
            "/xray.app.router.command.RoutingService/GetBalancerInfo"
            | "/v2ray.core.app.router.command.RoutingService/GetBalancerInfo" => {
                if !self.has_service(&V2RayServiceKind::RoutingService) {
                    return Err(ZurvanError::Protocol("RoutingService not enabled".into()));
                }
                if is_json {
                    Ok(b"{\"balancer\":{\"principleTarget\":{\"tag\":[]}}}".to_vec())
                } else {
                    Ok(Vec::new())
                }
            }
            "/xray.app.log.command.LoggerService/RestartLogger"
            | "/v2ray.core.app.log.command.LoggerService/RestartLogger" => {
                if !self.has_service(&V2RayServiceKind::LoggerService) {
                    return Err(ZurvanError::Protocol("LoggerService not enabled".into()));
                }
                if is_json {
                    Ok(b"{}".to_vec())
                } else {
                    Ok(Vec::new())
                }
            }
            other => Err(ZurvanError::Protocol(format!("unknown V2Ray RPC: {other}"))),
        }
    }
}

#[derive(Debug)]
pub struct V2RayGrpcServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    dispatcher: Arc<V2RayApiDispatcher>,
}

impl V2RayGrpcServer {
    pub async fn bind(addr: SocketAddr, dispatcher: Arc<V2RayApiDispatcher>) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            dispatcher,
        })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn serve(self, cancel: CancellationToken) {
        info!(addr = %self.local_addr, "V2Ray gRPC API listening");
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = self.listener.accept() => {
                    let Ok((stream, _)) = res else { break; };
                    let disp = Arc::clone(&self.dispatcher);
                    tokio::spawn(async move {
                        let Ok(mut conn) = h2::server::handshake(stream).await else { return; };
                        while let Some(Ok((req, mut respond))) = conn.accept().await {
                            let path = req.uri().path().to_owned();
                            let mut body = req.into_body();
                            let mut raw = BytesMut::new();
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                raw.extend_from_slice(&chunk);
                            }
                            let payload = match decode_grpc_frame(&raw) {
                                Ok((p, _)) => p,
                                Err(_) => &raw[..],
                            };
                            let (grpc_status, frame_bytes) = match disp.handle_rpc(&path, payload) {
                                Ok(resp) => match encode_grpc_frame(&resp) {
                                    Ok(f) => ("0", f),
                                    Err(_) => ("13", Vec::new()),
                                },
                                Err(_) => ("12", Vec::new()),
                            };
                            let resp = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap_or_default();
                            if let Ok(mut send) = respond.send_response(resp, false) {
                                if !frame_bytes.is_empty() {
                                    let _ = send.send_data(Bytes::from(frame_bytes), false);
                                }
                                let mut trailers = http::HeaderMap::new();
                                if let Ok(val) = http::HeaderValue::from_str(grpc_status) {
                                    trailers.insert("grpc-status", val);
                                }
                                let _ = send.send_trailers(trailers);
                            }
                        }
                    });
                }
            }
        }
    }
}

#[derive(Debug)]
pub struct SsmApiHandler {
    control_plane: Arc<ControlPlane>,
}

impl SsmApiHandler {
    pub const fn new(control_plane: Arc<ControlPlane>) -> Self {
        Self { control_plane }
    }

    pub fn handle_request(&self, method: &str, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
        match (method, path) {
            ("GET", "/servers/v1/stats") => {
                let stats = self.control_plane.query_user_stats(false);
                let out = serde_json::to_vec(&serde_json::json!({ "users": stats }))
                    .unwrap_or_else(|_| b"{}".to_vec());
                (200, out)
            }
            ("POST", "/servers/v1/users") => {
                if let Ok(user) = serde_json::from_slice::<DynamicUser>(body) {
                    self.control_plane.add_user(user);
                    (201, b"{\"status\":\"ok\"}".to_vec())
                } else {
                    (400, b"{\"error\":\"invalid user payload\"}".to_vec())
                }
            }
            ("DELETE", p) if p.starts_with("/servers/v1/users/") => {
                let id = p.trim_start_matches("/servers/v1/users/");
                let removed = self.control_plane.remove_user(id);
                if removed {
                    (204, Vec::new())
                } else {
                    (404, b"{\"error\":\"not found\"}".to_vec())
                }
            }
            _ => (404, b"{\"error\":\"not found\"}".to_vec()),
        }
    }
}

#[derive(Debug)]
pub struct SsmApiServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    handler: Arc<SsmApiHandler>,
}

impl SsmApiServer {
    pub async fn bind(addr: SocketAddr, handler: Arc<SsmApiHandler>) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            handler,
        })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn serve(self, cancel: CancellationToken) {
        info!(addr = %self.local_addr, "SSM API listening");
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = self.listener.accept() => {
                    let Ok((mut stream, _)) = res else { break; };
                    let h = Arc::clone(&self.handler);
                    tokio::spawn(async move {
                        let mut buf = vec![0_u8; 8192];
                        let Ok(n) = stream.read(&mut buf).await else { return; };
                        if n == 0 {
                            return;
                        }
                        let raw = &buf[..n];
                        let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(n);
                        let head = String::from_utf8_lossy(&raw[..sep]);
                        let mut first = head.lines().next().unwrap_or("").split_whitespace();
                        let method = first.next().unwrap_or("GET");
                        let path = first.next().unwrap_or("/");
                        let body = if sep + 4 <= n { &raw[sep + 4..] } else { &[] };
                        let (status, resp_body) = h.handle_request(method, path, body);
                        let reason = match status {
                            200 => "OK",
                            201 => "Created",
                            204 => "No Content",
                            400 => "Bad Request",
                            _ => "Not Found",
                        };
                        let resp = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        if stream.write_all(resp.as_bytes()).await.is_ok()
                            && !resp_body.is_empty()
                        {
                            let _ = stream.write_all(&resp_body).await;
                        }
                        let _ = stream.flush().await;
                    });
                }
            }
        }
    }
}

pub fn warn_invalid_listen(kind: &str, listen: &str, err: &dyn std::fmt::Display) {
    warn!(service = kind, listen = listen, error = %err, "failed to bind auxiliary service");
}
