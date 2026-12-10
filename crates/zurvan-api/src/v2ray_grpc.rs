use std::sync::Arc;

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

    pub fn handle_rpc(&self, path: &str, req_json: &[u8]) -> Result<Vec<u8>> {
        match path {
            "/xray.app.stats.command.StatsService/QueryStats"
            | "/v2ray.core.app.stats.command.StatsService/QueryStats" => {
                if !self.has_service(&V2RayServiceKind::StatsService) {
                    return Err(ZurvanError::Protocol("StatsService not enabled".into()));
                }
                let reset = serde_json::from_slice::<serde_json::Value>(req_json)
                    .ok()
                    .and_then(|v| v.get("reset").and_then(serde_json::Value::as_bool))
                    .unwrap_or(false);
                let stats = self.control_plane.query_user_stats(reset);
                serde_json::to_vec(&serde_json::json!({ "stat": stats }))
                    .map_err(|e| ZurvanError::Protocol(format!("StatsService encode: {e}")))
            }
            "/xray.app.proxyman.command.HandlerService/AlterInbound" => {
                if !self.has_service(&V2RayServiceKind::HandlerService) {
                    return Err(ZurvanError::Protocol("HandlerService not enabled".into()));
                }
                let v: serde_json::Value = serde_json::from_slice(req_json)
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
            }
            "/xray.app.router.command.RoutingService/GetBalancerInfo" => {
                if !self.has_service(&V2RayServiceKind::RoutingService) {
                    return Err(ZurvanError::Protocol("RoutingService not enabled".into()));
                }
                Ok(b"{\"balancer\":{\"principleTarget\":{\"tag\":[]}}}".to_vec())
            }
            "/xray.app.log.command.LoggerService/RestartLogger" => {
                if !self.has_service(&V2RayServiceKind::LoggerService) {
                    return Err(ZurvanError::Protocol("LoggerService not enabled".into()));
                }
                Ok(b"{}".to_vec())
            }
            other => Err(ZurvanError::Protocol(format!("unknown V2Ray RPC: {other}"))),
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
