use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use zurvan_common::ConnectionTracker;
use zurvan_config::{Config, ServiceConfig};
use zurvan_core::ZurvanEngine;

use crate::cache_file::CacheFile;
use crate::clash::ApiServer;
use crate::management::ControlPlane;
use crate::metrics::MetricsRegistry;
use crate::services::{NtpService, ResolvedServiceConfig};
use crate::v2ray_grpc::{
    SsmApiHandler, SsmApiServer, V2RayApiDispatcher, V2RayGrpcServer, V2RayServiceKind,
    warn_invalid_listen,
};

#[derive(Debug)]
pub struct RuntimeServices {
    pub control_plane: Arc<ControlPlane>,
    pub cache_file: Option<Arc<CacheFile>>,
    pub ntp: Option<Arc<NtpService>>,
    pub rest_addr: Option<SocketAddr>,
    pub grpc_addr: Option<SocketAddr>,
    pub ssm_addr: Option<SocketAddr>,
    cancel: CancellationToken,
}

impl RuntimeServices {
    #[allow(clippy::too_many_lines)]
    pub async fn start(
        cfg: &Config,
        engine: Arc<ZurvanEngine>,
        tracker: Arc<ConnectionTracker>,
        cancel: CancellationToken,
    ) -> Self {
        let metrics = Arc::new(MetricsRegistry::new());
        let secret = cfg
            .api
            .as_ref()
            .and_then(|a| a.secret.as_ref().map(|s| s.expose().to_owned()));
        let control_plane = ControlPlane::new(
            tracker,
            metrics,
            Some(Arc::clone(&engine)),
            secret,
        );

        let mut cache_file = None;
        if let Some(cf) = &cfg.experimental.cache_file
            && cf.enabled
        {
            let path = cf
                .path
                .clone()
                .unwrap_or_else(|| PathBuf::from("zurvan-cache.json"));
            match CacheFile::open(&path) {
                Ok(opened) => {
                    let opened = Arc::new(opened);
                    if cf.store_selected {
                        for (tag, selected) in opened.all_selected() {
                            let _ = control_plane.switch_selector(&tag, &selected);
                        }
                    }
                    cache_file = Some(opened);
                }
                Err(err) => warn!(error = %err, "failed to open cache_file"),
            }
        }

        let mut rest_addr = None;
        if let Some(api_cfg) = &cfg.api
            && let Some(listen_str) = api_cfg
                .rest_listen
                .as_deref()
                .or(api_cfg.metrics_listen.as_deref())
        {
            match listen_str.parse::<SocketAddr>() {
                Ok(addr) => match ApiServer::bind(addr, Arc::clone(&control_plane)).await {
                    Ok(srv) => {
                        let bound = srv.local_addr();
                        rest_addr = Some(bound);
                        info!(addr = %bound, "Control Plane / Clash / Metrics API listening");
                        tokio::spawn(srv.serve(cancel.clone()));
                    }
                    Err(err) => warn_invalid_listen("rest-api", listen_str, &err),
                },
                Err(err) => warn_invalid_listen("rest-api", listen_str, &err),
            }
        }

        let mut grpc_addr = None;
        let v2_listen = cfg
            .experimental
            .v2ray_api
            .as_ref()
            .and_then(|v| v.listen.as_deref())
            .or_else(|| cfg.api.as_ref().and_then(|a| a.grpc_listen.as_deref()));
        if let Some(listen_str) = v2_listen {
            let services: Vec<V2RayServiceKind> = cfg
                .experimental
                .v2ray_api
                .as_ref()
                .map(|v| {
                    v.services
                        .iter()
                        .filter_map(|s| V2RayServiceKind::parse(s))
                        .collect()
                })
                .filter(|v: &Vec<_>| !v.is_empty())
                .unwrap_or_else(|| {
                    vec![
                        V2RayServiceKind::StatsService,
                        V2RayServiceKind::HandlerService,
                        V2RayServiceKind::RoutingService,
                        V2RayServiceKind::LoggerService,
                    ]
                });
            let disp = Arc::new(V2RayApiDispatcher::new(
                Arc::clone(&control_plane),
                services,
            ));
            match listen_str.parse::<SocketAddr>() {
                Ok(addr) => match V2RayGrpcServer::bind(addr, disp).await {
                    Ok(srv) => {
                        grpc_addr = Some(srv.local_addr());
                        tokio::spawn(srv.serve(cancel.clone()));
                    }
                    Err(err) => warn_invalid_listen("v2ray-grpc", listen_str, &err),
                },
                Err(err) => warn_invalid_listen("v2ray-grpc", listen_str, &err),
            }
        }

        let mut ntp = None;
        let mut ssm_addr = None;
        for svc in &cfg.services {
            match svc {
                ServiceConfig::Ntp {
                    server,
                    server_port,
                    interval_secs,
                } => {
                    let ntp_svc = Arc::new(NtpService::new(server.clone(), *server_port));
                    let runner = Arc::clone(&ntp_svc);
                    let tok = cancel.clone();
                    let interval = Duration::from_secs((*interval_secs).max(30));
                    tokio::spawn(async move {
                        loop {
                            let _ = runner.sync_once(Duration::from_secs(4)).await;
                            tokio::select! {
                                biased;
                                () = tok.cancelled() => break,
                                () = tokio::time::sleep(interval) => {}
                            }
                        }
                    });
                    ntp = Some(ntp_svc);
                }
                ServiceConfig::Resolved {
                    interface,
                    dns_servers,
                    domains,
                } => {
                    let rcfg = ResolvedServiceConfig {
                        interface: interface.clone(),
                        dns_servers: dns_servers.clone(),
                        domains: domains.clone(),
                    };
                    #[cfg(target_os = "linux")]
                    for args in rcfg.build_resolvectl_args() {
                        let _ = std::process::Command::new("resolvectl").args(&args).status();
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = rcfg;
                }
                ServiceConfig::SsmApi {
                    listen,
                    listen_port,
                } => {
                    let listen_str = format!("{listen}:{listen_port}");
                    match listen_str.parse::<SocketAddr>() {
                        Ok(addr) => {
                            let handler = Arc::new(SsmApiHandler::new(Arc::clone(&control_plane)));
                            match SsmApiServer::bind(addr, handler).await {
                                Ok(srv) => {
                                    ssm_addr = Some(srv.local_addr());
                                    tokio::spawn(srv.serve(cancel.clone()));
                                }
                                Err(err) => warn_invalid_listen("ssm-api", &listen_str, &err),
                            }
                        }
                        Err(err) => warn_invalid_listen("ssm-api", &listen_str, &err),
                    }
                }
                ServiceConfig::Derp { .. } => {}
            }
        }

        Self {
            control_plane,
            cache_file,
            ntp,
            rest_addr,
            grpc_addr,
            ssm_addr,
            cancel,
        }
    }

    pub fn shutdown(&self) {
        if let Some(cf) = &self.cache_file {
            for (group, selected) in self.control_plane.list_selectors() {
                cf.set_selected(&group, &selected);
            }
            if let Err(err) = cf.save() {
                warn!(error = %err, "failed to save cache_file on shutdown");
            }
        }
        self.cancel.cancel();
    }
}
