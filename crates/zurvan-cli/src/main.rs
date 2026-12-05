#![forbid(unsafe_code)]
//! Zurvan CLI binary (`zurvan`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use zurvan_config::{
    CompatSource, Config, ConfigFormat, InboundConfig, InboundSettings, OutboundConfig,
    OutboundSettings, RouteConfig, convert_compat_json, load_from_file, parse_share_uri,
    serialize_config,
};
use zurvan_route::{RuleSetCompiler, compile_to_zrs_file};

#[cfg(all(feature = "mimalloc", feature = "jemalloc"))]
compile_error!("Features `mimalloc` and `jemalloc` are mutually exclusive; enable at most one.");

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(feature = "jemalloc", target_os = "linux"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const fn active_allocator() -> &'static str {
    #[cfg(feature = "mimalloc")]
    {
        "mimalloc"
    }
    #[cfg(all(not(feature = "mimalloc"), feature = "jemalloc", target_os = "linux"))]
    {
        "tikv-jemallocator"
    }
    #[cfg(all(
        not(feature = "mimalloc"),
        not(all(feature = "jemalloc", target_os = "linux"))
    ))]
    {
        "system"
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "zurvan",
    version,
    about = "Zurvan — Next-generation high-performance Rust proxy core"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the Zurvan proxy core from a config file or a share URI (`vless://`, etc.).
    Run {
        /// Path to a TOML/JSON/YAML configuration file.
        #[arg(short = 'c', long = "config", conflicts_with = "uri")]
        config: Option<PathBuf>,

        /// Quick-start directly from a share URI (e.g. `vless://...`).
        #[arg(long = "uri", conflicts_with = "config")]
        uri: Option<String>,

        /// Local SOCKS5/HTTP mixed listen address when using `--uri`.
        #[arg(long = "listen", default_value = "127.0.0.1:1080")]
        listen: String,

        /// Automatically configure the OS desktop System Proxy (Windows/GNOME/KDE/macOS) and restore on exit.
        #[arg(long = "system-proxy")]
        system_proxy: bool,

        /// Enable full-system TUN mode (Linux `/dev/net/tun`, Windows Wintun, or macOS `utun` + auto-route; requires root / Administrator).
        #[arg(long = "tun")]
        tun: bool,

        /// TUN interface name when using `--tun`.
        #[arg(long = "tun-name", default_value = "zurvan0")]
        tun_name: String,

        /// Enable Linux kernel TPROXY transparent proxy + auto-nftables (requires root / CAP_NET_ADMIN).
        #[arg(long = "tproxy")]
        tproxy: bool,

        /// Listen port for `--tproxy`.
        #[arg(long = "tproxy-port", default_value_t = 12345)]
        tproxy_port: u16,

        /// Enable client-side TLS ClientHello fragmentation to defeat SNI DPI (optional `min-max:min_ms-max_ms`, e.g. `10-40:5-15`).
        #[arg(long = "fragment", num_args = 0..=1, default_missing_value = "auto")]
        fragment: Option<String>,

        /// Enable transparent FakeIP (`198.18.0.0/15`) DNS port-53 hijacking in TUN mode.
        #[arg(long = "fakeip")]
        fakeip: bool,

        /// Explicitly override config format auto-detection.
        #[arg(long = "format", value_enum)]
        format: Option<FormatArg>,
    },

    /// Parse and cross-validate a configuration file without starting the proxy.
    Check {
        /// Path to the configuration file (.toml, .json, .yaml, .yml).
        #[arg(short = 'c', long = "config")]
        config: PathBuf,

        /// Explicitly override format auto-detection.
        #[arg(long = "format", value_enum)]
        format: Option<FormatArg>,

        /// Print the parsed configuration with all secrets redacted.
        #[arg(long = "dump-redacted")]
        dump_redacted: bool,
    },

    /// Compile plain CIDR/domain lists or sing-box JSON rule-sets into zero-copy `.zrs` archives.
    CompileRules {
        /// Input rule file (.txt, .list, or sing-box .json).
        #[arg(short = 'i', long = "input")]
        input: PathBuf,

        /// Output `.zrs` binary path.
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
    },

    /// Probe a candidate REALITY camouflage target for TLS 1.3, H2, and X25519/PQC parity.
    RealityCheck {
        /// Target host[:port] (defaults to port 443).
        target: String,
    },

    /// Convert an Xray-core or sing-box JSON configuration into canonical Zurvan TOML/JSON/YAML.
    Convert {
        /// Input Xray-core or sing-box JSON file.
        #[arg(short = 'i', long = "input")]
        input: PathBuf,

        /// Output path (prints to stdout if omitted).
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,

        /// Source format (`auto`, `sing-box`, `xray`).
        #[arg(long = "from", value_enum, default_value = "auto")]
        from: CompatArg,

        /// Output format (`toml`, `json`, `yaml`).
        #[arg(long = "to", value_enum, default_value = "toml")]
        to: FormatArg,
    },

    /// Measure TCP handshake ping and/or end-to-end Real Delay (HTTP 204) for share URIs or configs.
    Ping {
        /// Path to a TOML/JSON/YAML configuration file.
        #[arg(short = 'c', long = "config", conflicts_with_all = ["uri", "sub"])]
        config: Option<PathBuf>,

        /// Single share URI (`vless://`, `trojan://`, `ss://`, `hy2://`, `tuic://`, `anytls://`).
        #[arg(long = "uri", conflicts_with_all = ["config", "sub"])]
        uri: Option<String>,

        /// Path to a Base64 or newline-separated subscription file of share URIs.
        #[arg(long = "sub", conflicts_with_all = ["config", "uri"])]
        sub: Option<PathBuf>,

        /// Probe mode: `both` (TCP + Real Delay), `tcp` (tcping only), or `real` (HTTP 204 through proxy).
        #[arg(long = "mode", value_enum, default_value = "both")]
        mode: PingModeArg,

        /// Target HTTP/HTTPS URL for Real Delay probing.
        #[arg(long = "url", default_value = zurvan_core::DEFAULT_PING_URL)]
        url: String,

        /// Per-probe timeout in milliseconds.
        #[arg(long = "timeout", default_value_t = 5000)]
        timeout_ms: u64,

        /// Number of TCP ping samples per node.
        #[arg(long = "count", default_value_t = 1)]
        count: usize,

        /// Maximum concurrent probes when testing multiple nodes.
        #[arg(long = "concurrency", default_value_t = 16)]
        concurrency: usize,

        /// Output machine-readable JSON instead of a table.
        #[arg(long = "json")]
        json: bool,
    },

    /// Fetch a remote subscription URL and generate a ready-to-run Zurvan config with auto-fastest `urltest`.
    Sub {
        /// Remote HTTP/HTTPS subscription URL.
        url: String,

        /// Output TOML/JSON/YAML config file (prints to stdout if omitted).
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,

        /// Local mixed proxy listen address for the generated config.
        #[arg(long = "listen", default_value = "127.0.0.1:1080")]
        listen: String,

        /// Fetch timeout in milliseconds.
        #[arg(long = "timeout", default_value_t = 10000)]
        timeout_ms: u64,
    },

    /// Download a remote GeoIP/GeoSite rule-set (sing-box JSON or CIDR/domain list) and compile to `.zrs`.
    Geodata {
        /// Remote HTTP/HTTPS URL of the rule-set / GeoIP / GeoSite list.
        url: String,

        /// Output `.zrs` binary archive path.
        #[arg(short = 'o', long = "output")]
        output: PathBuf,

        /// Fetch timeout in milliseconds.
        #[arg(long = "timeout", default_value_t = 15000)]
        timeout_ms: u64,
    },

    /// Display version, allocator, and build metadata.
    Version,

    /// Diagnose host kernel capabilities (`io_uring`, `kTLS`, `splice`, BBR, TUN, IPv6, `nofile`).
    Doctor,

    /// Generate cryptographic credentials (UUID, X25519, REALITY shortId, ML-KEM-768, SS-2022 PSK).
    Keygen {
        /// Credential type to generate (`all`, `uuid`, `x25519`, `reality`, `mlkem768`, `ss2022`).
        #[arg(value_enum, default_value = "all")]
        kind: KeygenKind,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PingModeArg {
    Both,
    Tcp,
    Real,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KeygenKind {
    All,
    Uuid,
    X25519,
    Reality,
    Mlkem768,
    Ss2022,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CompatArg {
    Auto,
    SingBox,
    Xray,
}

impl From<CompatArg> for CompatSource {
    fn from(value: CompatArg) -> Self {
        match value {
            CompatArg::Auto => Self::Auto,
            CompatArg::SingBox => Self::SingBox,
            CompatArg::Xray => Self::XrayCore,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FormatArg {
    Toml,
    Json,
    Yaml,
}

impl From<FormatArg> for ConfigFormat {
    fn from(value: FormatArg) -> Self {
        match value {
            FormatArg::Toml => Self::Toml,
            FormatArg::Json => Self::Json,
            FormatArg::Yaml => Self::Yaml,
        }
    }
}

fn main() -> ExitCode {
    zurvan_core::init_console_utf8();
    let cli = Cli::parse();

    match cli.command {
        Command::Run {
            config,
            uri,
            listen,
            system_proxy,
            tun,
            tun_name,
            tproxy,
            tproxy_port,
            fragment,
            fakeip,
            format,
        } => cmd_run(RunOptions {
            config_path: config.as_ref(),
            uri: uri.as_deref(),
            listen: &listen,
            system_proxy,
            tun,
            tun_name: &tun_name,
            tproxy,
            tproxy_port,
            fragment: fragment.as_deref(),
            fakeip,
            format,
        }),
        Command::Check {
            config,
            format,
            dump_redacted,
        } => cmd_check(&config, format, dump_redacted),
        Command::CompileRules { input, output } => cmd_compile_rules(&input, &output),
        Command::RealityCheck { target } => cmd_reality_check(&target),
        Command::Convert {
            input,
            output,
            from,
            to,
        } => cmd_convert(&input, output.as_ref(), from, to),
        Command::Ping {
            config,
            uri,
            sub,
            mode,
            url,
            timeout_ms,
            count,
            concurrency,
            json,
        } => cmd_ping(
            config.as_ref(),
            uri.as_deref(),
            sub.as_ref(),
            mode,
            &url,
            timeout_ms,
            count,
            concurrency,
            json,
        ),
        Command::Sub {
            url,
            output,
            listen,
            timeout_ms,
        } => cmd_sub(&url, output.as_ref(), &listen, timeout_ms),
        Command::Geodata {
            url,
            output,
            timeout_ms,
        } => cmd_geodata(&url, &output, timeout_ms),
        Command::Version => {
            println!(
                "zurvan {} (allocator: {}, profile: {}, target: {}/{})",
                env!("CARGO_PKG_VERSION"),
                active_allocator(),
                if cfg!(feature = "full") {
                    "full"
                } else {
                    "lite"
                },
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            ExitCode::SUCCESS
        }
        Command::Doctor => cmd_doctor(),
        Command::Keygen { kind } => cmd_keygen(kind),
    }
}

#[derive(Clone, Copy)]
struct RunOptions<'a> {
    config_path: Option<&'a PathBuf>,
    uri: Option<&'a str>,
    listen: &'a str,
    system_proxy: bool,
    tun: bool,
    tun_name: &'a str,
    tproxy: bool,
    tproxy_port: u16,
    fragment: Option<&'a str>,
    fakeip: bool,
    format: Option<FormatArg>,
}

#[allow(clippy::too_many_lines)]
fn cmd_run(opts: RunOptions<'_>) -> ExitCode {
    let RunOptions {
        config_path,
        uri,
        listen,
        system_proxy,
        tun,
        tun_name,
        tproxy,
        tproxy_port,
        fragment,
        fakeip,
        format,
    } = opts;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let mut cfg = if let Some(path) = config_path {
        match load_from_file(path, format.map(Into::into)) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("error: failed to load config '{}': {err}", path.display());
                return ExitCode::FAILURE;
            }
        }
    } else if let Some(raw_uri) = uri {
        let parsed_outbound = match parse_share_uri(raw_uri) {
            Ok(ob) => ob,
            Err(err) => {
                eprintln!("error: invalid share URI: {err}");
                return ExitCode::FAILURE;
            }
        };
        let listen_addr: std::net::SocketAddr = match listen.parse() {
            Ok(a) => a,
            Err(err) => {
                eprintln!("error: invalid --listen address '{listen}': {err}");
                return ExitCode::FAILURE;
            }
        };
        let proxy_tag = parsed_outbound.tag.clone();
        Config {
            inbounds: vec![InboundConfig {
                tag: "mixed-in".to_owned(),
                listen: listen_addr.ip().to_string(),
                listen_port: listen_addr.port(),
                sniff: true,
                sniff_override_destination: false,
                settings: InboundSettings::Mixed { users: Vec::new() },
            }],
            outbounds: vec![
                parsed_outbound,
                OutboundConfig {
                    tag: "direct".to_owned(),
                    detour: None,
                    settings: OutboundSettings::Direct {
                        bind_interface: None,
                        routing_mark: None,
                        domain_strategy: None,
                    },
                },
            ],
            route: RouteConfig {
                final_outbound: Some(proxy_tag),
                ..RouteConfig::default()
            },
            ..Config::default()
        }
    } else {
        eprintln!("error: pass either `-c <config>` or `--uri <share-uri>`");
        return ExitCode::FAILURE;
    };

    if let Some(frag_spec) = fragment {
        match zurvan_transport::TcpFragmentConfig::parse_spec(frag_spec) {
            Ok(fcfg) => {
                zurvan_transport::set_default_tcp_fragment(Some(fcfg));
                println!(
                    "TLS ClientHello fragmentation enabled ({}-{} B, {}-{} ms)",
                    fcfg.min_len,
                    fcfg.max_len,
                    fcfg.min_delay.as_millis(),
                    fcfg.max_delay.as_millis()
                );
            }
            Err(err) => {
                eprintln!("error: invalid --fragment spec '{frag_spec}': {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    if fakeip {
        let dns = cfg.dns.get_or_insert_with(|| zurvan_config::DnsConfig {
            servers: Vec::new(),
            rules: Vec::new(),
            final_server: None,
            strategy: zurvan_config::DomainStrategy::default(),
            cache_capacity: 8192,
            fakeip: None,
        });
        if dns.fakeip.is_none() {
            dns.fakeip = Some(zurvan_config::FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".parse().unwrap_or_else(|_| unreachable!()),
                inet6_range: "fc00::/18".parse().ok(),
            });
        }
    }

    if tun
        && !cfg
            .inbounds
            .iter()
            .any(|ib| matches!(ib.settings, InboundSettings::Tun { .. }))
    {
        cfg.inbounds.push(InboundConfig {
            tag: "tun-in".to_owned(),
            listen: "0.0.0.0".to_owned(),
            listen_port: 0,
            sniff: true,
            sniff_override_destination: false,
            settings: InboundSettings::Tun {
                interface_name: Some(tun_name.to_owned()),
                inet4_address: "172.19.0.1/30".parse().ok(),
                inet6_address: "fdfe:dcba:9876::1/126".parse().ok(),
                mtu: Some(1500),
                auto_route: true,
                strict_route: false,
            },
        });
    }

    if tproxy
        && !cfg
            .inbounds
            .iter()
            .any(|ib| matches!(ib.settings, InboundSettings::Tproxy { .. }))
    {
        cfg.inbounds.push(InboundConfig {
            tag: "tproxy-in".to_owned(),
            listen: "0.0.0.0".to_owned(),
            listen_port: tproxy_port,
            sniff: true,
            sniff_override_destination: false,
            settings: InboundSettings::Tproxy {
                network: Some("tcp,udp".to_owned()),
            },
        });
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to create async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let exit_code = rt.block_on(async move {
        let tracker =
            zurvan_common::ConnectionTracker::new(zurvan_common::TrackerConfig::default());
        let engine = match zurvan_core::ZurvanEngine::start(
            cfg.clone(),
            std::sync::Arc::clone(&tracker),
            true,
        )
        .await
        {
            Ok(e) => std::sync::Arc::new(e),
            Err(err) => {
                eprintln!("error: failed to start Zurvan engine: {err}");
                return ExitCode::FAILURE;
            }
        };

        #[cfg(feature = "full")]
        let api_cancel = tokio_util::sync::CancellationToken::new();
        #[cfg(feature = "full")]
        if let Some(api_cfg) = &cfg.api
            && let Some(listen_str) = api_cfg
                .rest_listen
                .as_deref()
                .or(api_cfg.metrics_listen.as_deref())
        {
            match listen_str.parse::<std::net::SocketAddr>() {
                Ok(addr) => {
                    let metrics = std::sync::Arc::new(zurvan_api::MetricsRegistry::new());
                    let cp = zurvan_api::ControlPlane::new(
                        std::sync::Arc::clone(&tracker),
                        metrics,
                        Some(std::sync::Arc::clone(&engine)),
                        api_cfg.secret.as_ref().map(|s| s.expose().to_owned()),
                    );
                    match zurvan_api::ApiServer::bind(addr, cp).await {
                        Ok(srv) => {
                            println!("Control Plane / Clash / Metrics API listening on {addr}");
                            tokio::spawn(srv.serve(api_cancel.clone()));
                        }
                        Err(err) => eprintln!("warning: failed to bind API on {addr}: {err}"),
                    }
                }
                Err(err) => eprintln!("warning: invalid api listen address '{listen_str}': {err}"),
            }
        }

        let _sysproxy_guard = if system_proxy {
            let local_proxy = cfg.inbounds.iter().find(|ib| {
                matches!(
                    ib.settings,
                    InboundSettings::Mixed { .. }
                        | InboundSettings::Socks { .. }
                        | InboundSettings::Http { .. }
                )
            });
            if let Some(ib) = local_proxy {
                let host = if ib.listen == "0.0.0.0" || ib.listen == "::" {
                    "127.0.0.1"
                } else {
                    ib.listen.as_str()
                };
                let sp_cfg = zurvan_core::SystemProxyConfig::local_mixed(host, ib.listen_port);
                match zurvan_core::SystemProxyGuard::enable(&sp_cfg) {
                    Ok(guard) => {
                        println!(
                            "System proxy enabled ({:?}) -> {}:{} (auto-restored on exit)",
                            guard.backend(),
                            host,
                            ib.listen_port
                        );
                        Some(guard)
                    }
                    Err(err) => {
                        eprintln!("warning: failed to enable system proxy: {err}");
                        None
                    }
                }
            } else {
                eprintln!(
                    "warning: --system-proxy requested but no mixed/socks/http inbound is configured"
                );
                None
            }
        } else {
            None
        };

        for ib in &cfg.inbounds {
            match &ib.settings {
                InboundSettings::Tun { interface_name, .. } => {
                    println!(
                        "Zurvan v{} TUN active on {} [{}]",
                        env!("CARGO_PKG_VERSION"),
                        interface_name.as_deref().unwrap_or("zurvan0"),
                        ib.tag
                    );
                }
                _ => {
                    println!(
                        "Zurvan v{} listening on {}:{} [{}]",
                        env!("CARGO_PKG_VERSION"),
                        ib.listen,
                        ib.listen_port,
                        ib.tag
                    );
                }
            }
        }
        if let Some(final_ob) = &cfg.route.final_outbound {
            println!("Default outbound: {final_ob}");
        }
        println!("Press Ctrl+C to stop (send SIGHUP to hot-reload when using -c).");

        loop {
            match zurvan_core::wait_for_signal().await {
                Ok(zurvan_core::SignalEvent::Reload) => {
                    if let Some(path) = config_path {
                        match load_from_file(path, format.map(Into::into)) {
                            Ok(new_cfg) => match engine.reload(new_cfg).await {
                                Ok(diff) => println!(
                                    "Reloaded '{}' (+{} -{} listeners).",
                                    path.display(),
                                    diff.added.len(),
                                    diff.removed.len()
                                ),
                                Err(err) => eprintln!("error: hot reload failed: {err}"),
                            },
                            Err(err) => eprintln!("error: failed to parse reloaded config: {err}"),
                        }
                    }
                }
                Ok(zurvan_core::SignalEvent::Shutdown) | Err(_) => {
                    #[cfg(feature = "full")]
                    api_cancel.cancel();
                    let remaining = engine.shutdown(std::time::Duration::from_millis(250)).await;
                    println!("Zurvan stopped cleanly (remaining active sessions: {remaining}).");
                    return ExitCode::SUCCESS;
                }
            }
        }
    });

    // All OS guards (TUN routes, TPROXY nftables, System Proxy) have already been rolled back.
    // Don't block process exit waiting for orphaned `spawn_blocking` DNS threads to time out.
    rt.shutdown_background();
    exit_code
}

fn cmd_check(config: &PathBuf, format: Option<FormatArg>, dump_redacted: bool) -> ExitCode {
    match load_from_file(config, format.map(Into::into)) {
        Ok(parsed) => {
            println!(
                "Configuration '{}' is valid ({} inbound(s), {} outbound(s), {} route rule(s)).",
                config.display(),
                parsed.inbounds.len(),
                parsed.outbounds.len(),
                parsed.route.rules.len(),
            );
            if dump_redacted {
                println!("{parsed:#?}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_compile_rules(input: &PathBuf, output: &PathBuf) -> ExitCode {
    let content = match std::fs::read_to_string(input) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: failed to read '{}': {err}", input.display());
            return ExitCode::FAILURE;
        }
    };
    let mut compiler = RuleSetCompiler::new();
    let is_json = input
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        || content.trim_start().starts_with('{');

    if is_json {
        if let Err(err) = compiler.parse_singbox_json(&content) {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    } else {
        compiler.parse_text_list(&content);
    }

    let data = compiler.finish();
    match compile_to_zrs_file(&data, output) {
        Ok(summary) => {
            println!(
                "Compiled '{}' -> '{}' ({} bytes: {} IPv4, {} IPv6, {} exact, {} suffix, {} keyword).",
                input.display(),
                output.display(),
                summary.bytes_written,
                summary.v4_ranges,
                summary.v6_ranges,
                summary.exact_domains,
                summary.suffix_domains,
                summary.keywords,
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_reality_check(target: &str) -> ExitCode {
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port_num) => (h.to_owned(), port_num),
            Err(_) => (target.to_owned(), 443),
        },
        None => (target.to_owned(), 443),
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to start runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(zurvan_tls::check_reality_target(&host, port)) {
        Ok(report) => {
            println!(
                "REALITY target '{}': tls1.3={}, h2={}, kx={}, cert={}B -> {}",
                report.target,
                report.tls13_supported,
                report.h2_supported,
                report.kx_group,
                report.leaf_cert_bytes,
                if report.suitable {
                    "SUITABLE"
                } else {
                    "NOT SUITABLE"
                }
            );
            if report.suitable {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("error: reality-check failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_convert(
    input: &PathBuf,
    output: Option<&PathBuf>,
    from: CompatArg,
    to: FormatArg,
) -> ExitCode {
    let raw = match std::fs::read_to_string(input) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: failed to read '{}': {err}", input.display());
            return ExitCode::FAILURE;
        }
    };
    let result = match convert_compat_json(&raw, from.into()) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: conversion failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    for warning in &result.warnings {
        eprintln!("warning: {warning}");
    }
    let rendered = match serialize_config(&result.config, to.into()) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: failed to serialize converted config: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(out_path) = output {
        if let Err(err) = std::fs::write(out_path, rendered) {
            eprintln!("error: failed to write '{}': {err}", out_path.display());
            return ExitCode::FAILURE;
        }
        println!(
            "Converted '{}' ({:?}) -> '{}' ({} warning(s)).",
            input.display(),
            result.detected_source,
            out_path.display(),
            result.warnings.len()
        );
    } else {
        println!("{rendered}");
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn cmd_ping(
    config_path: Option<&PathBuf>,
    uri: Option<&str>,
    sub_path: Option<&PathBuf>,
    mode: PingModeArg,
    url: &str,
    timeout_ms: u64,
    count: usize,
    concurrency: usize,
    as_json: bool,
) -> ExitCode {
    let cfg = if let Some(path) = config_path {
        match load_from_file(path, None) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("error: failed to load config '{}': {err}", path.display());
                return ExitCode::FAILURE;
            }
        }
    } else if let Some(raw_uri) = uri {
        match parse_share_uri(raw_uri) {
            Ok(ob) => Config {
                outbounds: vec![ob],
                ..Config::default()
            },
            Err(err) => {
                eprintln!("error: invalid share URI: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else if let Some(path) = sub_path {
        let raw = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!(
                    "error: failed to read subscription '{}': {err}",
                    path.display()
                );
                return ExitCode::FAILURE;
            }
        };
        match zurvan_config::parse_subscription(&raw) {
            Ok(outbounds) if !outbounds.is_empty() => Config {
                outbounds,
                ..Config::default()
            },
            Ok(_) => {
                eprintln!(
                    "error: subscription '{}' contained no valid nodes",
                    path.display()
                );
                return ExitCode::FAILURE;
            }
            Err(err) => {
                eprintln!("error: failed to parse subscription: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        eprintln!("error: pass one of `--uri <uri>`, `-c <config>`, or `--sub <file>`");
        return ExitCode::FAILURE;
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to create async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let timeout = std::time::Duration::from_millis(timeout_ms.max(100));
    let exit_code = rt.block_on(async move {
        let tcp_results = if matches!(mode, PingModeArg::Both | PingModeArg::Tcp) {
            zurvan_core::ping_outbounds_tcp(&cfg.outbounds, timeout, count, concurrency).await
        } else {
            Vec::new()
        };

        let real_results = if matches!(mode, PingModeArg::Both | PingModeArg::Real) {
            let mgr = match zurvan_core::build_outbounds_from_config(&cfg) {
                Ok(m) => m,
                Err(err) => {
                    eprintln!("error: failed to build outbounds for real-delay probe: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let tags: Vec<String> = cfg
                .outbounds
                .iter()
                .filter(|o| zurvan_core::extract_outbound_endpoint(o).is_some())
                .map(|o| o.tag.clone())
                .collect();
            zurvan_core::ping_outbounds_real_delay(mgr, tags, url.to_owned(), timeout, concurrency)
                .await
        } else {
            Vec::new()
        };

        if as_json {
            let payload = serde_json::json!({
                "tcp": tcp_results,
                "real_delay": real_results,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned())
            );
            return ExitCode::SUCCESS;
        }

        if !tcp_results.is_empty() {
            println!("TCP Ping (samples={count}, timeout={timeout_ms}ms):");
            for r in &tcp_results {
                if let Some(avg) = r.avg_ms {
                    println!(
                        "  {:<24} {}:{} -> {} ms (min={} max={} ok={}/{})",
                        r.tag,
                        r.server,
                        r.port,
                        avg,
                        r.min_ms.unwrap_or(avg),
                        r.max_ms.unwrap_or(avg),
                        r.received,
                        r.sent
                    );
                } else {
                    println!(
                        "  {:<24} {}:{} -> FAIL ({})",
                        r.tag,
                        r.server,
                        r.port,
                        r.error.as_deref().unwrap_or("timeout")
                    );
                }
            }
        }

        if !real_results.is_empty() {
            println!("Real Delay Ping ({url}, timeout={timeout_ms}ms):");
            for r in &real_results {
                if let Some(ms) = r.rtt_ms {
                    println!(
                        "  {:<24} -> {} ms (HTTP {})",
                        r.tag,
                        ms,
                        r.status_code.unwrap_or(0)
                    );
                } else {
                    println!(
                        "  {:<24} -> FAIL ({})",
                        r.tag,
                        r.error.as_deref().unwrap_or("timeout")
                    );
                }
            }
        }

        ExitCode::SUCCESS
    });

    rt.shutdown_background();
    exit_code
}

fn cmd_sub(url: &str, output: Option<&PathBuf>, listen: &str, timeout_ms: u64) -> ExitCode {
    let listen_addr: std::net::SocketAddr = match listen.parse() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("error: invalid --listen address '{listen}': {err}");
            return ExitCode::FAILURE;
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to create async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let timeout = std::time::Duration::from_millis(timeout_ms.max(500));
    let nodes = match rt.block_on(zurvan_core::fetch_subscription_outbounds(url, timeout)) {
        Ok(n) if !n.is_empty() => n,
        Ok(_) => {
            eprintln!("error: subscription '{url}' contained no valid proxy nodes");
            return ExitCode::FAILURE;
        }
        Err(err) => {
            eprintln!("error: failed to fetch subscription '{url}': {err}");
            return ExitCode::FAILURE;
        }
    };

    let count = nodes.len();
    let cfg = zurvan_core::build_subscription_config(
        nodes,
        &listen_addr.ip().to_string(),
        listen_addr.port(),
    );
    let rendered = match serialize_config(&cfg, ConfigFormat::Toml) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: failed to serialize config: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(out_path) = output {
        if let Err(err) = std::fs::write(out_path, rendered) {
            eprintln!("error: failed to write '{}': {err}", out_path.display());
            return ExitCode::FAILURE;
        }
        println!(
            "Fetched {count} node(s) from subscription -> '{}' (with `auto` urltest + `proxy` selector).",
            out_path.display()
        );
    } else {
        println!("{rendered}");
    }
    ExitCode::SUCCESS
}

fn cmd_geodata(url: &str, output: &std::path::Path, timeout_ms: u64) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to create async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    let timeout = std::time::Duration::from_millis(timeout_ms.max(500));
    match rt.block_on(zurvan_core::fetch_and_compile_geodata(url, output, timeout)) {
        Ok(summary) => {
            println!(
                "Updated geodata '{}' -> '{}' ({} bytes: {} IPv4, {} IPv6, {} exact, {} suffix, {} keyword).",
                url,
                output.display(),
                summary.bytes_written,
                summary.v4_ranges,
                summary.v6_ranges,
                summary.exact_domains,
                summary.suffix_domains,
                summary.keywords,
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: geodata update failed: {err}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_lines)]
fn cmd_doctor() -> ExitCode {
    let hw = zurvan_crypto::HardwareCryptoCaps::detect();
    let ipv6_ready = std::net::TcpListener::bind("[::1]:0").is_ok();

    println!("Zurvan System Diagnostics");

    #[cfg(target_os = "windows")]
    {
        let os_ver = std::process::Command::new("cmd")
            .args(["/C", "ver"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Windows".to_owned());
        let elevated = zurvan_tun::is_elevated();
        let wintun_status = match zurvan_tun::find_wintun_dll() {
            Some(path) => format!("found ({})", path.display()),
            None => "missing (place wintun.dll next to zurvan.exe)".to_owned(),
        };
        let egress_status = match zurvan_net::detect_default_egress_interface() {
            Ok((idx, alias)) => format!("{alias} (if_index={idx})"),
            Err(err) => format!("unavailable ({err})"),
        };
        let sysproxy_status = match zurvan_core::read_windows_system_proxy() {
            Ok(snap) => {
                let enabled = snap.proxy_enable.unwrap_or(0) != 0;
                match (enabled, snap.proxy_server) {
                    (true, Some(srv)) => format!("enabled ({srv})"),
                    (true, None) => "enabled (no server set)".to_owned(),
                    (false, _) => "disabled".to_owned(),
                }
            }
            Err(err) => format!("unavailable ({err})"),
        };

        println!("  OS          : {os_ver}");
        println!("  arch        : {}", std::env::consts::ARCH);
        println!("  allocator   : {}", active_allocator());
        println!("  Admin/UAC   : {elevated}");
        println!("  wintun.dll  : {wintun_status}");
        println!("  default NIC : {egress_status}");
        println!("  WinINet     : {sysproxy_status}");
        println!("  IPv6 ready  : {ipv6_ready}");
        println!(
            "  HW crypto   : aes={}, sha={}, avx2={}",
            hw.aes, hw.sha, hw.avx2
        );
    }

    #[cfg(target_os = "macos")]
    {
        let sw_ver = |flag: &str| -> Option<String> {
            std::process::Command::new("sw_vers")
                .arg(flag)
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        };
        let os_ver = match (sw_ver("-productVersion"), sw_ver("-buildVersion")) {
            (Some(v), Some(b)) => format!("macOS {v} ({b})"),
            (Some(v), None) => format!("macOS {v}"),
            _ => "macOS".to_owned(),
        };
        let root = zurvan_tun::is_root();
        let egress_status = match zurvan_net::detect_default_egress_gateway() {
            Ok((idx, iface, Some(gw))) => format!("{iface} (if_index={idx}, gw={gw})"),
            Ok((idx, iface, None)) => format!("{iface} (if_index={idx})"),
            Err(err) => format!("unavailable ({err})"),
        };
        let service = zurvan_core::detect_macos_active_service().ok();
        let sysproxy_status = match service.as_deref() {
            Some(svc) => match zurvan_core::read_macos_system_proxy(svc) {
                Ok(snap) => {
                    let mut active = Vec::new();
                    if snap.http.enabled {
                        active.push(format!("http={}:{}", snap.http.server, snap.http.port));
                    }
                    if snap.https.enabled {
                        active.push(format!("https={}:{}", snap.https.server, snap.https.port));
                    }
                    if snap.socks.enabled {
                        active.push(format!("socks={}:{}", snap.socks.server, snap.socks.port));
                    }
                    if active.is_empty() {
                        format!("disabled ({svc})")
                    } else {
                        format!("enabled on {svc} ({})", active.join(", "))
                    }
                }
                Err(err) => format!("unavailable ({err})"),
            },
            None => "no active network service detected".to_owned(),
        };

        println!("  OS          : {os_ver}");
        println!("  arch        : {}", std::env::consts::ARCH);
        println!("  allocator   : {}", active_allocator());
        println!("  root/sudo   : {root}");
        println!("  utun        : native PF_SYSTEM (com.apple.net.utun_control)");
        println!("  default NIC : {egress_status}");
        println!("  SystemProxy : {sysproxy_status}");
        println!("  IPv6 ready  : {ipv6_ready}");
        println!(
            "  HW crypto   : aes={}, sha={}, avx2={}",
            hw.aes, hw.sha, hw.avx2
        );
    }

    #[cfg(target_os = "android")]
    {
        let getprop = |key: &str| -> Option<String> {
            std::process::Command::new("getprop")
                .arg(key)
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        };
        let os_ver = match (
            getprop("ro.build.version.release"),
            getprop("ro.build.version.sdk"),
        ) {
            (Some(rel), Some(sdk)) => format!("Android {rel} (API {sdk})"),
            (Some(rel), None) => format!("Android {rel}"),
            _ => "Android".to_owned(),
        };
        let tun_exists = std::path::Path::new("/dev/net/tun").exists();

        println!("  OS          : {os_ver}");
        println!("  arch        : {}", std::env::consts::ARCH);
        println!("  allocator   : {}", active_allocator());
        println!("  VpnService  : supported (FD handoff + SCM_RIGHTS protect)");
        println!("  /dev/net/tun: {tun_exists}");
        println!("  IPv6 ready  : {ipv6_ready}");
        println!(
            "  HW crypto   : aes={}, sha={}, avx2={}",
            hw.aes, hw.sha, hw.avx2
        );
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "android")))]
    {
        let offload = zurvan_net::KernelOffloadCaps::detect();
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map_or_else(|_| std::env::consts::OS.to_owned(), |s| s.trim().to_owned());
        let bbr = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
            .is_ok_and(|s| s.split_whitespace().any(|c| c == "bbr"));
        let tun_exists = std::path::Path::new("/dev/net/tun").exists();

        println!("  kernel      : {kernel}");
        println!("  arch        : {}", std::env::consts::ARCH);
        println!("  allocator   : {}", active_allocator());
        println!("  splice      : {}", offload.splice_supported);
        println!("  kTLS        : {}", offload.ktls.supported);
        println!("  io_uring    : {}", offload.io_uring.available);
        println!("  TCP BBR     : {bbr}");
        println!("  /dev/net/tun: {tun_exists}");
        println!("  IPv6 ready  : {ipv6_ready}");
        println!(
            "  HW crypto   : aes={}, sha={}, avx2={}",
            hw.aes, hw.sha, hw.avx2
        );
    }

    ExitCode::SUCCESS
}

fn cmd_keygen(kind: KeygenKind) -> ExitCode {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use rand::RngCore;

    let mut rng = rand::rngs::OsRng;

    if matches!(kind, KeygenKind::All | KeygenKind::Uuid) {
        println!("uuid            : {}", uuid::Uuid::new_v4());
    }
    if matches!(
        kind,
        KeygenKind::All | KeygenKind::X25519 | KeygenKind::Reality
    ) {
        let kp = zurvan_crypto::X25519Keypair::generate();
        let priv_key = kp.secret_key();
        println!(
            "x25519_private  : {}",
            URL_SAFE_NO_PAD.encode(priv_key.as_bytes())
        );
        println!(
            "x25519_public   : {}",
            URL_SAFE_NO_PAD.encode(kp.public_bytes())
        );
        println!("wg_private      : {}", STANDARD.encode(priv_key.as_bytes()));
        println!("wg_public       : {}", STANDARD.encode(kp.public_bytes()));
    }
    if matches!(kind, KeygenKind::All | KeygenKind::Reality) {
        use std::fmt::Write;
        let mut sid = [0_u8; 8];
        rng.fill_bytes(&mut sid);
        let mut hex_sid = String::with_capacity(16);
        for b in sid {
            let _ = write!(hex_sid, "{b:02x}");
        }
        println!("reality_short_id: {hex_sid}");
    }
    if matches!(kind, KeygenKind::All | KeygenKind::Mlkem768) {
        let kp = zurvan_crypto::MlKem768Keypair::generate();
        println!(
            "mlkem768_ek_len : {} bytes ({}...)",
            kp.encapsulation_key_bytes().len(),
            &URL_SAFE_NO_PAD.encode(kp.encapsulation_key_bytes())[..32]
        );
    }
    if matches!(kind, KeygenKind::All | KeygenKind::Ss2022) {
        let mut psk16 = [0_u8; 16];
        let mut psk32 = [0_u8; 32];
        rng.fill_bytes(&mut psk16);
        rng.fill_bytes(&mut psk32);
        println!("ss2022_128_psk  : {}", STANDARD.encode(psk16));
        println!("ss2022_256_psk  : {}", STANDARD.encode(psk32));
    }
    ExitCode::SUCCESS
}
