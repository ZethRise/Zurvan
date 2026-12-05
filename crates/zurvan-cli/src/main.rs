#![forbid(unsafe_code)]
//! Zurvan CLI binary (`zurvan`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use zurvan_config::{
    CompatSource, ConfigFormat, convert_compat_json, load_from_file, serialize_config,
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
    let cli = Cli::parse();

    match cli.command {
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

fn cmd_doctor() -> ExitCode {
    let offload = zurvan_net::KernelOffloadCaps::detect();
    let hw = zurvan_crypto::HardwareCryptoCaps::detect();
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map_or_else(|_| std::env::consts::OS.to_owned(), |s| s.trim().to_owned());
    let bbr = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .is_ok_and(|s| s.split_whitespace().any(|c| c == "bbr"));
    let tun_exists = std::path::Path::new("/dev/net/tun").exists();
    let ipv6_ready = std::net::TcpListener::bind("[::1]:0").is_ok();

    println!("Zurvan System Diagnostics");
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
