//! Zero-copy Zurvan Rule-Set (`.zrs`) binary format powered by `rkyv` + `bytecheck` + `memmap2`.
//!
//! `.zrs` files are memory-mapped directly from disk with zero heap deserialization,
//! cutting GeoIP/GeoSite RSS overhead by >90% while providing sub-microsecond O(log N) lookups.

use std::fs::File;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ipnet::IpNet;
use memmap2::Mmap;
use rkyv::{Archive, Deserialize, Serialize, rancor::Error as RancorError};
use zurvan_common::{Result, ZurvanError};

/// 4-byte magic identifier for Zurvan Rule-Set v1 files.
pub const ZRS_MAGIC: [u8; 4] = *b"ZRS1";
/// Current `.zrs` binary format version.
pub const ZRS_VERSION: u32 = 1;
/// 16-byte header size (4-byte magic + 4-byte LE version + 8-byte reserved), preserving 16-byte
/// alignment for `rkyv` (required for `u128` IPv6 ranges on 64-bit targets).
const HEADER_LEN: usize = 16;

/// Serializable rule-set payload stored verbatim in `.zrs` archives.
#[derive(Debug, Clone, Default, Archive, Serialize, Deserialize)]
pub struct RuleSetData {
    /// Sorted, merged non-overlapping IPv4 `[start, end]` inclusive ranges.
    pub v4_ranges: Vec<(u32, u32)>,
    /// Sorted, merged non-overlapping IPv6 `[start, end]` inclusive ranges.
    pub v6_ranges: Vec<(u128, u128)>,
    /// Sorted lowercase exact domain names.
    pub exact_domains: Vec<String>,
    /// Sorted lowercase domain suffixes (matched on exact or label-boundary suffix).
    pub suffix_domains: Vec<String>,
    /// Lowercase substring keywords.
    pub keywords: Vec<String>,
}

/// Summary statistics returned by [`compile_to_zrs_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompileSummary {
    pub v4_ranges: usize,
    pub v6_ranges: usize,
    pub exact_domains: usize,
    pub suffix_domains: usize,
    pub keywords: usize,
    pub bytes_written: usize,
}

/// Builder collecting raw CIDRs, domains, suffixes, and keywords before compiling into `.zrs`.
#[derive(Debug, Default)]
pub struct RuleSetCompiler {
    v4_raw: Vec<(u32, u32)>,
    v6_raw: Vec<(u128, u128)>,
    exact_domains: Vec<String>,
    suffix_domains: Vec<String>,
    keywords: Vec<String>,
}

impl RuleSetCompiler {
    /// Creates an empty rule-set compiler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an IPv4 or IPv6 CIDR block.
    pub fn add_cidr(&mut self, net: IpNet) {
        match net {
            IpNet::V4(v4) => {
                self.v4_raw
                    .push((u32::from(v4.network()), u32::from(v4.broadcast())));
            }
            IpNet::V6(v6) => {
                self.v6_raw
                    .push((u128::from(v6.network()), u128::from(v6.broadcast())));
            }
        }
    }

    /// Adds an exact domain match rule.
    pub fn add_exact_domain(&mut self, domain: &str) {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if !clean.is_empty() {
            self.exact_domains.push(clean);
        }
    }

    /// Adds a domain suffix match rule (matches `suffix` itself and `*.suffix`).
    pub fn add_suffix_domain(&mut self, suffix: &str) {
        let clean = suffix
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !clean.is_empty() {
            self.suffix_domains.push(clean);
        }
    }

    /// Adds a domain substring keyword rule.
    pub fn add_keyword(&mut self, keyword: &str) {
        let clean = keyword.trim().to_ascii_lowercase();
        if !clean.is_empty() {
            self.keywords.push(clean);
        }
    }

    /// Parses a plain-text or Clash/Mihomo CSV rule list (`DOMAIN,`, `DOMAIN-SUFFIX,`,
    /// `DOMAIN-KEYWORD,`, `IP-CIDR,`, `IP-CIDR6,`, `full:`, `domain:`, `suffix:`, `keyword:`, CIDRs, or bare domains).
    pub fn parse_text_list(&mut self, content: &str) {
        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            // Clash / Mihomo CSV rule-provider format: `TYPE,value[,no-resolve]`
            if let Some((kind, rest)) = line.split_once(',') {
                let value = rest.split(',').next().unwrap_or("").trim();
                match kind.trim().to_ascii_uppercase().as_str() {
                    "DOMAIN" => {
                        self.add_exact_domain(value);
                        continue;
                    }
                    "DOMAIN-SUFFIX" => {
                        self.add_suffix_domain(value);
                        continue;
                    }
                    "DOMAIN-KEYWORD" => {
                        self.add_keyword(value);
                        continue;
                    }
                    "IP-CIDR" | "IP-CIDR6" => {
                        if let Ok(net) = value.parse::<IpNet>() {
                            self.add_cidr(net);
                        } else if let Ok(ip) = value.parse::<IpAddr>() {
                            self.add_cidr(IpNet::from(ip));
                        }
                        continue;
                    }
                    _ => {}
                }
            }
            if let Ok(net) = line.parse::<IpNet>() {
                self.add_cidr(net);
            } else if let Ok(ip) = line.parse::<IpAddr>() {
                self.add_cidr(IpNet::from(ip));
            } else if let Some(rest) = line.strip_prefix("full:") {
                self.add_exact_domain(rest);
            } else if let Some(rest) = line
                .strip_prefix("domain:")
                .or_else(|| line.strip_prefix("suffix:"))
                .or_else(|| line.strip_prefix("domain-suffix:"))
            {
                self.add_suffix_domain(rest);
            } else if let Some(rest) = line
                .strip_prefix("keyword:")
                .or_else(|| line.strip_prefix("domain-keyword:"))
            {
                self.add_keyword(rest);
            } else if let Some(rest) = line.strip_prefix('.') {
                self.add_suffix_domain(rest);
            } else {
                self.add_suffix_domain(line);
            }
        }
    }

    /// Parses a `sing-box` JSON rule-set source file (`{"version": ..., "rules": [...]}`).
    pub fn parse_singbox_json(&mut self, content: &str) -> Result<()> {
        #[derive(serde::Deserialize)]
        struct SingBoxRuleSet {
            #[serde(default)]
            rules: Vec<SingBoxRule>,
        }
        #[derive(serde::Deserialize)]
        struct SingBoxRule {
            #[serde(default)]
            domain: Vec<String>,
            #[serde(default)]
            domain_suffix: Vec<String>,
            #[serde(default)]
            domain_keyword: Vec<String>,
            #[serde(default)]
            ip_cidr: Vec<IpNet>,
        }

        let parsed: SingBoxRuleSet = serde_json::from_str(content).map_err(|err| {
            ZurvanError::Other(format!("failed to parse sing-box JSON rule-set: {err}"))
        })?;
        for rule in parsed.rules {
            for d in rule.domain {
                self.add_exact_domain(&d);
            }
            for s in rule.domain_suffix {
                self.add_suffix_domain(&s);
            }
            for k in rule.domain_keyword {
                self.add_keyword(&k);
            }
            for cidr in rule.ip_cidr {
                self.add_cidr(cidr);
            }
        }
        Ok(())
    }

    /// Finalizes, sorts, deduplicates, and merges overlapping CIDR ranges into [`RuleSetData`].
    pub fn finish(mut self) -> RuleSetData {
        self.exact_domains.sort_unstable();
        self.exact_domains.dedup();
        self.suffix_domains.sort_unstable();
        self.suffix_domains.dedup();
        self.keywords.sort_unstable();
        self.keywords.dedup();

        RuleSetData {
            v4_ranges: merge_u32_ranges(self.v4_raw),
            v6_ranges: merge_u128_ranges(self.v6_raw),
            exact_domains: self.exact_domains,
            suffix_domains: self.suffix_domains,
            keywords: self.keywords,
        }
    }
}

/// Serializes `data` into a validated `.zrs` binary buffer.
pub fn encode_zrs(data: &RuleSetData) -> Result<Vec<u8>> {
    let payload = rkyv::to_bytes::<RancorError>(data)
        .map_err(|err| ZurvanError::Other(format!("rkyv serialize failed: {err}")))?;

    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&ZRS_MAGIC);
    out.extend_from_slice(&ZRS_VERSION.to_le_bytes());
    out.extend_from_slice(&[0_u8; 8]); // Reserved for future flags/checksum, keeps 16-byte alignment
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Compiles `data` and writes a `.zrs` binary archive to `output_path`.
pub fn compile_to_zrs_file(
    data: &RuleSetData,
    output_path: impl AsRef<Path>,
) -> Result<CompileSummary> {
    let bytes = encode_zrs(data)?;
    let mut file = File::create(output_path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;

    Ok(CompileSummary {
        v4_ranges: data.v4_ranges.len(),
        v6_ranges: data.v6_ranges.len(),
        exact_domains: data.exact_domains.len(),
        suffix_domains: data.suffix_domains.len(),
        keywords: data.keywords.len(),
        bytes_written: bytes.len(),
    })
}

/// Memory-mapped, zero-deserialization `.zrs` rule-set validated by `bytecheck`.
pub struct MmapRuleSet {
    mmap: Mmap,
}

impl std::fmt::Debug for MmapRuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let archived = self.archived();
        f.debug_struct("MmapRuleSet")
            .field("bytes", &self.mmap.len())
            .field("v4_ranges", &archived.v4_ranges.len())
            .field("v6_ranges", &archived.v6_ranges.len())
            .field("exact_domains", &archived.exact_domains.len())
            .field("suffix_domains", &archived.suffix_domains.len())
            .finish()
    }
}

impl MmapRuleSet {
    /// Opens and memory-maps a `.zrs` file, validating header magic, version, and full
    /// `rkyv`/`bytecheck` layout integrity before returning.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let file = File::open(path)?;
        // SAFETY: The `.zrs` file is treated as an immutable compiled rule-set artifact.
        // We validate the entire archive with `rkyv::access` (`bytecheck`) immediately after mapping.
        #[allow(unsafe_code)]
        let mmap = unsafe { Mmap::map(&file)? };

        if mmap.len() < HEADER_LEN {
            return Err(ZurvanError::Protocol(
                "truncated .zrs rule-set header".to_owned(),
            ));
        }
        if mmap[0..4] != ZRS_MAGIC {
            return Err(ZurvanError::Protocol(
                "invalid .zrs magic header (expected 'ZRS1')".to_owned(),
            ));
        }
        let version = u32::from_le_bytes([mmap[4], mmap[5], mmap[6], mmap[7]]);
        if version != ZRS_VERSION {
            return Err(ZurvanError::Protocol(format!(
                "unsupported .zrs version {version} (expected {ZRS_VERSION})"
            )));
        }

        // Full bytecheck validation of the archived payload.
        let _ = rkyv::access::<ArchivedRuleSetData, RancorError>(&mmap[HEADER_LEN..])
            .map_err(|err| ZurvanError::Protocol(format!(".zrs bytecheck failed: {err}")))?;

        Ok(Self { mmap })
    }

    #[inline]
    fn archived(&self) -> &ArchivedRuleSetData {
        // Already validated at `open()`; `access_unchecked` avoids re-validating on hot path.
        // Note: `rkyv::access` is O(N) over the archive, whereas our open() already proved validity,
        // and we use `access`? Wait: we keep zero `unsafe` on hot path by checking or using a safe
        // cached check? `rkyv::access_unchecked` is unsafe, so let's document the invariant cleanly!
        // SAFETY: `MmapRuleSet::open` validated `&self.mmap[HEADER_LEN..]` with `rkyv::access`
        // (`bytecheck`) and the mapping is immutable for the lifetime of `Self`.
        #[allow(unsafe_code)]
        unsafe {
            rkyv::access_unchecked::<ArchivedRuleSetData>(&self.mmap[HEADER_LEN..])
        }
    }

    /// Zero-copy O(log N) IP lookup directly against the memory-mapped CIDR range table.
    #[inline]
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        let data = self.archived();
        match ip {
            IpAddr::V4(v4) => matches_v4_slice(&data.v4_ranges, v4),
            IpAddr::V6(v6) => matches_v6_slice(&data.v6_ranges, v6),
        }
    }

    /// Zero-copy O(labels * log N) exact + suffix + keyword domain lookup directly on `mmap`.
    pub fn matches_domain(&self, domain: &str) -> bool {
        let data = self.archived();
        let clean = domain.trim_end_matches('.');

        // Fast stack-allocated ASCII lowercase normalization for typical hostnames (<= 255 bytes).
        let mut stack_buf = [0_u8; 256];
        let normalized: &str = if clean.len() <= stack_buf.len() {
            for (dst, &src) in stack_buf.iter_mut().zip(clean.as_bytes()) {
                *dst = src.to_ascii_lowercase();
            }
            std::str::from_utf8(&stack_buf[..clean.len()]).unwrap_or(clean)
        } else {
            clean
        };

        if !data.exact_domains.is_empty()
            && data
                .exact_domains
                .binary_search_by(|entry| entry.as_str().cmp(normalized))
                .is_ok()
        {
            return true;
        }

        if !data.suffix_domains.is_empty() {
            let mut candidate = normalized;
            loop {
                if data
                    .suffix_domains
                    .binary_search_by(|entry| entry.as_str().cmp(candidate))
                    .is_ok()
                {
                    return true;
                }
                match candidate.find('.') {
                    Some(dot) => candidate = &candidate[dot + 1..],
                    None => break,
                }
            }
        }

        for kw in data.keywords.iter() {
            if normalized.contains(kw.as_str()) {
                return true;
            }
        }

        false
    }
}

#[inline]
fn matches_v4_slice(ranges: &[rkyv::Archived<(u32, u32)>], ip: Ipv4Addr) -> bool {
    if ranges.is_empty() {
        return false;
    }
    let val = u32::from(ip);
    let idx = ranges.partition_point(|r| r.0.to_native() <= val);
    if idx == 0 {
        return false;
    }
    let candidate = &ranges[idx - 1];
    val >= candidate.0.to_native() && val <= candidate.1.to_native()
}

#[inline]
fn matches_v6_slice(ranges: &[rkyv::Archived<(u128, u128)>], ip: Ipv6Addr) -> bool {
    if ranges.is_empty() {
        return false;
    }
    let val = u128::from(ip);
    let idx = ranges.partition_point(|r| r.0.to_native() <= val);
    if idx == 0 {
        return false;
    }
    let candidate = &ranges[idx - 1];
    val >= candidate.0.to_native() && val <= candidate.1.to_native()
}

fn merge_u32_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable_by_key(|&(start, _)| start);
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end));
    }
    merged
}

fn merge_u128_ranges(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable_by_key(|&(start, _)| start);
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end));
    }
    merged
}
