//! Runtime SIMD / hardware cryptographic acceleration detection (`AES-NI`, `AVX2`, `ARMv8-Crypto`).

/// Detected CPU cryptographic hardware acceleration features.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareCryptoCaps {
    pub arch: &'static str,
    pub aes: bool,
    pub pclmul_or_pmull: bool,
    pub sha: bool,
    pub avx2: bool,
    pub avx512f: bool,
}

impl HardwareCryptoCaps {
    /// Probes runtime CPU features for hardware-accelerated cryptography.
    pub fn detect() -> Self {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            Self {
                arch: std::env::consts::ARCH,
                aes: std::arch::is_x86_feature_detected!("aes"),
                pclmul_or_pmull: std::arch::is_x86_feature_detected!("pclmulqdq"),
                sha: std::arch::is_x86_feature_detected!("sha"),
                avx2: std::arch::is_x86_feature_detected!("avx2"),
                avx512f: std::arch::is_x86_feature_detected!("avx512f"),
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            Self {
                arch: "aarch64",
                aes: std::arch::is_aarch64_feature_detected!("aes"),
                pclmul_or_pmull: std::arch::is_aarch64_feature_detected!("pmull"),
                sha: std::arch::is_aarch64_feature_detected!("sha2"),
                avx2: false,
                avx512f: false,
            }
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
        {
            Self {
                arch: std::env::consts::ARCH,
                aes: false,
                pclmul_or_pmull: false,
                sha: false,
                avx2: false,
                avx512f: false,
            }
        }
    }
}
