//! Linux kernel zero-copy offloads (`splice(2)`, `kTLS`, and `io_uring`).

pub mod io_uring;
pub mod ktls;
pub mod splice;

pub use io_uring::{AdaptiveIoBackend, IoUringCapabilities, probe_io_uring_support};
pub use ktls::{KtlsCapabilities, KtlsCipher, KtlsDirection, probe_ktls_support};
pub use splice::LinuxSpliceFastPath;

/// Aggregated summary of kernel zero-copy & offload capabilities on the current host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelOffloadCaps {
    pub splice_supported: bool,
    pub ktls: KtlsCapabilities,
    pub io_uring: IoUringCapabilities,
}

impl KernelOffloadCaps {
    /// Probes all supported kernel offload capabilities on the current machine.
    pub fn detect() -> Self {
        Self {
            splice_supported: cfg!(target_os = "linux"),
            ktls: probe_ktls_support(),
            io_uring: probe_io_uring_support(),
        }
    }
}
