//! VLESS v0 protocol, native post-quantum `mlkem768x25519plus` encryption, and XTLS-Vision flow.

pub mod codec;
pub mod encryption;
pub mod vision;

pub use codec::{
    VLESS_VERSION, VlessAddons, VlessCommand, VlessRequest, VlessResponse, VlessUserEntry,
    VlessUserTable, read_vless_request, read_vless_response, write_vless_request,
    write_vless_response,
};
pub use encryption::{
    VlessEncryptedStream, VlessEncryptionClientConfig, VlessEncryptionServer, WireAppearance,
};
pub use vision::{
    FLOW_XTLS_RPRX_VISION, InnerTlsState, VisionCommand, VisionStream, inspect_inner_tls,
    validate_vision_transport,
};
