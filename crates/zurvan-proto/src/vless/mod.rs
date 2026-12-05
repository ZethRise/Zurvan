//! VLESS v0 wire protocol, Protobuf `Addons`, `mlkem768x25519plus` post-quantum encryption,
//! `xtls-rprx-vision` anti-TLS-in-TLS flow, and live [`VlessOutbound`].

pub mod codec;
pub mod encryption;
pub mod inbound;
pub mod outbound;
pub mod vision;
pub mod xray_enc;
pub mod xudp;

pub use codec::{
    VLESS_VERSION, VlessAddons, VlessCommand, VlessRequest, VlessResponse, VlessUserTable,
    read_vless_request, read_vless_response, write_vless_request, write_vless_response,
};
pub use encryption::{
    VlessEncryptedStream, VlessEncryptionClientConfig, VlessEncryptionServer, WireAppearance,
};
pub use inbound::{VlessInbound, VlessServerSecurity};
pub use outbound::{
    VlessClientStream, VlessOutbound, VlessOutboundConfig, VlessSecurity, VlessTransport,
};
pub use vision::{FLOW_XTLS_RPRX_VISION, VisionStream, validate_vision_transport};
pub use xray_enc::{XrayRelayKey, XrayVlessEncConfig, XrayVlessEncStream, blake3_derive_key_raw};
pub use xudp::{
    XudpFrame, XudpStatus, compute_xudp_global_id, decode_xudp_frame, encode_xudp_frame, xudp_opt,
};
