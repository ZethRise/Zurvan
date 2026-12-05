//! Outbound protocol implementations (`direct`, `block`, and future proxy outbounds).

pub mod block;
pub mod direct;

pub use block::{BlockMode, BlockOutbound, build_nxdomain_response, reject_tcp_with_rst};
pub use direct::{DirectOutbound, DirectOutboundConfig, FullConeUdpTable};
