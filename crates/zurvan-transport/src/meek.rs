use zurvan_common::{Result, ZurvanError};

#[derive(Debug, Clone)]
pub struct MeekConfig {
    pub url: String,
    pub host: String,
    pub path: String,
    pub max_payload_bytes: usize,
}

impl Default for MeekConfig {
    fn default() -> Self {
        Self {
            url: "https://example.com/".to_owned(),
            host: "example.com".to_owned(),
            path: "/".to_owned(),
            max_payload_bytes: 65536,
        }
    }
}

pub fn build_meek_post_request(host: &str, path: &str, session_id: &str, body: &[u8]) -> Vec<u8> {
    let hdr = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nX-Session-Id: {session_id}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(hdr.len() + body.len());
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(body);
    out
}

pub fn parse_meek_http_response(raw: &[u8]) -> Result<Vec<u8>> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| ZurvanError::Protocol("malformed meek HTTP response".into()))?;
    let head = String::from_utf8_lossy(&raw[..sep]);
    if !head.contains(" 200 ") {
        let first = head.lines().next().unwrap_or("unknown");
        return Err(ZurvanError::Protocol(format!("meek HTTP rejected: {first}")));
    }
    Ok(raw[sep + 4..].to_vec())
}
