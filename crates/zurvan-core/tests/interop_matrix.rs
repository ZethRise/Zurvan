//! Phase 36: Automated Interoperability Test Matrix verifying ecosystem config import,
//! share URI roundtrips, and multi-protocol wire compatibility across Zurvan.

use std::sync::Arc;
use std::time::Duration;

use zurvan_common::{ConnectionTracker, TrackerConfig};
use zurvan_config::{
    CompatSource, ConfigFormat, convert_compat_json, parse_share_uri, serialize_config,
    to_share_uri, validate_config,
};
use zurvan_core::ZurvanEngine;
use zurvan_proto::hysteria2::{SalamanderObfuscator, decode_hy2_udp_fragment, fragment_hy2_udp};
use zurvan_proto::tuic::{encode_tuic_auth, verify_tuic_auth};
use zurvan_proto::vless::VlessAddons;
use zurvan_proto::wireguard::{
    AmneziaWgConfig, AmneziaWgObfuscator, apply_warp_reserved, strip_warp_reserved,
};

#[tokio::test]
async fn interop_matrix_xray_singbox_share_uris_and_protocol_codecs() {
    // 1. Real-world Xray-core v26 (3X-UI / Marzban style) -> canonical Zurvan -> live engine boot
    let xray_cfg = r#"{
  "inbounds": [
    { "tag": "socks-in", "port": 10808, "listen": "127.0.0.1", "protocol": "socks", "sniffing": { "enabled": true } }
  ],
  "outbounds": [
    {
      "tag": "vless-reality",
      "protocol": "vless",
      "settings": {
        "vnext": [{
          "address": "cdn.example.com",
          "port": 443,
          "users": [{ "id": "550e8400-e29b-41d4-a716-446655440000", "flow": "xtls-rprx-vision", "encryption": "none" }]
        }]
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "reality",
        "realitySettings": { "serverName": "www.example.com", "fingerprint": "chrome", "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "shortId": "1a2b" },
        "xhttpSettings": { "path": "/api", "mode": "auto" }
      }
    },
    { "tag": "direct", "protocol": "freedom" },
    { "tag": "block", "protocol": "blackhole" }
  ],
  "routing": {
    "rules": [{ "inboundTag": ["socks-in"], "domain": ["domain:lan"], "outboundTag": "direct" }]
  }
}"#;
    let xray = convert_compat_json(xray_cfg, CompatSource::Auto).unwrap();
    validate_config(&xray.config).unwrap();
    let toml_out = serialize_config(&xray.config, ConfigFormat::Toml).unwrap();
    assert!(toml_out.contains("vless-reality"));

    let tracker = ConnectionTracker::new(TrackerConfig::default());
    let engine = ZurvanEngine::start(xray.config, Arc::clone(&tracker), false)
        .await
        .unwrap();

    // 2. sing-box client config -> canonical Zurvan -> hot reload into same engine
    let sb_cfg = r#"{
  "inbounds": [
    { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890, "sniff": true }
  ],
  "outbounds": [
    { "type": "tuic", "tag": "tuic-node", "server": "tuic.example.com", "server_port": 443, "uuid": "550e8400-e29b-41d4-a716-446655440000", "password": "pw", "congestion_control": "bbr", "tls": { "enabled": true, "server_name": "tuic.example.com" } },
    { "type": "direct", "tag": "direct" }
  ],
  "route": { "final": "tuic-node" }
}"#;
    let sb = convert_compat_json(sb_cfg, CompatSource::Auto).unwrap();
    validate_config(&sb.config).unwrap();
    engine.reload(sb.config).await.unwrap();
    assert_eq!(engine.snapshot().generation, 2);
    assert_eq!(engine.shutdown(Duration::from_millis(50)).await, 0);

    // 3. Share URI matrix across all 6 schemes
    let schemes = [
        "vless://550e8400-e29b-41d4-a716-446655440000@a.example:443?security=reality&sni=a.example&pbk=PK&sid=01#vless",
        "hy2://pass@b.example:443?sni=b.example&obfs=salamander&obfs-password=op#hy2",
        "tuic://550e8400-e29b-41d4-a716-446655440000:pass@c.example:443?sni=c.example&congestion_control=bbr#tuic",
        "ss://2022-blake3-aes-256-gcm:c2VjcmV0@d.example:8388#ss2022",
        "trojan://pass@e.example:443?sni=e.example#trojan",
        "anytls://pass@f.example:443?sni=f.example#anytls",
    ];
    for uri in schemes {
        let ob = parse_share_uri(uri).unwrap();
        let re = to_share_uri(&ob).unwrap();
        assert_eq!(parse_share_uri(&re).unwrap().tag, ob.tag);
    }

    // 4. Wire-format codec sanity across VLESS, Hysteria 2, TUIC v5, WARP/AmneziaWG
    let addons = VlessAddons {
        flow: "xtls-rprx-vision".to_owned(),
        seed: vec![1, 2, 3, 4],
    };
    let decoded_addons = VlessAddons::decode(&addons.encode()).unwrap();
    assert_eq!(decoded_addons.flow, "xtls-rprx-vision");

    let sal = SalamanderObfuscator::new("interop-secret");
    let hy2_frags = fragment_hy2_udp(7, 1, "1.1.1.1:53", b"dns", 1200).unwrap();
    let obfs = sal.obfuscate(&hy2_frags[0]);
    let plain = sal.deobfuscate(&obfs).unwrap();
    let parsed_hy2 = decode_hy2_udp_fragment(&plain).unwrap();
    assert_eq!(parsed_hy2.payload.as_ref(), b"dns");

    let uuid = [0xAA_u8; 16];
    let tok = [0xBB_u8; 32];
    let tuic_frame = encode_tuic_auth(&uuid, &tok);
    verify_tuic_auth(&tuic_frame, &uuid, &tok).unwrap();

    let mut wg_pkt = vec![0x01, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
    apply_warp_reserved(&mut wg_pkt, [0x12, 0x34, 0x56]);
    assert_eq!(&wg_pkt[1..4], &[0x12, 0x34, 0x56]);
    strip_warp_reserved(&mut wg_pkt);
    assert_eq!(&wg_pkt[1..4], &[0, 0, 0]);

    let awg = AmneziaWgObfuscator::new(AmneziaWgConfig::default()).unwrap();
    let wrapped = awg.obfuscate_outbound(&wg_pkt).unwrap();
    assert_eq!(awg.deobfuscate_inbound(&wrapped).unwrap(), wg_pkt);
}
