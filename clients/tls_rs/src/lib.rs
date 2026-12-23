pub mod client;
pub mod profiles;

#[cfg(feature = "python")]
pub mod py;

pub use client::{ClientConfig, ShopeeTlsClient, TlsResponse};
pub use profiles::TlsProfile;

#[cfg(test)]
mod tests {
    use std::{io::Read, net::TcpListener, thread};

    use super::*;

    #[test]
    fn profile_aliases_parse() {
        assert_eq!(
            TlsProfile::from_name("okhttp_shopee").unwrap(),
            TlsProfile::OkHttpShopee
        );
        assert_eq!(
            TlsProfile::from_name("okhttp_conscrypt_strict").unwrap(),
            TlsProfile::OkHttpConscryptStrict
        );
        assert_eq!(
            TlsProfile::from_name("cronet_102").unwrap(),
            TlsProfile::Cronet102
        );
        assert_eq!(
            TlsProfile::from_name("okhttp_android16").unwrap(),
            TlsProfile::OkHttpAndroid16
        );
        assert_eq!(
            TlsProfile::from_name("cronet_102_perm").unwrap(),
            TlsProfile::Cronet102Perm
        );
        assert_eq!(
            TlsProfile::from_name("cronet_124").unwrap(),
            TlsProfile::Cronet124
        );
        assert_eq!(
            TlsProfile::from_name("okhttp_cronet_perm").unwrap(),
            TlsProfile::OkHttpCronetPerm
        );
        assert_eq!(ClientConfig::default().profile, TlsProfile::Cronet102Perm);
        assert!(TlsProfile::from_name("unknown").is_err());
    }

    #[test]
    fn permuted_profiles_vary_client_hello_extension_order() {
        fn parse_ext_types(raw: &[u8]) -> Vec<u16> {
            if raw.len() < 43 || raw[0] != 0x16 {
                return Vec::new();
            }
            let mut pos = 9 + 2 + 32;
            let sid_len = raw[pos] as usize;
            pos += 1 + sid_len;
            let cs_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
            pos += 2 + cs_len;
            let comp_len = raw[pos] as usize;
            pos += 1 + comp_len;
            let ext_total = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
            pos += 2;
            let end = (pos + ext_total).min(raw.len());
            let mut exts = Vec::new();
            while pos + 4 <= end {
                let etype = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
                let elen = u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]) as usize;
                pos += 4 + elen;
                if (etype & 0x0f0f) != 0x0a0a && etype != 21 {
                    exts.push(etype);
                }
            }
            exts
        }

        for name in ["cronet_102_perm", "cronet_116", "cronet_120", "cronet_124", "okhttp_cronet_perm"] {
            let mut orders = std::collections::HashSet::new();
            for _ in 0..8 {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let port = listener.local_addr().unwrap().port();
                let handle = thread::spawn(move || {
                    let mut buf = vec![0u8; 4096];
                    if let Ok((mut sock, _)) = listener.accept() {
                        let n = sock.read(&mut buf).unwrap_or(0);
                        buf.truncate(n);
                        return buf;
                    }
                    Vec::new()
                });
                let client = ShopeeTlsClient::new(ClientConfig {
                    profile: TlsProfile::from_name(name).unwrap(),
                    dns_overrides: vec![("mall.shopee.co.th".to_string(), format!("127.0.0.1:{port}"))],
                    verify: false,
                    timeout_secs: 1.5,
                    connect_timeout_secs: 1.5,
                    ..Default::default()
                })
                .unwrap();
                let _ = client.request(
                    "GET",
                    &format!("https://mall.shopee.co.th:{port}/test"),
                    &[],
                    None,
                    Some(1.5),
                );
                let raw = handle.join().unwrap();
                assert_eq!(raw.first().copied(), Some(0x16), "missing TLS handshake for {name}");
                let exts = parse_ext_types(&raw);
                assert!(!exts.is_empty(), "empty extensions for {name}");
                orders.insert(exts);
            }
            assert!(
                orders.len() >= 3,
                "expected permuted extension orders for {name}, got {} unique orders",
                orders.len()
            );
        }

        // 固定模式（原生 *_fixed 以及任意栈显式 permute_extensions=Some(false)）必须每次握手扩展顺序完全一致
        for (name, perm_override) in [
            ("cronet_108_fixed", None),
            ("cronet_116_fixed", None),
            ("cronet_120_fixed", None),
            ("cronet_124_fixed", None),
            ("cronet_120", Some(false)),
            ("cronet_102_perm", Some(false)),
        ] {
            let mut orders = std::collections::HashSet::new();
            for _ in 0..5 {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let port = listener.local_addr().unwrap().port();
                let handle = thread::spawn(move || {
                    let mut buf = vec![0u8; 4096];
                    if let Ok((mut sock, _)) = listener.accept() {
                        let n = sock.read(&mut buf).unwrap_or(0);
                        buf.truncate(n);
                        return buf;
                    }
                    Vec::new()
                });
                let client = ShopeeTlsClient::new(ClientConfig {
                    profile: TlsProfile::from_name(name).unwrap(),
                    dns_overrides: vec![("mall.shopee.co.th".to_string(), format!("127.0.0.1:{port}"))],
                    verify: false,
                    permute_extensions: perm_override,
                    timeout_secs: 1.5,
                    connect_timeout_secs: 1.5,
                    ..Default::default()
                })
                .unwrap();
                let _ = client.request(
                    "GET",
                    &format!("https://mall.shopee.co.th:{port}/test"),
                    &[],
                    None,
                    Some(1.5),
                );
                let raw = handle.join().unwrap();
                assert_eq!(raw.first().copied(), Some(0x16), "missing TLS handshake for {name}");
                let exts = parse_ext_types(&raw);
                assert!(!exts.is_empty(), "empty extensions for {name}");
                orders.insert(exts);
            }
            assert_eq!(
                orders.len(),
                1,
                "expected fixed extension order for {name} (override={perm_override:?}), got {} unique orders",
                orders.len()
            );
        }
    }

    #[test]
    fn sni_domain_client_hello_is_517_bytes_for_cronet_and_okhttp_profiles() {
        for name in ["okhttp_cronet_tls", "cronet_102", "okhttp_android16"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let handle = thread::spawn(move || {
                let mut buf = vec![0u8; 4096];
                if let Ok((mut sock, _)) = listener.accept() {
                    let n = sock.read(&mut buf).unwrap_or(0);
                    buf.truncate(n);
                    return buf;
                }
                Vec::new()
            });
            let client = ShopeeTlsClient::new(ClientConfig {
                profile: TlsProfile::from_name(name).unwrap(),
                dns_overrides: vec![("mall.shopee.co.th".to_string(), format!("127.0.0.1:{port}"))],
                verify: false,
                timeout_secs: 1.5,
                connect_timeout_secs: 1.5,
                ..Default::default()
            })
            .unwrap();
            let _ = client.request(
                "GET",
                &format!("https://mall.shopee.co.th:{port}/test"),
                &[],
                None,
                Some(1.5),
            );
            let raw = handle.join().unwrap();
            assert_eq!(raw.first().copied(), Some(0x16), "missing TLS handshake for {name}");
            assert_eq!(raw.len(), 517, "expected 517B ClientHello with SNI for {name}");
        }
    }

    #[test]
    fn loopback_client_hello_non_empty_for_all_profiles() {
        for name in TlsProfile::all_names() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let handle = thread::spawn(move || {
                let mut buf = vec![0u8; 4096];
                if let Ok((mut sock, _)) = listener.accept() {
                    let n = sock.read(&mut buf).unwrap_or(0);
                    buf.truncate(n);
                    return buf;
                }
                Vec::new()
            });
            let client = ShopeeTlsClient::new(ClientConfig {
                profile: TlsProfile::from_name(name).unwrap(),
                verify: false,
                timeout_secs: 1.5,
                connect_timeout_secs: 1.5,
                ..Default::default()
            })
            .unwrap();
            let _ = client.request(
                "GET",
                &format!("https://127.0.0.1:{port}/test"),
                &[],
                None,
                Some(1.5),
            );
            let raw = handle.join().unwrap();
            assert!(
                raw.len() > 150 && raw[0] == 0x16,
                "invalid ClientHello for {name}: len={}",
                raw.len()
            );
        }
    }
}
