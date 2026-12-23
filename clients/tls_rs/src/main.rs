use std::{
    env,
    io::{Read, Write},
    net::TcpListener,
    thread,
};

use shopee_tls_rs::{ClientConfig, ShopeeTlsClient, TlsProfile};

fn parse_client_hello(raw: &[u8]) -> serde_json::Value {
    if raw.len() < 43 || raw[0] != 0x16 {
        return serde_json::json!({ "error": "not a TLS ClientHello", "raw_len": raw.len() });
    }
    let mut pos = 9usize; // skip record header(5) + handshake header(4)
    if pos + 34 > raw.len() {
        return serde_json::json!({ "error": "truncated hello" });
    }
    let legacy_ver = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
    pos += 2 + 32; // version + random
    let sid_len = raw[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > raw.len() {
        return serde_json::json!({ "error": "truncated sid" });
    }
    let cs_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;
    let mut ciphers = Vec::new();
    for chunk in raw[pos..pos + cs_len].chunks_exact(2) {
        ciphers.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    pos += cs_len;
    let comp_len = raw[pos] as usize;
    pos += 1 + comp_len;
    let ext_total = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;
    let end = (pos + ext_total).min(raw.len());
    let mut exts = Vec::new();
    let mut alpn = Vec::new();
    let mut groups = Vec::new();
    let mut cert_comp = Vec::new();
    while pos + 4 <= end {
        let etype = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
        let elen = u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > end {
            break;
        }
        let body = &raw[pos..pos + elen];
        exts.push(serde_json::json!([etype, elen]));
        if etype == 10 && body.len() >= 2 {
            let glen = u16::from_be_bytes([body[0], body[1]]) as usize;
            for c in body[2..2 + glen.min(body.len() - 2)].chunks_exact(2) {
                groups.push(u16::from_be_bytes([c[0], c[1]]));
            }
        } else if etype == 16 && body.len() >= 2 {
            let mut p = 2usize;
            while p < body.len() {
                let l = body[p] as usize;
                p += 1;
                if p + l <= body.len() {
                    alpn.push(String::from_utf8_lossy(&body[p..p + l]).into_owned());
                    p += l;
                } else {
                    break;
                }
            }
        } else if etype == 27 && !body.is_empty() {
            for c in body[1..].chunks_exact(2) {
                cert_comp.push(u16::from_be_bytes([c[0], c[1]]));
            }
        }
        pos += elen;
    }
    let is_grease = |x: u16| (x & 0x0f0f) == 0x0a0a;
    let ja3_c: Vec<String> = ciphers
        .iter()
        .copied()
        .filter(|x| !is_grease(*x))
        .map(|x| x.to_string())
        .collect();
    let ja3_e: Vec<String> = exts
        .iter()
        .filter_map(|v| v[0].as_u64().map(|n| n as u16))
        .filter(|x| !is_grease(*x))
        .map(|x| x.to_string())
        .collect();
    let ja3_g: Vec<String> = groups
        .iter()
        .copied()
        .filter(|x| !is_grease(*x))
        .map(|x| x.to_string())
        .collect();
    let ja3 = format!(
        "{},{},{},{},0",
        legacy_ver,
        ja3_c.join("-"),
        ja3_e.join("-"),
        ja3_g.join("-")
    );
    serde_json::json!({
        "record_len": raw.len(),
        "ja3": ja3,
        "ciphers_hex": ciphers.iter().map(|c| format!("0x{c:04x}")).collect::<Vec<_>>(),
        "extensions": exts,
        "groups_hex": groups.iter().map(|g| format!("0x{g:04x}")).collect::<Vec<_>>(),
        "alpn": alpn,
        "cert_comp": cert_comp,
    })
}

fn capture_profile(profile_name: &str) -> Result<serde_json::Value, String> {
    let profile = TlsProfile::from_name(profile_name)?;
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let handle = thread::spawn(move || {
        let mut buf = vec![0u8; 8192];
        if let Ok((mut stream, _)) = listener.accept() {
            let n = stream.read(&mut buf).unwrap_or(0);
            buf.truncate(n);
            return buf;
        }
        Vec::new()
    });
    let client = ShopeeTlsClient::new(ClientConfig {
        profile,
        verify: false,
        timeout_secs: 2.0,
        connect_timeout_secs: 2.0,
        ..Default::default()
    })?;
    let _ = client.request(
        "GET",
        &format!("https://127.0.0.1:{port}/api/v4/pdp/get"),
        &[],
        None,
        Some(2.0),
    );
    let raw = handle.join().unwrap_or_default();
    Ok(parse_client_hello(&raw))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");
    match cmd {
        "loopback-verify" => {
            let mut report = serde_json::Map::new();
            for p in TlsProfile::all_names() {
                match capture_profile(p) {
                    Ok(v) => {
                        report.insert((*p).to_string(), v);
                    }
                    Err(e) => {
                        report.insert((*p).to_string(), serde_json::json!({ "error": e }));
                    }
                }
            }
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        }
        "get" | "probe" => {
            let mut profile = "cronet_102_perm".to_string();
            let mut url = String::new();
            let mut proxy: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--profile" if i + 1 < args.len() => {
                        profile = args[i + 1].clone();
                        i += 2;
                    }
                    "--proxy" if i + 1 < args.len() => {
                        proxy = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--url" if i + 1 < args.len() => {
                        url = args[i + 1].clone();
                        i += 2;
                    }
                    other if url.is_empty() && !other.starts_with("--") => {
                        url = other.to_string();
                        i += 1;
                    }
                    _ => {
                        i += 1;
                    }
                }
            }
            if url.is_empty() {
                eprintln!("usage: shopee_tls probe [--profile NAME] [--proxy URL] --url URL");
                std::process::exit(2);
            }
            let prof = TlsProfile::from_name(&profile).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(2);
            });
            let client = ShopeeTlsClient::new(ClientConfig {
                profile: prof,
                proxy,
                ..Default::default()
            })
            .expect("client init");
            let resp = client
                .request("GET", &url, &[], None, None)
                .expect("request");
            let summary = serde_json::json!({
                "profile": profile,
                "status_code": resp.status_code,
                "http_version": resp.http_version,
                "remote_addr": resp.remote_addr,
                "elapsed_ms": resp.elapsed_ms,
                "body_len": resp.content.len(),
                "body_preview": String::from_utf8_lossy(&resp.content[..resp.content.len().min(300)]),
            });
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
        }
        "stdin-json" => {
            // Read JSON request object from stdin: {profile, proxy, verify, method, url, headers, body_b64/body_utf8, timeout}
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input).expect("stdin");
            let v: serde_json::Value = serde_json::from_str(&input).expect("json");
            let profile = TlsProfile::from_name(v["profile"].as_str().unwrap_or("cronet_102_perm"))
                .expect("profile");
            let client = ShopeeTlsClient::new(ClientConfig {
                profile,
                proxy: v["proxy"].as_str().map(ToString::to_string),
                verify: v["verify"].as_bool().unwrap_or(true),
                http2: v["http2"].as_bool(),
                timeout_secs: v["timeout"].as_f64().unwrap_or(15.0),
                ..Default::default()
            })
            .expect("client init");
            let method = v["method"].as_str().unwrap_or("GET");
            let url = v["url"].as_str().expect("url");
            let headers: Vec<(String, String)> = v["headers"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            Some((item[0].as_str()?.to_string(), item[1].as_str()?.to_string()))
                        })
                        .collect()
                    })
                .unwrap_or_default();
            let body = v["body"].as_str().map(|s| s.as_bytes().to_vec());
            let resp = client
                .request(method, url, &headers, body.as_deref(), None)
                .expect("request");
            let out = serde_json::json!({
                "status_code": resp.status_code,
                "url": resp.url,
                "http_version": resp.http_version,
                "headers": resp.headers,
                "remote_addr": resp.remote_addr,
                "elapsed_ms": resp.elapsed_ms,
                "text": String::from_utf8_lossy(&resp.content),
            });
            std::io::stdout()
                .write_all(serde_json::to_string(&out).unwrap().as_bytes())
                .unwrap();
        }
        _ => {
            println!("shopee_tls commands: loopback-verify | probe [--profile P] --url URL | stdin-json");
        }
    }
}
