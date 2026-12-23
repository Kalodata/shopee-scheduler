use std::{
    error::Error as StdError,
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Version};
use wreq::{
    Client, Proxy,
    header::OrigHeaderMap,
    redirect, retry,
    tls::{TlsInfo, session::LruTlsSessionCache, trust::CertStore},
};

use crate::profiles::TlsProfile;

const MAX_SHARD_CLIENTS: usize = 8;
const MAX_IN_FLIGHT_PER_SHARD: usize = 4;
const MAX_TRANSPORT_RETRIES: usize = 3;

/// Configuration for [`ShopeeTlsClient`].
#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub profile: TlsProfile,
    pub proxy: Option<String>,
    pub interface: Option<String>,
    pub dns_overrides: Vec<(String, String)>,
    pub verify: bool,
    pub ca_pem: Option<Vec<u8>>,
    /// `None` => ALPN `[h2, http/1.1]`, `Some(true)` => HTTP/2 only, `Some(false)` => HTTP/1.1 only.
    pub http2: Option<bool>,
    /// `None` => follow profile default, `Some(true)` => force extension permutation, `Some(false)` => force fixed order.
    pub permute_extensions: Option<bool>,
    pub timeout_secs: f64,
    pub connect_timeout_secs: f64,
    pub pool_idle_timeout_secs: f64,
    pub pool_max_idle_per_host: usize,
    pub session_cache_capacity: usize,
    pub tcp_nodelay: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            profile: TlsProfile::Cronet102Perm,
            proxy: None,
            interface: None,
            dns_overrides: Vec::new(),
            verify: true,
            ca_pem: None,
            http2: None,
            permute_extensions: None,
            timeout_secs: 15.0,
            connect_timeout_secs: 10.0,
            pool_idle_timeout_secs: 90.0,
            pool_max_idle_per_host: 16,
            session_cache_capacity: 128,
            tcp_nodelay: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TlsResponse {
    pub status_code: u16,
    pub url: String,
    pub http_version: String,
    pub headers: Vec<(String, String)>,
    pub content: Vec<u8>,
    pub remote_addr: Option<String>,
    pub peer_cert_len: Option<usize>,
    pub elapsed_ms: f64,
}

fn shared_runtime() -> Result<&'static tokio::runtime::Runtime, String> {
    static RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    let res = RUNTIME.get_or_init(|| {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(4, 16))
            .unwrap_or(4);
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .thread_name("shopee-tls-rt")
            .enable_all()
            .build()
            .map_err(|e| format!("failed to build shared tokio runtime: {e}"))
    });
    match res {
        Ok(rt) => Ok(rt),
        Err(e) => Err(e.clone()),
    }
}

struct ClientSlot {
    client: RwLock<Option<Client>>,
    init_lock: Mutex<()>,
    in_flight: AtomicUsize,
    generation: AtomicU64,
}

impl ClientSlot {
    fn new_empty() -> Self {
        Self {
            client: RwLock::new(None),
            init_lock: Mutex::new(()),
            in_flight: AtomicUsize::new(0),
            generation: AtomicU64::new(0),
        }
    }

    fn new_initialized(client: Client) -> Self {
        Self {
            client: RwLock::new(Some(client)),
            init_lock: Mutex::new(()),
            in_flight: AtomicUsize::new(0),
            generation: AtomicU64::new(1),
        }
    }

    fn get_if_initialized(&self) -> Option<(Client, u64)> {
        let guard = self.client.read().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .map(|c| (c.clone(), self.generation.load(Ordering::Acquire)))
    }

    fn try_acquire_under(&self, limit: usize) -> Option<(Client, u64)> {
        let client_and_gen = self.get_if_initialized()?;
        let mut cur = self.in_flight.load(Ordering::Acquire);
        loop {
            if cur >= limit {
                return None;
            }
            match self.in_flight.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(client_and_gen),
                Err(actual) => cur = actual,
            }
        }
    }

    fn force_acquire(&self, client: Client, slot_gen: u64) -> (Client, u64) {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        (client, slot_gen)
    }

    fn get_or_init(
        &self,
        config: &ClientConfig,
        session_cache: &Arc<LruTlsSessionCache>,
    ) -> Result<(Client, u64), String> {
        if let Some(existing) = self.get_if_initialized() {
            return Ok(existing);
        }
        let _init_guard = self.init_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = self.get_if_initialized() {
            return Ok(existing);
        }
        let built = build_wreq_client(config, session_cache.clone())?;
        let new_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let mut write_guard = self.client.write().unwrap_or_else(|e| e.into_inner());
        *write_guard = Some(built.clone());
        Ok((built, new_gen))
    }

    fn rebuild_if_matching(
        &self,
        expected_gen: u64,
        config: &ClientConfig,
        session_cache: &Arc<LruTlsSessionCache>,
    ) {
        if self.generation.load(Ordering::Acquire) != expected_gen {
            return;
        }
        let _init_guard = self.init_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.generation.load(Ordering::Acquire) != expected_gen {
            return;
        }
        if let Ok(rebuilt) = build_wreq_client(config, session_cache.clone()) {
            let mut write_guard = self.client.write().unwrap_or_else(|e| e.into_inner());
            *write_guard = Some(rebuilt);
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
    }
}

struct SlotLease<'a> {
    idx: usize,
    slot: &'a ClientSlot,
    client: Client,
    slot_gen: u64,
}

impl Drop for SlotLease<'_> {
    fn drop(&mut self) {
        self.slot.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

fn build_wreq_client(
    config: &ClientConfig,
    session_cache: Arc<LruTlsSessionCache>,
) -> Result<Client, String> {
    let emulation = config
        .profile
        .build_emulation_with_options(config.http2, config.permute_extensions);
    let timeout = Duration::from_secs_f64(config.timeout_secs.max(0.1));
    let connect_timeout = Duration::from_secs_f64(config.connect_timeout_secs.max(0.1));
    let pool_idle = Duration::from_secs_f64(config.pool_idle_timeout_secs.max(1.0));

    let mut builder = Client::builder()
        .emulation(emulation)
        .redirect(redirect::Policy::none())
        .retry(retry::Policy::never())
        .cookie_store(false)
        .gzip(true)
        .deflate(true)
        .brotli(true)
        .zstd(true)
        .tls_info(true)
        .tls_cert_verification(config.verify)
        .tls_verify_hostname(config.verify)
        .tls_session_cache(session_cache)
        .timeout(timeout)
        .connect_timeout(connect_timeout)
        .pool_idle_timeout(pool_idle)
        .pool_max_idle_per_host(config.pool_max_idle_per_host.max(8))
        .tcp_nodelay(config.tcp_nodelay);

    match config.http2 {
        Some(true) => {
            builder = builder.http2_only();
        }
        Some(false) => {
            builder = builder.http1_only();
        }
        None => {}
    }

    if let Some(ref pem) = config.ca_pem {
        let store = CertStore::from_pem_stack(pem.as_slice())
            .map_err(|e| format!("invalid CA PEM stack: {e}"))?;
        builder = builder.tls_cert_store(store);
    }

    if let Some(ref proxy_url) = config.proxy {
        let trimmed = proxy_url.trim();
        if !trimmed.is_empty() {
            let p = Proxy::all(trimmed).map_err(|e| format!("invalid proxy '{trimmed}': {e}"))?;
            builder = builder.proxy(p);
        } else {
            builder = builder.no_proxy();
        }
    } else {
        builder = builder.no_proxy();
    }

    if let Some(ref iface) = config.interface {
        let trimmed = iface.trim();
        if !trimmed.is_empty() {
            builder = builder.interface(trimmed.to_string());
        }
    }

    if !config.dns_overrides.is_empty() {
        use std::collections::HashMap;
        use std::net::{IpAddr, SocketAddr};
        let mut grouped: HashMap<String, Vec<SocketAddr>> = HashMap::new();
        for (domain, addr_str) in &config.dns_overrides {
            let d = domain.trim().to_string();
            let a = addr_str.trim();
            if d.is_empty() || a.is_empty() {
                continue;
            }
            let sock_addr: SocketAddr = if let Ok(sa) = a.parse::<SocketAddr>() {
                sa
            } else if let Ok(ip) = a.parse::<IpAddr>() {
                SocketAddr::new(ip, 443)
            } else {
                return Err(format!("invalid dns_override address '{a}' for '{d}'"));
            };
            grouped.entry(d).or_default().push(sock_addr);
        }
        for (domain, addrs) in grouped {
            builder = builder.resolve_to_addrs(domain, addrs);
        }
    }

    builder
        .build()
        .map_err(|e| format!("failed to build wreq client: {e}"))
}

#[derive(Clone, Copy)]
struct RetryDecision {
    retry: bool,
    recycle_slot: bool,
}

fn classify_transport_error_chain(
    is_connect: bool,
    is_timeout: bool,
    err_chain: &str,
    is_idempotent: bool,
) -> RetryDecision {
    let lower = err_chain.to_ascii_lowercase();
    if is_timeout
        || lower.contains("operation timed out")
        || lower.contains("timed out")
        || lower.contains("deadline")
    {
        return RetryDecision {
            retry: false,
            recycle_slot: false,
        };
    }

    if lower.contains("certificate verify failed")
        || lower.contains("unknown issuer")
        || lower.contains("self-signed")
        || lower.contains("hostname mismatch")
        || lower.contains("invalid peer certificate")
    {
        return RetryDecision {
            retry: false,
            recycle_slot: false,
        };
    }

    let slot_broken = lower.contains("dispatch task is gone")
        || lower.contains("runtime dropped the dispatch task")
        || lower.contains("broken pipe")
        || lower.contains("connection reset")
        || lower.contains("unexpected eof")
        || lower.contains("early eof")
        || lower.contains("stream closed")
        || lower.contains("connection closed")
        || lower.contains("channel closed")
        || lower.contains("not a result of an error")
        || lower.contains("proxy connect")
        || lower.contains("connection error");

    let safe_any_method = is_connect
        || lower.contains("dispatch task is gone")
        || lower.contains("runtime dropped the dispatch task")
        || lower.contains("connection was not ready")
        || lower.contains("alpn upgraded to http/2")
        || lower.contains("client error (canceled)")
        || lower.contains("not a result of an error")
        || lower.contains("refused_stream")
        || lower.contains("refused stream")
        || lower.contains("proxy connect");

    let retry =
        safe_any_method || (is_idempotent && (slot_broken || lower.contains("incomplete message")));
    RetryDecision {
        retry,
        recycle_slot: slot_broken,
    }
}

fn classify_transport_error(
    err: &wreq::Error,
    err_chain: &str,
    is_idempotent: bool,
) -> RetryDecision {
    classify_transport_error_chain(err.is_connect(), err.is_timeout(), err_chain, is_idempotent)
}

/// Persistent BoringSSL + HTTP/2 client backed by a shared `tokio` runtime and sharded `wreq` pools.
pub struct ShopeeTlsClient {
    slots: Vec<ClientSlot>,
    rr_cursor: AtomicUsize,
    session_cache: Arc<LruTlsSessionCache>,
    config: ClientConfig,
}

/// Headers that `okhttp3/internal/http2/Http2Codec.java` skips in HTTP/2 requests.
fn is_http2_skipped_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "connection"
            | "host"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "transfer-encoding"
            | "encoding"
            | "upgrade"
    )
}

fn format_error_chain(err: &dyn StdError) -> String {
    let mut out = err.to_string();
    let mut cur = err.source();
    while let Some(cause) = cur {
        out.push_str(" | caused by: ");
        out.push_str(&cause.to_string());
        cur = cause.source();
    }
    out
}

fn format_http_version(ver: Version) -> &'static str {
    if ver == Version::HTTP_2 {
        "HTTP/2.0"
    } else if ver == Version::HTTP_11 {
        "HTTP/1.1"
    } else if ver == Version::HTTP_10 {
        "HTTP/1.0"
    } else if ver == Version::HTTP_3 {
        "HTTP/3.0"
    } else {
        "HTTP/1.1"
    }
}

impl ShopeeTlsClient {
    pub fn new(config: ClientConfig) -> Result<Self, String> {
        // Ensure shared tokio runtime initializes cleanly before building clients.
        let _ = shared_runtime()?;
        let session_cache = Arc::new(LruTlsSessionCache::new(
            config.session_cache_capacity.max(1),
        ));
        let first_client = build_wreq_client(&config, session_cache.clone())?;
        let mut slots = Vec::with_capacity(MAX_SHARD_CLIENTS);
        slots.push(ClientSlot::new_initialized(first_client));
        for _ in 1..MAX_SHARD_CLIENTS {
            slots.push(ClientSlot::new_empty());
        }

        Ok(Self {
            slots,
            rr_cursor: AtomicUsize::new(0),
            session_cache,
            config,
        })
    }

    pub fn profile_name(&self) -> &'static str {
        self.config.profile.name()
    }

    fn acquire_slot(&self, exclude_idx: Option<usize>) -> Result<SlotLease<'_>, String> {
        let count = self.slots.len();
        // 1) Low-concurrency / sequential path: atomically reserve lowest-index slot under per-shard limit.
        for (idx, slot) in self.slots.iter().enumerate() {
            if Some(idx) == exclude_idx {
                continue;
            }
            if let Some((client, slot_gen)) = slot.try_acquire_under(MAX_IN_FLIGHT_PER_SHARD) {
                return Ok(SlotLease {
                    idx,
                    slot,
                    client,
                    slot_gen,
                });
            }
        }

        // 2) Spill to next uninitialized shard and atomically reserve a permit under MAX_IN_FLIGHT_PER_SHARD.
        for (idx, slot) in self.slots.iter().enumerate() {
            if Some(idx) == exclude_idx {
                continue;
            }
            if slot.get_if_initialized().is_none() {
                let _ = slot.get_or_init(&self.config, &self.session_cache)?;
            }
            if let Some((client, slot_gen)) = slot.try_acquire_under(MAX_IN_FLIGHT_PER_SHARD) {
                return Ok(SlotLease {
                    idx,
                    slot,
                    client,
                    slot_gen,
                });
            }
        }

        // 3) All shards are busy (>= 4 in-flight): pick least-loaded shard with rotating tie-break.
        let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % count;
        let mut best_idx = None;
        let mut best_load = usize::MAX;
        for offset in 0..count {
            let idx = (start + offset) % count;
            if Some(idx) == exclude_idx && count > 1 {
                continue;
            }
            let load = self.slots[idx].in_flight.load(Ordering::Acquire);
            if load < best_load {
                best_load = load;
                best_idx = Some(idx);
            }
        }
        let chosen = best_idx.unwrap_or(0);
        let slot = &self.slots[chosen];
        let (init_client, init_gen) = slot.get_or_init(&self.config, &self.session_cache)?;
        let (client, slot_gen) = slot.force_acquire(init_client, init_gen);
        Ok(SlotLease {
            idx: chosen,
            slot,
            client,
            slot_gen,
        })
    }

    pub fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
        timeout_secs: Option<f64>,
    ) -> Result<TlsResponse, String> {
        let method_upper = method.trim().to_ascii_uppercase();
        let parsed_method = Method::from_bytes(method_upper.as_bytes())
            .map_err(|e| format!("invalid HTTP method '{method}': {e}"))?;
        let is_idempotent = matches!(
            parsed_method,
            Method::GET | Method::HEAD | Method::OPTIONS | Method::DELETE | Method::PUT
        );

        let mut header_map = HeaderMap::new();
        let mut orig_headers = OrigHeaderMap::new();
        let skip_h2_forbidden = !matches!(self.config.http2, Some(false));

        for (raw_name, raw_val) in headers {
            let trimmed_name = raw_name.trim();
            if trimmed_name.is_empty() {
                continue;
            }
            let lower = trimmed_name.to_ascii_lowercase();
            if skip_h2_forbidden && is_http2_skipped_header(&lower) {
                continue;
            }
            let name = HeaderName::from_bytes(lower.as_bytes())
                .map_err(|e| format!("invalid header name '{trimmed_name}': {e}"))?;
            let value = HeaderValue::from_str(raw_val)
                .map_err(|e| format!("invalid header value for '{trimmed_name}': {e}"))?;
            header_map.append(name, value);
            orig_headers.insert(trimmed_name.to_string());
        }

        let runtime = shared_runtime()?;
        let url_owned = url.to_string();
        let body_bytes = body.map(Bytes::copy_from_slice);
        let effective_timeout = Duration::from_secs_f64(
            timeout_secs.unwrap_or(self.config.timeout_secs).max(0.1),
        );

        runtime.block_on(async move {
            let started = Instant::now();
            let mut exclude_idx: Option<usize> = None;

            for attempt in 0..=MAX_TRANSPORT_RETRIES {
                let remaining = effective_timeout.saturating_sub(started.elapsed());
                if remaining < Duration::from_millis(50) {
                    return Err(format!(
                        "request failed ({url_owned}): operation timed out"
                    ));
                }

                let lease = self.acquire_slot(exclude_idx)?;
                let slot_idx = lease.idx;
                let slot = lease.slot;
                let slot_gen = lease.slot_gen;

                let mut rb = lease
                    .client
                    .request(parsed_method.clone(), &url_owned)
                    .headers(header_map.clone())
                    .orig_headers(orig_headers.clone())
                    .timeout(remaining);

                if let Some(ref payload) = body_bytes {
                    rb = rb.body(payload.clone());
                }

                let resp = match rb.send().await {
                    Ok(resp) => resp,
                    Err(e) => {
                        let chain = format_error_chain(&e);
                        let decision = classify_transport_error(&e, &chain, is_idempotent);
                        if decision.recycle_slot {
                            slot.rebuild_if_matching(slot_gen, &self.config, &self.session_cache);
                        }
                        if decision.retry
                            && attempt < MAX_TRANSPORT_RETRIES
                            && effective_timeout.saturating_sub(started.elapsed())
                                > Duration::from_millis(100)
                        {
                            exclude_idx = Some(slot_idx);
                            continue;
                        }
                        return Err(format!("request failed ({url_owned}): {chain}"));
                    }
                };

                let status_code = resp.status().as_u16();
                let final_url = resp.uri().to_string();
                let http_version = format_http_version(resp.version()).to_string();
                let remote_addr = resp.remote_addr().map(|a| a.to_string());
                let peer_cert_len = resp
                    .extensions()
                    .get::<TlsInfo>()
                    .and_then(|t| t.peer_certificate())
                    .map(|c| c.len());

                let mut out_headers = Vec::with_capacity(resp.headers().len());
                for (k, v) in resp.headers().iter() {
                    let val_str = String::from_utf8_lossy(v.as_bytes()).into_owned();
                    out_headers.push((k.as_str().to_string(), val_str));
                }

                let bytes = match resp.bytes().await {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        let chain = format_error_chain(&e);
                        let decision = classify_transport_error(&e, &chain, is_idempotent);
                        if decision.recycle_slot {
                            slot.rebuild_if_matching(slot_gen, &self.config, &self.session_cache);
                        }
                        if decision.retry
                            && attempt < MAX_TRANSPORT_RETRIES
                            && effective_timeout.saturating_sub(started.elapsed())
                                > Duration::from_millis(100)
                        {
                            exclude_idx = Some(slot_idx);
                            continue;
                        }
                        return Err(format!(
                            "failed reading response body ({url_owned}): {chain}"
                        ));
                    }
                };
                let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

                return Ok(TlsResponse {
                    status_code,
                    url: final_url,
                    http_version,
                    headers: out_headers,
                    content: bytes.to_vec(),
                    remote_addr,
                    peer_cert_len,
                    elapsed_ms,
                });
            }

            Err(format!("request failed ({url_owned}): retries exhausted"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_classification_respects_idempotency_and_timeouts() {
        // GOAWAY(NO_ERROR) and dispatch-gone are safe to retry even for POST
        let goaway = classify_transport_error_chain(
            false,
            false,
            "client error (SendRequest) | caused by: http2 error | caused by: connection error received: not a result of an error",
            false,
        );
        assert!(goaway.retry && goaway.recycle_slot);

        let dispatch_gone = classify_transport_error_chain(
            false,
            false,
            "client error (SendRequest) | caused by: dispatch task is gone | caused by: runtime dropped the dispatch task",
            false,
        );
        assert!(dispatch_gone.retry && dispatch_gone.recycle_slot);

        // Broken pipe retries for GET but NOT for non-idempotent POST
        let get_eof = classify_transport_error_chain(
            false,
            false,
            "client error (SendRequest) | caused by: connection error | caused by: stream closed because of a broken pipe",
            true,
        );
        assert!(get_eof.retry && get_eof.recycle_slot);

        let post_eof = classify_transport_error_chain(
            false,
            false,
            "client error (SendRequest) | caused by: connection error | caused by: stream closed because of a broken pipe",
            false,
        );
        assert!(!post_eof.retry && post_eof.recycle_slot);

        // Timeouts and TLS cert failures must never retry
        let timed_out = classify_transport_error_chain(false, true, "operation timed out", true);
        assert!(!timed_out.retry && !timed_out.recycle_slot);

        let cert_err = classify_transport_error_chain(
            true,
            false,
            "tls error: certificate verify failed",
            true,
        );
        assert!(!cert_err.retry && !cert_err.recycle_slot);
    }

    #[test]
    fn slot_scheduler_pins_low_concurrency_and_spills_past_four() {
        let client = ShopeeTlsClient::new(ClientConfig {
            verify: false,
            timeout_secs: 1.5,
            ..Default::default()
        })
        .unwrap();

        let l1 = client.acquire_slot(None).unwrap();
        let l2 = client.acquire_slot(None).unwrap();
        let l3 = client.acquire_slot(None).unwrap();
        let l4 = client.acquire_slot(None).unwrap();
        assert_eq!((l1.idx, l2.idx, l3.idx, l4.idx), (0, 0, 0, 0));

        // 5th concurrent lease spills to slot 1 while first 4 are held
        let l5 = client.acquire_slot(None).unwrap();
        assert_eq!(l5.idx, 1);

        // Once all 4 on slot 0 release, sequential request returns to slot 0
        drop((l1, l2, l3, l4));
        let l6 = client.acquire_slot(None).unwrap();
        assert_eq!(l6.idx, 0);
    }
}
