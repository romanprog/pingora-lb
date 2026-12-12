use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{CONTENT_TYPE, HOST, HeaderMap, HeaderValue};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::ServerConfig;
use rustls::crypto::ring::{Ticketer, default_provider};
use rustls::server::ServerSessionMemoryCache;
use socket2::{Domain as SockDomain, Protocol, Socket, Type};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::LocalSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

use hproxy_sandbox::cert_store::{CertEntry, CertOp};
use hproxy_sandbox::config_state::{ConfigManager, ConfigOp, ConfigSnapshot, VersionedOp};
use hproxy_sandbox::ip_set::IpSet;
use hproxy_sandbox::pipeline::{ConnCtx, L7Ctx, L7Verdict, PreTlsVerdict, SelectedUpstream};
use hproxy_sandbox::prefixed_io::PrefixedStream;
use hproxy_sandbox::router::{RouteOp, ShopSpec};

use proxy_v2::{ParseStatus, ProxyHeader};

const BIND_ADDR: &str = "127.0.0.1:8082";
const ADMIN_BIND_ADDR: &str = "127.0.0.1:9090";

const PROXY_HEADER_TIMEOUT: Duration = Duration::from_secs(3);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

const ALPN_H2: &[u8] = b"h2";
const ALPN_HTTP11: &[u8] = b"http/1.1";

struct GlobalState {
    started_at: Instant,
    total_connections: AtomicU64,
    total_requests: AtomicU64,
    backend_fetches: AtomicU64,
    config: Arc<ConfigManager>,
}

#[derive(Clone, Copy)]
struct LocalExec;

impl<F> hyper::rt::Executor<F> for LocalExec
where
    F: Future + 'static,
{
    fn execute(&self, fut: F) {
        tokio::task::spawn_local(fut);
    }
}

#[derive(Debug)]
enum EvalOutcome {
    Route(SelectedUpstream),
    Respond(Box<Response<Full<Bytes>>>),
}

impl EvalOutcome {
    fn respond(resp: Response<Full<Bytes>>) -> Self {
        Self::Respond(Box::new(resp))
    }

    #[cfg(test)]
    fn unwrap_route(self) -> SelectedUpstream {
        match self {
            Self::Route(u) => u,
            Self::Respond(r) => panic!("expected Route, got HTTP response {}", r.status()),
        }
    }

    #[cfg(test)]
    fn unwrap_response(self) -> Response<Full<Bytes>> {
        match self {
            Self::Respond(r) => *r,
            Self::Route(u) => panic!("expected early HTTP Response, got Route({u:?})"),
        }
    }
}

/// Evaluates the full L7 request pipeline (`pre_shop_l7` -> Tenant Lookup -> `global_l7` -> `shop.l7`).
///
/// Separated from Hyper's `Incoming` body type so unit tests can exercise the exact production
/// routing function with lightweight `Request<()>` requests!
fn evaluate_l7_request<B>(
    req: &mut Request<B>,
    conn: &ConnCtx,
    snap: &ConfigSnapshot,
) -> EvalOutcome {
    // 1. Validate HTTP Host / :authority (RFC 9112)
    let Some(host_raw) = extract_host(req) else {
        return EvalOutcome::respond(text_response(
            StatusCode::BAD_REQUEST,
            "400 Bad Request: missing, duplicate, or invalid Host / :authority\n".to_owned(),
        ));
    };
    let host = host_raw.to_owned();
    let mut ctx = L7Ctx::new(conn, &host, true);

    // 2. Pre-Shop Global L7 (`RealIpFilter` -> `DeniedPathsFilter` -> `AcmeTechRouteFilter`)
    match snap.pre_shop_l7.run(req, &mut ctx) {
        L7Verdict::Continue => {}
        L7Verdict::Respond(resp) => return EvalOutcome::Respond(resp),
        L7Verdict::Route(upstream) => return EvalOutcome::Route(upstream),
    }

    // 3. Resolve fresh ShopConfig by Host & enforce HTTP/2 wildcard cert tenant isolation
    let Some(host_shop) = snap.routes.find_by_host(&host) else {
        return EvalOutcome::respond(text_response(
            StatusCode::NOT_FOUND,
            format!("404 Unknown Shop Domain: {host}\n"),
        ));
    };

    if conn.sni_shop_uuid != Some(host_shop.uuid) {
        return EvalOutcome::respond(text_response(
            StatusCode::MISDIRECTED_REQUEST,
            format!(
                "421 Misdirected Request: SNI ({}) and Host ({host}) belong to different tenants\n",
                conn.sni
            ),
        ));
    }
    ctx.shop_uuid = Some(host_shop.uuid);

    // 4. Post-Shop Global L7 Protections (`L7BlacklistFilter`, future GeoIP / RateLimits / Captcha)
    match snap.global_l7.run(req, &mut ctx) {
        L7Verdict::Continue => {}
        L7Verdict::Respond(resp) => return EvalOutcome::Respond(resp),
        L7Verdict::Route(upstream) => return EvalOutcome::Route(upstream),
    }

    // 5. Per-Shop Compiled L7 Pipeline (`StaticPage` -> `AtsRoute` -> `SetHeaders` -> `ApiV2` -> `LongRunning` -> `ResponseCache` -> `DefaultBackend`)
    match host_shop.l7.run(req, &mut ctx) {
        L7Verdict::Route(upstream) => EvalOutcome::Route(upstream),
        L7Verdict::Respond(resp) => EvalOutcome::Respond(resp),
        L7Verdict::Continue => EvalOutcome::respond(text_response(
            StatusCode::BAD_GATEWAY,
            "502 Bad Gateway: shop pipeline finished without selecting an upstream\n".to_owned(),
        )),
    }
}

fn dispatch_sandbox_upstream<B>(
    req: &Request<B>,
    upstream: SelectedUpstream,
    conn: &ConnCtx,
    snap_version: u64,
    backend_fetches: &AtomicU64,
) -> Response<Full<Bytes>> {
    match upstream {
        SelectedUpstream::TechMcpApi => text_response(
            StatusCode::OK,
            format!(
                "hproxy -> TechMcpApi (mcp-api:8088)\n\
                 Path: {}\n\
                 X-Real-IP: {}\n",
                req.uri().path(),
                header_str(req, "x-real-ip"),
            ),
        ),
        SelectedUpstream::AtsCdn {
            shop_uuid,
            cache_generation,
        } => text_response(
            StatusCode::OK,
            format!(
                "hproxy -> ATS Ketama Ring\n\
                 Config Version: {snap_version}\n\
                 Shop UUID: {shop_uuid}\n\
                 Cache Gen: {cache_generation}\n\
                 Path: {}\n\
                 X-project-uuid: {}\n\
                 X-cache-gen: {}\n\
                 X-db-master leaked?: {}\n",
                req.uri().path(),
                header_str(req, "x-project-uuid"),
                header_str(req, "x-cache-gen"),
                req.headers().contains_key("x-db-master"),
            ),
        ),
        SelectedUpstream::Backend { pool_id, policy } => {
            backend_fetches.fetch_add(1, Ordering::Relaxed);
            match (req.method(), req.uri().path()) {
                (&Method::GET, "/hello")
                | (&Method::GET, "/")
                | (&Method::GET, "/api/v2")
                | (&Method::GET, _) => text_response(
                    StatusCode::OK,
                    format!(
                        "hproxy -> Backend Pool '{pool_id}' (policy={policy:?})\n\
                         Config Version: {snap_version}\n\
                         Trace-ID: {}\n\
                         Path: {}\n\
                         X-Real-IP: {}\n\
                         X-Whitelisted: {}\n\
                         X-db-master present: {}\n",
                        conn.trace_id,
                        req.uri().path(),
                        header_str(req, "x-real-ip"),
                        header_str(req, "x-whitelisted"),
                        req.headers().contains_key("x-db-master"),
                    ),
                ),
                _ => text_response(
                    StatusCode::NOT_FOUND,
                    format!("404 Not Found on backend {pool_id}\n"),
                ),
            }
        }
        SelectedUpstream::CachedBackend {
            pool_id,
            cache,
            cache_key,
            ttl,
        } => {
            let fetch_no = backend_fetches.fetch_add(1, Ordering::Relaxed) + 1;
            let body = Bytes::from(format!(
                "<html><body>Cached HTML from '{pool_id}' (origin_fetch=#{fetch_no}, path={})</body></html>\n",
                req.uri().path()
            ));
            let mut origin_headers = HeaderMap::new();
            origin_headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            // Simulate origin cookie that `store_and_sanitize` must strip before caching!
            origin_headers.insert(
                "set-cookie",
                HeaderValue::from_static("PHPSESSID=secret123"),
            );

            cache.store_and_sanitize(cache_key, StatusCode::OK, origin_headers, body, ttl)
        }
    }
}

async fn handle_request(
    mut req: Request<Incoming>,
    conn: Arc<ConnCtx>,
    state: Arc<GlobalState>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    state.total_requests.fetch_add(1, Ordering::Relaxed);
    let snap = state.config.load();

    let resp = match evaluate_l7_request(&mut req, &conn, &snap) {
        EvalOutcome::Route(upstream) => {
            dispatch_sandbox_upstream(&req, upstream, &conn, snap.version, &state.backend_fetches)
        }
        EvalOutcome::Respond(early_resp) => *early_resp,
    };

    Ok(with_security_headers(resp))
}

async fn handle_connection(
    mut tcp_stream: TcpStream,
    peer_addr: SocketAddr,
    tls_acceptor: TlsAcceptor,
    state: Arc<GlobalState>,
) {
    let conn_num = state.total_connections.fetch_add(1, Ordering::Relaxed) + 1;
    let mut buf = BytesMut::with_capacity(2048);

    // STAGE 1: Read & strip mandatory PROXY protocol v2 header from `hlb`
    let proxy_hdr = match timeout(
        PROXY_HEADER_TIMEOUT,
        read_proxy_v2_header(&mut tcp_stream, &mut buf),
    )
    .await
    {
        Ok(Ok(hdr)) => hdr,
        Ok(Err(err)) => {
            eprintln!("[conn #{conn_num} from {peer_addr}] PROXY v2 error: {err}");
            return;
        }
        Err(_) => {
            eprintln!("[conn #{conn_num} from {peer_addr}] PROXY v2 timeout");
            return;
        }
    };

    let (client_addr, tlvs) = match proxy_hdr {
        ProxyHeader::Local => return,
        ProxyHeader::Proxied {
            client_addr, tlvs, ..
        } => (client_addr, tlvs),
    };

    let trace_id: Arc<str> = tlvs
        .unique_id
        .unwrap_or_else(|| Arc::from(Uuid::new_v4().to_string()));

    let Some(tlv_sni) = tlvs.authority else {
        eprintln!("[trace={trace_id} client={client_addr}] missing authority TLV from hlb");
        return;
    };

    // Normalize SNI to ASCII lowercase once (zero allocation when already lowercase)
    let sni: Arc<str> = if tlv_sni.bytes().any(|b| b.is_ascii_uppercase()) {
        Arc::from(tlv_sni.to_ascii_lowercase())
    } else {
        tlv_sni
    };

    // STAGE 2: Compiled Pre-TLS Pipeline (runs BEFORE any TLS parsing or crypto!)
    let mut conn_ctx = {
        let snap = state.config.load();
        let sni_shop_uuid = snap.routes.find_by_host(&sni).map(|s| s.uuid);
        let mut conn_ctx = ConnCtx::new(
            Arc::clone(&trace_id),
            client_addr,
            Arc::clone(&sni),
            tlvs.ja4,
            sni_shop_uuid,
        );

        match snap.pre_tls.run(&mut conn_ctx) {
            PreTlsVerdict::Continue => {
                if let Some(rule_id) = &conn_ctx.matched_shadow_rule {
                    eprintln!(
                        "[SHADOW pre-tls] matched rule={rule_id} ip={} sni={sni}",
                        client_addr.ip()
                    );
                }
            }
            PreTlsVerdict::Reject { reason } => {
                eprintln!("[trace={trace_id} client={client_addr}] pre-tls drop: '{reason}'");
                return;
            }
        }

        conn_ctx
    };

    // STAGE 3: Standard TLS Handshake
    let rewound = PrefixedStream::new(buf.freeze(), tcp_stream);

    let tls_stream = match timeout(TLS_HANDSHAKE_TIMEOUT, tls_acceptor.accept(rewound)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            eprintln!("[trace={trace_id} client={client_addr} sni={sni}] TLS error: {err}");
            return;
        }
        Err(_) => {
            eprintln!("[trace={trace_id} client={client_addr} sni={sni}] TLS handshake timeout");
            return;
        }
    };

    let (_, tls_conn) = tls_stream.get_ref();

    // Guard against parser differentials between `hlb` TLV SNI and `rustls` ClientHello SNI
    if !tls_conn
        .server_name()
        .is_some_and(|rustls_sni| rustls_sni.eq_ignore_ascii_case(&sni))
    {
        eprintln!(
            "[WARN trace={trace_id} client={client_addr}] SNI mismatch: hlb='{sni}' vs rustls='{:?}'",
            tls_conn.server_name()
        );
        return;
    }

    let is_h2 = tls_conn.alpn_protocol() == Some(ALPN_H2);
    conn_ctx.tls_version = match tls_conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
        _ => "unknown",
    };

    let conn_ctx = Arc::new(conn_ctx);

    // STAGE 4: Serve HTTP/2 or HTTP/1.x depending on negotiated ALPN
    let io = TokioIo::new(tls_stream);
    let service = service_fn(move |req| {
        let conn_ctx = Arc::clone(&conn_ctx);
        let state = Arc::clone(&state);
        handle_request(req, conn_ctx, state)
    });

    let res = if is_h2 {
        http2::Builder::new(LocalExec)
            .serve_connection(io, service)
            .await
    } else {
        http1::Builder::new().serve_connection(io, service).await
    };

    if let Err(err) = res {
        eprintln!("[trace={trace_id} client={client_addr}] HTTP error: {err}");
    }
}

async fn run_admin_server(admin_addr: SocketAddr, state: Arc<GlobalState>) -> io::Result<()> {
    let listener = TcpListener::bind(admin_addr).await?;
    println!("Admin HTTP server listening on http://{admin_addr}");

    loop {
        let (stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => continue,
        };
        let state = Arc::clone(&state);

        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req: Request<Incoming>| {
                let state = Arc::clone(&state);
                async move {
                    let resp = match (req.method(), req.uri().path()) {
                        (&Method::GET, "/config_version") => {
                            let ver = state.config.load().version;
                            let uptime = state.started_at.elapsed().as_secs();
                            let conns = state.total_connections.load(Ordering::Relaxed);
                            let reqs = state.total_requests.load(Ordering::Relaxed);
                            text_response(
                                StatusCode::OK,
                                format!(
                                    "version={ver}\nuptime_secs={uptime}\nconnections={conns}\nrequests={reqs}\n"
                                ),
                            )
                        }
                        (&Method::GET, "/healthz") => {
                            text_response(StatusCode::OK, "ok\n".to_owned())
                        }
                        _ => text_response(StatusCode::NOT_FOUND, "404 Not Found\n".to_owned()),
                    };
                    Ok::<_, Infallible>(resp)
                }
            });
            let _ = http1::Builder::new().serve_connection(io, svc).await;
        });
    }
}

async fn read_proxy_v2_header(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
) -> Result<ProxyHeader, String> {
    loop {
        match proxy_v2::parse(buf) {
            Ok(ParseStatus::Complete { value, consumed }) => {
                let _ = buf.split_to(consumed);
                return Ok(value);
            }
            Ok(ParseStatus::Incomplete { min_needed }) => {
                if min_needed > buf.capacity() {
                    buf.reserve(min_needed - buf.len());
                }
                let n = stream
                    .read_buf(buf)
                    .await
                    .map_err(|e| format!("socket read error: {e}"))?;
                if n == 0 {
                    return Err("EOF before PROXY v2 header completed".into());
                }
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn bind_reuseport_listener(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => SockDomain::IPV4,
        SocketAddr::V6(_) => SockDomain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(4096)?;
    Ok(socket.into())
}

fn run_worker(
    worker_id: usize,
    bind_addr: SocketAddr,
    shared_ticketer: Arc<dyn rustls::server::ProducesTickets>,
    state: Arc<GlobalState>,
) -> io::Result<()> {
    let std_listener = bind_reuseport_listener(bind_addr)?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    let local = LocalSet::new();

    let mut server_cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 & 1.3")
        .with_no_client_auth()
        .with_cert_resolver(state.config.clone());

    server_cfg.session_storage = ServerSessionMemoryCache::new(2048);
    server_cfg.ticketer = shared_ticketer;
    server_cfg.alpn_protocols = vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()];

    let tls_acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    local.block_on(&rt, async move {
        let listener = TcpListener::from_std(std_listener)?;
        println!("Worker #{worker_id} listening on {bind_addr} (SO_REUSEPORT)");

        loop {
            let (tcp_stream, peer_addr) = match listener.accept().await {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("Worker #{worker_id} accept error: {e}");
                    continue;
                }
            };
            let _ = tcp_stream.set_nodelay(true);

            let conn_acceptor = tls_acceptor.clone();
            let conn_state = Arc::clone(&state);

            tokio::task::spawn_local(async move {
                handle_connection(tcp_stream, peer_addr, conn_acceptor, conn_state).await;
            });
        }
    })
}

fn strip_port(authority: &str) -> Option<&str> {
    if authority.starts_with('[') {
        return None;
    }

    let host = match authority.split_once(':') {
        Some((h, port)) => {
            if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err() {
                return None;
            }
            h
        }
        None => authority,
    };

    if host.is_empty() { None } else { Some(host) }
}

fn extract_host<B>(req: &Request<B>) -> Option<&str> {
    let mut host_iter = req.headers().get_all(HOST).iter();
    let header_host = match host_iter.next() {
        Some(raw) => {
            if host_iter.next().is_some() {
                return None;
            }
            Some(strip_port(raw.to_str().ok()?)?)
        }
        None => None,
    };

    let uri_host = match req.uri().host() {
        Some(h) if h.is_empty() || h.starts_with('[') => return None,
        Some(h) => Some(h),
        None => None,
    };

    match (uri_host, header_host) {
        (Some(u), Some(h)) => u.eq_ignore_ascii_case(h).then_some(u),
        (Some(u), None) => Some(u),
        (None, Some(h)) => Some(h),
        (None, None) => None,
    }
}

fn header_str<'a, B>(req: &'a Request<B>, name: &str) -> &'a str {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
}

fn with_security_headers(mut resp: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
    let headers = resp.headers_mut();
    headers.insert(
        "strict-transport-security",
        HeaderValue::from_static("max-age=31536000; includeSubDomains; preload"),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    resp
}

fn text_response(status: StatusCode, text: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(text)))
        .expect("static headers are always valid")
}

fn seed_sandbox_data(config: &ConfigManager) -> Result<(), Box<dyn std::error::Error>> {
    let shop_uuid = Uuid::parse_str("a0bf22c03494446fa7ab256a3d6fd3dc")?;
    let shop = ShopSpec::try_new(shop_uuid, ["example.com", "www.example.com"], "bk-4-16-2")?
        .with_api_v2_backend("bk-4-16-2-api-v2")
        .with_cache_generation(3)
        .with_headers([
            ("x-project-uuid", "a0bf22c03494446fa7ab256a3d6fd3dc"),
            ("x-cache-gen", "3"),
            (
                "x-db-master",
                "mysql://a0bf22c0:secret@mysql-a:3306/a0bf22c0",
            ),
        ])?;

    let generated = rcgen::generate_simple_self_signed(vec![
        "example.com".to_owned(),
        "*.example.com".to_owned(),
    ])?;
    let cert_pem = generated.cert.pem();
    let key_pem = generated.signing_key.serialize_pem();

    let cert_uuid = Uuid::new_v4();
    let cert_entry = CertEntry::try_new(
        cert_uuid,
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        ["example.com", "*.example.com"],
    )?;

    let blacklist = IpSet::single("203.0.113.99".parse()?);
    let cloudflare = IpSet::single("172.64.0.10".parse()?);

    config.apply_delta_batch(
        Some(0),
        [
            VersionedOp {
                version: 100_038,
                op: ConfigOp::ReplaceCloudflareIps(cloudflare),
            },
            VersionedOp {
                version: 100_039,
                op: ConfigOp::ReplaceIpBlacklist(blacklist),
            },
            VersionedOp {
                version: 100_040,
                op: ConfigOp::Route(RouteOp::Upsert(shop)),
            },
            VersionedOp {
                version: 100_041,
                op: ConfigOp::Cert(CertOp::Upsert(cert_entry)),
            },
            VersionedOp {
                version: 100_042,
                op: ConfigOp::VersionUpdateOnly,
            },
        ],
    )?;

    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_addr: SocketAddr = BIND_ADDR.parse()?;
    let admin_addr: SocketAddr = ADMIN_BIND_ADDR.parse()?;
    let num_workers: usize = std::env::var("HPROXY_WORKERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);

    let config = Arc::new(ConfigManager::new(ConfigSnapshot::default()));
    seed_sandbox_data(&config)?;

    let state = Arc::new(GlobalState {
        started_at: Instant::now(),
        total_connections: AtomicU64::new(0),
        total_requests: AtomicU64::new(0),
        backend_fetches: AtomicU64::new(0),
        config,
    });

    {
        let admin_state = Arc::clone(&state);
        std::thread::Builder::new()
            .name("hproxy-admin".to_owned())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("failed to build admin runtime");
                if let Err(e) = rt.block_on(run_admin_server(admin_addr, admin_state)) {
                    eprintln!("Admin server error: {e}");
                }
            })?;
    }

    let shared_ticketer = Ticketer::new()?;

    let mut handles = Vec::with_capacity(num_workers);
    for worker_id in 0..num_workers {
        let worker_ticketer = Arc::clone(&shared_ticketer);
        let worker_state = Arc::clone(&state);

        let handle = std::thread::Builder::new()
            .name(format!("hproxy-w{worker_id}"))
            .spawn(move || {
                if let Err(e) = run_worker(worker_id, bind_addr, worker_ticketer, worker_state) {
                    eprintln!("Worker #{worker_id} exited with error: {e}");
                }
            })?;
        handles.push(handle);
    }

    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hproxy_sandbox::filters::response_cache::FB_BOT_USER_AGENT;
    use hproxy_sandbox::pipeline::RoutePolicy;
    use hproxy_sandbox::router::{RouteError, ShopMode};

    fn build_test_config() -> (ConfigManager, Uuid, Uuid, Uuid) {
        let mgr = ConfigManager::new(ConfigSnapshot::default());

        let active_uuid = Uuid::parse_str("a0bf22c03494446fa7ab256a3d6fd3dc").unwrap();
        let active_shop = ShopSpec::try_new(active_uuid, ["shop.example.com"], "bk-4-16-2")
            .unwrap()
            .with_api_v2_backend("bk-4-16-2-api-v2")
            .with_cache_generation(7)
            .with_headers([
                ("x-project-uuid", "a0bf22c03494446fa7ab256a3d6fd3dc"),
                ("x-cache-gen", "7"),
                ("x-db-master", "mysql://u:secret@db:3306/shop"),
            ])
            .unwrap();

        let maint_uuid = Uuid::parse_str("b1cf22c03494446fa7ab256a3d6fd3dc").unwrap();
        let maint_shop = ShopSpec::try_new(maint_uuid, ["maint.example.com"], "bk-4-16-2")
            .unwrap()
            .with_mode(ShopMode::Maintenance)
            .with_header("x-db-master", "mysql://u:secret@db:3306/maint")
            .unwrap();

        let blocked_uuid = Uuid::parse_str("c2df22c03494446fa7ab256a3d6fd3dc").unwrap();
        let blocked_shop = ShopSpec::try_new(blocked_uuid, ["blocked.example.com"], "bk-4-16-2")
            .unwrap()
            .with_mode(ShopMode::Blocked);

        let cf_ips = IpSet::single("172.64.0.10".parse().unwrap());
        // Unified single whitelist (QA + official bots)
        let whitelist = IpSet::from_ranges(
            vec![
                (
                    u32::from("95.67.96.146".parse::<std::net::Ipv4Addr>().unwrap()),
                    u32::from("95.67.96.146".parse::<std::net::Ipv4Addr>().unwrap()),
                ),
                (
                    u32::from("66.249.66.1".parse::<std::net::Ipv4Addr>().unwrap()),
                    u32::from("66.249.66.1".parse::<std::net::Ipv4Addr>().unwrap()),
                ),
            ],
            vec![],
        )
        .unwrap();
        let blacklist = IpSet::single("203.0.113.99".parse().unwrap());

        mgr.apply_delta_batch(
            Some(0),
            [
                VersionedOp {
                    version: 1,
                    op: ConfigOp::ReplaceCloudflareIps(cf_ips),
                },
                VersionedOp {
                    version: 2,
                    op: ConfigOp::ReplaceIpWhitelist(whitelist),
                },
                VersionedOp {
                    version: 3,
                    op: ConfigOp::ReplaceIpBlacklist(blacklist),
                },
                VersionedOp {
                    version: 4,
                    op: ConfigOp::Route(RouteOp::Upsert(active_shop)),
                },
                VersionedOp {
                    version: 5,
                    op: ConfigOp::Route(RouteOp::Upsert(maint_shop)),
                },
                VersionedOp {
                    version: 6,
                    op: ConfigOp::Route(RouteOp::Upsert(blocked_shop)),
                },
            ],
        )
        .unwrap();

        (mgr, active_uuid, maint_uuid, blocked_uuid)
    }

    #[test]
    fn shop_spec_rejects_reserved_edge_headers() {
        let uuid = Uuid::new_v4();
        let err = ShopSpec::try_new(uuid, ["shop.example.com"], "bk-1")
            .unwrap()
            .with_header("X-Real-IP", "1.2.3.4")
            .unwrap_err();
        assert!(matches!(err, RouteError::ReservedEdgeHeader { .. }));
    }

    #[test]
    fn pre_tls_and_cloudflare_h2_multiplexed_blacklist_work() {
        let (mgr, shop_uuid, _, _) = build_test_config();
        let snap = mgr.load();

        // Direct blacklisted IP -> dropped before TLS
        let mut bad_conn = ConnCtx::new(
            Arc::from("trace-1"),
            "203.0.113.99:51234".parse().unwrap(),
            Arc::from("shop.example.com"),
            None,
            Some(shop_uuid),
        );
        assert!(matches!(
            snap.pre_tls.run(&mut bad_conn),
            PreTlsVerdict::Reject { .. }
        ));

        // Cloudflare peer -> passes Pre-TLS; Stream 1 blacklisted buyer gets 403, Stream 2 whitelisted passes
        let mut cf_conn = ConnCtx::new(
            Arc::from("trace-cf"),
            "172.64.0.10:443".parse().unwrap(),
            Arc::from("shop.example.com"),
            None,
            Some(shop_uuid),
        );
        assert_eq!(snap.pre_tls.run(&mut cf_conn), PreTlsVerdict::Continue);

        let mut bad_req = Request::builder()
            .uri("/catalog")
            .header("host", "shop.example.com")
            .header("cf-connecting-ip", "203.0.113.99")
            .body(())
            .unwrap();
        let err_resp = evaluate_l7_request(&mut bad_req, &cf_conn, &snap).unwrap_response();
        assert_eq!(err_resp.status(), StatusCode::FORBIDDEN);

        let mut wl_req = Request::builder()
            .uri("/catalog")
            .header("host", "shop.example.com")
            .header("cf-connecting-ip", "66.249.66.1")
            .body(())
            .unwrap();
        let upstream = evaluate_l7_request(&mut wl_req, &cf_conn, &snap).unwrap_route();
        assert!(matches!(upstream, SelectedUpstream::Backend { .. }));
        assert_eq!(header_str(&wl_req, "x-real-ip"), "66.249.66.1");
        assert_eq!(header_str(&wl_req, "x-whitelisted"), "true");
    }

    #[test]
    fn acme_tech_route_bypasses_unknown_or_blocked_shops() {
        let (mgr, _, _, blocked_uuid) = build_test_config();
        let snap = mgr.load();

        // Even on a Blocked shop (429), `/.well-known/acme-challenge/*` routes to `TechMcpApi`!
        let conn = ConnCtx::new(
            Arc::from("trace-acme"),
            "198.51.100.10:50000".parse().unwrap(),
            Arc::from("blocked.example.com"),
            None,
            Some(blocked_uuid),
        );
        let mut acme_req = Request::builder()
            .uri("/.well-known/acme-challenge/mcp-check-12345")
            .header("host", "blocked.example.com")
            .body(())
            .unwrap();
        let upstream = evaluate_l7_request(&mut acme_req, &conn, &snap).unwrap_route();
        assert!(matches!(upstream, SelectedUpstream::TechMcpApi));

        // Normal path on Blocked shop -> 429
        let mut normal_req = Request::builder()
            .uri("/")
            .header("host", "blocked.example.com")
            .body(())
            .unwrap();
        let blocked_resp = evaluate_l7_request(&mut normal_req, &conn, &snap).unwrap_response();
        assert_eq!(blocked_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn ats_isolates_db_secrets_and_api_v2_and_long_running_routes_select_exact_upstreams() {
        let (mgr, shop_uuid, _, _) = build_test_config();
        let snap = mgr.load();

        let mut conn = ConnCtx::new(
            Arc::from("trace-routes"),
            "198.51.100.25:50000".parse().unwrap(),
            Arc::from("shop.example.com"),
            None,
            Some(shop_uuid),
        );
        assert_eq!(snap.pre_tls.run(&mut conn), PreTlsVerdict::Continue);

        // 1. Static CDN image -> exits at Step 2 (`AtsRouteFilter`) BEFORE `SetHeadersFilter`!
        let mut img_req = Request::builder()
            .uri("/content/images/12/400x400l80nn0/shoe.webp")
            .header("host", "shop.example.com")
            .body(())
            .unwrap();
        let upstream = evaluate_l7_request(&mut img_req, &conn, &snap).unwrap_route();
        assert!(matches!(
            upstream,
            SelectedUpstream::AtsCdn {
                cache_generation: 7,
                ..
            }
        ));
        assert_eq!(header_str(&img_req, "x-cache-gen"), "7");
        assert!(
            !img_req.headers().contains_key("x-db-master"),
            "DB credentials must NEVER be attached to ATS CDN requests"
        );

        // 2. `/api/v2/orders` -> routes to `bk-4-16-2-api-v2` WITH `x-db-master`
        let mut v2_req = Request::builder()
            .uri("/api/v2/orders")
            .header("host", "shop.example.com")
            .body(())
            .unwrap();
        match evaluate_l7_request(&mut v2_req, &conn, &snap).unwrap_route() {
            SelectedUpstream::Backend { pool_id, policy } => {
                assert_eq!(pool_id.as_ref(), "bk-4-16-2-api-v2");
                assert_eq!(policy, RoutePolicy::STANDARD);
            }
            other => panic!("expected api-v2 backend, got {other:?}"),
        }
        assert!(v2_req.headers().contains_key("x-db-master"));

        // 3. Boundary check: `/api/v20/foo` must NOT hit `api-v2`, falls through to main `bk-4-16-2`
        let mut v20_req = Request::builder()
            .uri("/api/v20/foo")
            .header("host", "shop.example.com")
            .body(())
            .unwrap();
        match evaluate_l7_request(&mut v20_req, &conn, &snap).unwrap_route() {
            SelectedUpstream::Backend { pool_id, .. } => {
                assert_eq!(pool_id.as_ref(), "bk-4-16-2");
            }
            other => panic!("expected main backend, got {other:?}"),
        }

        // 4. Long-running route `/priceListImport/run` -> `bk-4-16-2` with `LONG_RUNNING` policy
        let mut lr_req = Request::builder()
            .uri("/priceListImport/run")
            .header("host", "shop.example.com")
            .body(())
            .unwrap();
        match evaluate_l7_request(&mut lr_req, &conn, &snap).unwrap_route() {
            SelectedUpstream::Backend { pool_id, policy } => {
                assert_eq!(pool_id.as_ref(), "bk-4-16-2");
                assert_eq!(policy, RoutePolicy::LONG_RUNNING);
            }
            other => panic!("expected long-running backend, got {other:?}"),
        }
    }

    #[test]
    fn response_cache_filter_misses_to_cached_backend_then_serves_ram_hit_without_origin() {
        let (mgr, shop_uuid, _, _) = build_test_config();
        let snap = mgr.load();
        let backend_fetches = AtomicU64::new(0);

        let conn = ConnCtx::new(
            Arc::from("trace-cache"),
            "198.51.100.40:50000".parse().unwrap(),
            Arc::from("shop.example.com"),
            None,
            Some(shop_uuid),
        );

        // 1st Facebook crawler request -> Cache MISS -> returns `SelectedUpstream::CachedBackend`
        let mut fb_req1 = Request::builder()
            .method(Method::GET)
            .uri("/nike-air-max/")
            .header("host", "shop.example.com")
            .header("user-agent", FB_BOT_USER_AGENT)
            .body(())
            .unwrap();
        let upstream1 = evaluate_l7_request(&mut fb_req1, &conn, &snap).unwrap_route();
        assert!(matches!(upstream1, SelectedUpstream::CachedBackend { .. }));
        assert!(fb_req1.headers().contains_key("x-db-master"));

        let resp1 =
            dispatch_sandbox_upstream(&fb_req1, upstream1, &conn, snap.version, &backend_fetches);
        assert_eq!(resp1.status(), StatusCode::OK);
        assert_eq!(backend_fetches.load(Ordering::Relaxed), 1);
        assert!(!resp1.headers().contains_key("set-cookie"));
        assert_eq!(
            resp1.headers().get("cache-control").unwrap(),
            "private, no-store"
        );

        // 2nd Facebook crawler request to same URL -> Cache HIT directly in `ResponseCacheFilter`!
        let mut fb_req2 = Request::builder()
            .method(Method::GET)
            .uri("/nike-air-max/")
            .header("host", "shop.example.com")
            .header("user-agent", FB_BOT_USER_AGENT)
            .body(())
            .unwrap();
        let hit_resp = evaluate_l7_request(&mut fb_req2, &conn, &snap).unwrap_response();
        assert_eq!(hit_resp.status(), StatusCode::OK);
        assert_eq!(
            backend_fetches.load(Ordering::Relaxed),
            1,
            "origin backend must NOT be called on RAM cache HIT"
        );

        // Static CDN image requested by Facebook crawler STILL goes to ATS, never RAM micro-cache!
        let mut fb_img_req = Request::builder()
            .method(Method::GET)
            .uri("/content/images/1/photo.jpg")
            .header("host", "shop.example.com")
            .header("user-agent", FB_BOT_USER_AGENT)
            .body(())
            .unwrap();
        let img_upstream = evaluate_l7_request(&mut fb_img_req, &conn, &snap).unwrap_route();
        assert!(matches!(img_upstream, SelectedUpstream::AtsCdn { .. }));
    }

    #[test]
    fn whitelisted_qa_bypasses_maintenance_and_denied_paths_block_internal_endpoints() {
        let (mgr, _, maint_uuid, _) = build_test_config();
        let snap = mgr.load();

        // Public visitor gets 503 on maintenance shop
        let pub_conn = ConnCtx::new(
            Arc::from("trace-pub"),
            "198.51.100.77:50000".parse().unwrap(),
            Arc::from("maint.example.com"),
            None,
            Some(maint_uuid),
        );
        let mut pub_req = Request::builder()
            .uri("/")
            .header("host", "maint.example.com")
            .body(())
            .unwrap();
        let resp = evaluate_l7_request(&mut pub_req, &pub_conn, &snap).unwrap_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Whitelisted QA visitor bypasses 503 maintenance and routes to Backend
        let qa_conn = ConnCtx::new(
            Arc::from("trace-qa"),
            "95.67.96.146:50000".parse().unwrap(),
            Arc::from("maint.example.com"),
            None,
            Some(maint_uuid),
        );
        let mut qa_req = Request::builder()
            .uri("/")
            .header("host", "maint.example.com")
            .body(())
            .unwrap();
        let upstream = evaluate_l7_request(&mut qa_req, &qa_conn, &snap).unwrap_route();
        assert!(matches!(upstream, SelectedUpstream::Backend { .. }));

        // Denied internal path `/Horoshop_Services/health` returns 403 even for QA
        let mut denied_req = Request::builder()
            .uri("/Horoshop_Services/health")
            .header("host", "maint.example.com")
            .body(())
            .unwrap();
        let denied_resp = evaluate_l7_request(&mut denied_req, &qa_conn, &snap).unwrap_response();
        assert_eq!(denied_resp.status(), StatusCode::FORBIDDEN);
    }
}
