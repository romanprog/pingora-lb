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
use hyper::header::{HOST, HeaderValue};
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
use hproxy_sandbox::pipeline::{ConnCtx, L7Ctx, L7Verdict, PreTlsVerdict, UpstreamTarget};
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

async fn handle_request(
    mut req: Request<Incoming>,
    conn: Arc<ConnCtx>,
    state: Arc<GlobalState>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    state.total_requests.fetch_add(1, Ordering::Relaxed);

    // 1. Extract & validate HTTP Host / :authority (RFC 9112)
    let Some(host_raw) = extract_host(&req) else {
        return Ok(with_security_headers(text_response(
            StatusCode::BAD_REQUEST,
            "400 Bad Request: missing, duplicate, or invalid Host / :authority\n".to_owned(),
        )));
    };
    // Copy host onto stack/small string so `req` can be mutably borrowed by the L7 pipeline.
    let host = host_raw.to_owned();

    // 2. Load lock-free snapshot & resolve fresh ShopConfig by Host
    let snap = state.config.load();
    let Some(host_shop) = snap.routes.find_by_host(&host) else {
        return Ok(with_security_headers(text_response(
            StatusCode::NOT_FOUND,
            format!("404 Unknown Shop Domain: {host}\n"),
        )));
    };

    // 3. HTTP/2 wildcard cert tenant isolation
    if conn.sni_shop_uuid != Some(host_shop.uuid) {
        return Ok(with_security_headers(text_response(
            StatusCode::MISDIRECTED_REQUEST,
            format!(
                "421 Misdirected Request: SNI ({}) and Host ({host}) belong to different tenants\n",
                conn.sni
            ),
        )));
    }

    // 4. Execute compiled Global L7 Pipeline -> Per-Shop L7 Pipeline
    let mut ctx = L7Ctx::new(&conn, host_shop.uuid, &host, true);

    if let L7Verdict::Respond(resp) = snap.global_l7.run_incoming(&mut req, &mut ctx) {
        return Ok(with_security_headers(resp));
    }

    if let L7Verdict::Respond(resp) = host_shop.l7.run_incoming(&mut req, &mut ctx) {
        return Ok(with_security_headers(resp));
    }

    // 5. Phase D: Upstream dispatch (sandbox echo inspecting pipeline output & mutated headers)
    let resp = match &ctx.upstream {
        UpstreamTarget::AtsKetama => text_response(
            StatusCode::OK,
            format!(
                "hproxy -> ATS Ketama Ring\n\
                 Config Version: {}\n\
                 Trace-ID: {}\n\
                 Shop UUID: {}\n\
                 Real Client IP: {} (trusted_cdn={})\n\
                 Flags: {:?}\n\
                 Path: {}\n\
                 X-project-uuid: {}\n\
                 X-cache-gen: {}\n\
                 X-db-master leaked?: {}\n",
                snap.version,
                conn.trace_id,
                host_shop.uuid,
                ctx.real_ip,
                conn.is_trusted_cdn,
                ctx.flags,
                req.uri().path(),
                header_str(&req, "x-project-uuid"),
                header_str(&req, "x-cache-gen"),
                req.headers().contains_key("x-db-master"),
            ),
        ),
        UpstreamTarget::Backend(backend_id) => match (req.method(), req.uri().path()) {
            (&Method::GET, "/hello") | (&Method::GET, "/") => text_response(
                StatusCode::OK,
                format!(
                    "hproxy -> Backend Pool '{backend_id}'\n\
                     Config Version: {}\n\
                     Trace-ID (from hlb): {}\n\
                     Shop UUID: {}\n\
                     TCP Peer (PROXY v2): {}\n\
                     Real Client IP: {}\n\
                     Flags: {:?}\n\
                     SNI: {}\n\
                     Host: {}\n\
                     JA4: {}\n\
                     TLS: {}\n\
                     HTTP: {:?}\n\
                     X-Bot-Whitelisted: {}\n\
                     X-db-master present: {}\n",
                    snap.version,
                    conn.trace_id,
                    host_shop.uuid,
                    conn.peer_addr,
                    ctx.real_ip,
                    ctx.flags,
                    conn.sni,
                    host,
                    conn.ja4.as_deref().unwrap_or("-"),
                    conn.tls_version,
                    req.version(),
                    header_str(&req, "x-bot-whitelisted"),
                    req.headers().contains_key("x-db-master"),
                ),
            ),
            _ => text_response(
                StatusCode::NOT_FOUND,
                format!(
                    "404 Not Found on shop {} (backend {backend_id})\n",
                    host_shop.uuid
                ),
            ),
        },
        UpstreamTarget::Unassigned => text_response(
            StatusCode::BAD_GATEWAY,
            "502 Bad Gateway: pipeline left upstream unassigned\n".to_owned(),
        ),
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

    // Seed local loopback as whitelisted? Leave external test IP 203.0.113.99 blacklisted for testing.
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
    use hproxy_sandbox::pipeline::ClientFlags;
    use hproxy_sandbox::router::ShopMode;

    fn build_test_config() -> (ConfigManager, Uuid, Uuid) {
        let mgr = ConfigManager::new(ConfigSnapshot::default());

        let active_uuid = Uuid::parse_str("a0bf22c03494446fa7ab256a3d6fd3dc").unwrap();
        let active_shop = ShopSpec::try_new(active_uuid, ["shop.example.com"], "bk-4-16-2")
            .unwrap()
            .with_headers([
                ("x-project-uuid", "a0bf22c03494446fa7ab256a3d6fd3dc"),
                ("x-cache-gen", "7"),
                ("x-custom-tenant-var", "promo-2026"),
            ])
            .unwrap();

        let maint_uuid = Uuid::parse_str("b1cf22c03494446fa7ab256a3d6fd3dc").unwrap();
        let maint_shop = ShopSpec::try_new(maint_uuid, ["maint.example.com"], "bk-4-16-2")
            .unwrap()
            .with_mode(ShopMode::Maintenance)
            .with_header("x-custom-tenant-var", "maint-shop")
            .unwrap();

        let cf_ips = IpSet::single("172.64.0.10".parse().unwrap());
        let qa_whitelist = IpSet::single("95.67.96.146".parse().unwrap());
        let bot_whitelist = IpSet::single("66.249.66.1".parse().unwrap());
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
                    op: ConfigOp::ReplaceIpWhitelist(qa_whitelist),
                },
                VersionedOp {
                    version: 3,
                    op: ConfigOp::ReplaceBotWhitelist(bot_whitelist),
                },
                VersionedOp {
                    version: 4,
                    op: ConfigOp::ReplaceIpBlacklist(blacklist),
                },
                VersionedOp {
                    version: 5,
                    op: ConfigOp::Route(RouteOp::Upsert(active_shop)),
                },
                VersionedOp {
                    version: 6,
                    op: ConfigOp::Route(RouteOp::Upsert(maint_shop)),
                },
            ],
        )
        .unwrap();

        (mgr, active_uuid, maint_uuid)
    }

    #[test]
    fn pre_tls_drops_direct_blacklisted_ip_but_allows_cloudflare_peer() {
        let (mgr, shop_uuid, _) = build_test_config();
        let snap = mgr.load();

        // 1. Direct connection from blacklisted botnet IP -> dropped before TLS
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

        // 2. Cloudflare edge IP -> allowed through Pre-TLS and flagged `is_trusted_cdn = true`
        let mut cf_conn = ConnCtx::new(
            Arc::from("trace-2"),
            "172.64.0.10:443".parse().unwrap(),
            Arc::from("shop.example.com"),
            None,
            Some(shop_uuid),
        );
        assert_eq!(snap.pre_tls.run(&mut cf_conn), PreTlsVerdict::Continue);
        assert!(cf_conn.is_trusted_cdn);
    }

    #[test]
    fn cloudflare_multiplexed_h2_blocks_blacklisted_buyer_and_allows_clean_buyer() {
        let (mgr, shop_uuid, _) = build_test_config();
        let snap = mgr.load();
        let shop = snap.routes.find_by_host("shop.example.com").unwrap();

        let mut cf_conn = ConnCtx::new(
            Arc::from("trace-cf"),
            "172.64.0.10:443".parse().unwrap(),
            Arc::from("shop.example.com"),
            None,
            Some(shop_uuid),
        );
        assert_eq!(snap.pre_tls.run(&mut cf_conn), PreTlsVerdict::Continue);

        // Stream 1 on H2 connection: blacklisted buyer via CF-Connecting-IP -> 403 at L7
        let mut bad_req = Request::builder()
            .uri("/catalog")
            .header("host", "shop.example.com")
            .header("cf-connecting-ip", "203.0.113.99")
            .body(())
            .unwrap();
        let mut bad_ctx = L7Ctx::new(&cf_conn, shop_uuid, "shop.example.com", true);
        match snap.global_l7.run(&mut bad_req, &mut bad_ctx) {
            L7Verdict::Respond(resp) => assert_eq!(resp.status(), StatusCode::FORBIDDEN),
            L7Verdict::Continue => panic!("expected 403 for blacklisted CF-Connecting-IP"),
        }

        // Stream 2 on same H2 connection: Googlebot via CF-Connecting-IP -> allowed + BOT_WHITELISTED
        let mut bot_req = Request::builder()
            .uri("/catalog")
            .header("host", "shop.example.com")
            .header("cf-connecting-ip", "66.249.66.1")
            .body(())
            .unwrap();
        let mut bot_ctx = L7Ctx::new(&cf_conn, shop_uuid, "shop.example.com", true);
        assert!(matches!(
            snap.global_l7.run(&mut bot_req, &mut bot_ctx),
            L7Verdict::Continue
        ));
        assert!(matches!(
            shop.l7.run(&mut bot_req, &mut bot_ctx),
            L7Verdict::Continue
        ));
        assert!(bot_ctx.flags.contains(ClientFlags::BOT_WHITELISTED));
        assert_eq!(header_str(&bot_req, "x-real-ip"), "66.249.66.1");
        assert_eq!(header_str(&bot_req, "x-bot-whitelisted"), "true");
    }

    #[test]
    fn dynamic_shop_headers_and_ats_vs_backend_routing_work() {
        let (mgr, shop_uuid, _) = build_test_config();
        let snap = mgr.load();
        let shop = snap.routes.find_by_host("shop.example.com").unwrap();

        let mut conn = ConnCtx::new(
            Arc::from("trace-ats"),
            "198.51.100.25:50000".parse().unwrap(),
            Arc::from("shop.example.com"),
            None,
            Some(shop_uuid),
        );
        assert_eq!(snap.pre_tls.run(&mut conn), PreTlsVerdict::Continue);

        // 1. Static CDN image -> routed to AtsKetama + receives dynamic MCP headers
        let mut img_req = Request::builder()
            .uri("/content/images/12/400x400l80nn0/shoe.webp")
            .header("host", "shop.example.com")
            .body(())
            .unwrap();
        let mut img_ctx = L7Ctx::new(&conn, shop_uuid, "shop.example.com", true);
        assert!(matches!(
            snap.global_l7.run(&mut img_req, &mut img_ctx),
            L7Verdict::Continue
        ));
        assert!(matches!(
            shop.l7.run(&mut img_req, &mut img_ctx),
            L7Verdict::Continue
        ));
        assert_eq!(img_ctx.upstream, UpstreamTarget::AtsKetama);
        assert_eq!(header_str(&img_req, "x-cache-gen"), "7");
        assert_eq!(header_str(&img_req, "x-custom-tenant-var"), "promo-2026");

        // 2. Dynamic HTML route -> routed to Backend("bk-4-16-2") + receives dynamic MCP headers
        let mut dyn_req = Request::builder()
            .uri("/shoes/")
            .header("host", "shop.example.com")
            .body(())
            .unwrap();
        let mut dyn_ctx = L7Ctx::new(&conn, shop_uuid, "shop.example.com", true);
        assert!(matches!(
            snap.global_l7.run(&mut dyn_req, &mut dyn_ctx),
            L7Verdict::Continue
        ));
        assert!(matches!(
            shop.l7.run(&mut dyn_req, &mut dyn_ctx),
            L7Verdict::Continue
        ));
        assert_eq!(
            dyn_ctx.upstream,
            UpstreamTarget::Backend(Arc::from("bk-4-16-2"))
        );
        assert_eq!(header_str(&dyn_req, "x-custom-tenant-var"), "promo-2026");
    }

    #[test]
    fn whitelisted_qa_bypasses_maintenance_and_denied_paths_block_internal_endpoints() {
        let (mgr, _, maint_uuid) = build_test_config();
        let snap = mgr.load();
        let maint_shop = snap.routes.find_by_host("maint.example.com").unwrap();

        // Public visitor gets 503 on maintenance shop
        let pub_conn = ConnCtx::new(
            Arc::from("trace-pub"),
            "198.51.100.77:50000".parse().unwrap(),
            Arc::from("maint.example.com"),
            None,
            Some(maint_uuid),
        );
        let mut pub_req = Request::builder().uri("/").body(()).unwrap();
        let mut pub_ctx = L7Ctx::new(&pub_conn, maint_uuid, "maint.example.com", true);
        assert!(matches!(
            snap.global_l7.run(&mut pub_req, &mut pub_ctx),
            L7Verdict::Continue
        ));
        match maint_shop.l7.run(&mut pub_req, &mut pub_ctx) {
            L7Verdict::Respond(resp) => assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE),
            L7Verdict::Continue => panic!("expected 503 maintenance page"),
        }

        // QA whitelisted visitor bypasses 503 maintenance AND still selects backend!
        let qa_conn = ConnCtx::new(
            Arc::from("trace-qa"),
            "95.67.96.146:50000".parse().unwrap(),
            Arc::from("maint.example.com"),
            None,
            Some(maint_uuid),
        );
        let mut qa_req = Request::builder().uri("/").body(()).unwrap();
        let mut qa_ctx = L7Ctx::new(&qa_conn, maint_uuid, "maint.example.com", true);
        assert!(matches!(
            snap.global_l7.run(&mut qa_req, &mut qa_ctx),
            L7Verdict::Continue
        ));
        assert!(matches!(
            maint_shop.l7.run(&mut qa_req, &mut qa_ctx),
            L7Verdict::Continue
        ));
        assert_eq!(
            qa_ctx.upstream,
            UpstreamTarget::Backend(Arc::from("bk-4-16-2"))
        );

        // Even QA gets 403 on denied internal prefix `/Horoshop_Services/health` (case-insensitive)
        let mut denied_req = Request::builder()
            .uri("/Horoshop_Services/health")
            .body(())
            .unwrap();
        let mut denied_ctx = L7Ctx::new(&qa_conn, maint_uuid, "maint.example.com", true);
        match snap.global_l7.run(&mut denied_req, &mut denied_ctx) {
            L7Verdict::Respond(resp) => assert_eq!(resp.status(), StatusCode::FORBIDDEN),
            L7Verdict::Continue => panic!("expected 403 on denied path"),
        }
    }
}
