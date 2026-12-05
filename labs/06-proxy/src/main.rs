mod cert_store;
mod config_state;
mod pre_tls_filter;
mod prefixed_io;
mod router;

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
use hyper::header::HOST;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::ServerConfig;
use rustls::crypto::ring::{Ticketer, default_provider};
use rustls::server::{ClientHello, ResolvesServerCert, ServerSessionMemoryCache};
use rustls::sign::CertifiedKey;
use socket2::{Domain as SockDomain, Protocol, Socket, Type};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::LocalSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::cert_store::{CertEntry, CertOp};
use crate::config_state::{ConfigManager, ConfigOp, ConfigSnapshot, VersionedOp};
use crate::pre_tls_filter::{PreTlsInput, PreTlsVerdict};
use crate::prefixed_io::PrefixedStream;
use crate::router::{RouteOp, ShopConfig};

use proxy_v2::{ParseStatus, ProxyHeader};

const BIND_ADDR: &str = "127.0.0.1:8082";
const ADMIN_BIND_ADDR: &str = "127.0.0.1:9090";

const PROXY_HEADER_TIMEOUT: Duration = Duration::from_secs(3);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

const ALPN_H2: &[u8] = b"h2";
const ALPN_HTTP11: &[u8] = b"http/1.1";

/// Global lock-free state shared across all worker threads.
struct GlobalState {
    started_at: Instant,
    total_connections: AtomicU64,
    total_requests: AtomicU64,
    config: ConfigManager,
}

/// Per-connection immutable passport shared with all HTTP requests on that connection.
struct ConnContext {
    trace_id: Arc<str>,
    client_addr: SocketAddr,
    raw_sni: Arc<str>,
    ja4: Option<Arc<str>>,
    sni_shop: Option<Arc<ShopConfig>>,
    cert: Arc<CertEntry>,
    tls_version: &'static str,
}

/// Standard `rustls` certificate resolver backed by our lock-free `ConfigManager`.
/// When `None` is returned, `rustls` automatically sends a fatal `unrecognized_name (112)` alert!
struct DynamicCertResolver {
    state: Arc<GlobalState>,
}

impl std::fmt::Debug for DynamicCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicCertResolver").finish()
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;
        let snap = self.state.config.load();
        let cert = snap.certs.find_by_host(sni)?;
        Some(Arc::clone(&cert.certified_key))
    }
}

/// Local executor adapter allowing `hyper` HTTP/2 to spawn stream tasks inside `LocalSet`.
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
    req: Request<Incoming>,
    conn: Arc<ConnContext>,
    state: Arc<GlobalState>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    state.total_requests.fetch_add(1, Ordering::Relaxed);

    // 1. Extract HTTP Host (works for both HTTP/1.x `Host` header and HTTP/2 `:authority` pseudo-header!)
    let Some(host) = extract_host(&req) else {
        return Ok(text_response(
            StatusCode::BAD_REQUEST,
            "400 Bad Request: missing or invalid Host / :authority\n".to_owned(),
        ));
    };

    // 2. Security Check #1: Does the presented TLS certificate actually cover this HTTP Host?
    if !conn.cert.covers_host(host) {
        return Ok(text_response(
            StatusCode::MISDIRECTED_REQUEST,
            format!(
                "421 Misdirected Request: TLS certificate {} does not cover Host '{host}'\n",
                conn.cert.uuid
            ),
        ));
    }

    // 3. Resolve target shop by Host from the consistent snapshot
    let snap = state.config.load();
    let Some(host_shop) = snap.routes.find_by_host(host) else {
        return Ok(text_response(
            StatusCode::NOT_FOUND,
            format!("404 Unknown Shop Domain: {host}\n"),
        ));
    };

    // 4. Security Check #2: Tenant isolation (vital for shared wildcard certs like `*.horoshop.ua`!)
    if conn.sni_shop.as_ref().map(|s| s.uuid) != Some(host_shop.uuid) {
        return Ok(text_response(
            StatusCode::MISDIRECTED_REQUEST,
            format!(
                "421 Misdirected Request: SNI ({}) and Host ({host}) belong to different tenants\n",
                conn.raw_sni
            ),
        ));
    }

    // 5. Shop routing
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/hello") | (&Method::GET, "/") => {
            let body = format!(
                "hproxy L7 OK\n\
                 Config Version: {}\n\
                 Trace-ID (from hlb): {}\n\
                 Shop UUID: {}\n\
                 Cert UUID: {}\n\
                 Client IP (PROXY v2): {}\n\
                 SNI: {}\n\
                 Host: {}\n\
                 JA4: {}\n\
                 TLS: {}\n\
                 HTTP: {:?}\n",
                snap.version,
                conn.trace_id,
                host_shop.uuid,
                conn.cert.uuid,
                conn.client_addr,
                conn.raw_sni,
                host,
                conn.ja4.as_deref().unwrap_or("-"),
                conn.tls_version,
                req.version(),
            );
            Ok(text_response(StatusCode::OK, body))
        }
        _ => Ok(text_response(
            StatusCode::NOT_FOUND,
            format!("404 Not Found on shop {}\n", host_shop.uuid),
        )),
    }
}

async fn handle_connection(
    mut tcp_stream: TcpStream,
    peer_addr: SocketAddr,
    tls_acceptor: TlsAcceptor,
    state: Arc<GlobalState>,
) {
    let conn_num = state.total_connections.fetch_add(1, Ordering::Relaxed) + 1;
    let mut buf = BytesMut::with_capacity(2048);

    // =========================================================================
    // STAGE 1: Read & strip mandatory PROXY protocol v2 header from `hlb`
    // =========================================================================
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
        ProxyHeader::Local => return, // L4 TCP healthcheck from `hlb`
        ProxyHeader::Proxied {
            client_addr, tlvs, ..
        } => (client_addr, tlvs),
    };

    let trace_id: Arc<str> = tlvs
        .unique_id
        .unwrap_or_else(|| Arc::from(uuid::Uuid::new_v4().to_string()));

    let Some(raw_sni) = tlvs.authority else {
        eprintln!("[trace={trace_id} client={client_addr}] missing authority TLV from hlb");
        return;
    };

    // =========================================================================
    // STAGE 2: Early Filter (runs BEFORE any TLS parsing or crypto!)
    // =========================================================================
    let (sni_shop, cert_opt) = {
        let snap = state.config.load();
        let sni_shop = snap.routes.find_by_host(&raw_sni);

        let filter_input = PreTlsInput {
            client_ip: client_addr.ip(),
            sni: &raw_sni,
            ja4: tlvs.ja4.as_deref(),
            shop_uuid: sni_shop.as_ref().map(|s| s.uuid),
        };

        match snap.pre_tls.evaluate(&filter_input) {
            PreTlsVerdict::Allow {
                matched_shadow_rule,
            } => {
                if let Some(rule_id) = matched_shadow_rule {
                    eprintln!(
                        "[SHADOW early-filter] matched rule={rule_id} ip={} sni={raw_sni}",
                        client_addr.ip()
                    );
                }
            }
            PreTlsVerdict::Reject { rule_id } => {
                eprintln!("[trace={trace_id} client={client_addr}] dropped by rule '{rule_id}'");
                return; // Immediate silent TCP close — zero TLS bytes sent!
            }
        }

        let cert_opt = snap.certs.find_by_host(&raw_sni);
        (sni_shop, cert_opt)
    };

    // =========================================================================
    // STAGE 3: Standard TLS Handshake (emits `unrecognized_name` alert if no cert!)
    // =========================================================================
    let rewound = PrefixedStream::new(buf.freeze(), tcp_stream);

    let tls_stream = match timeout(TLS_HANDSHAKE_TIMEOUT, tls_acceptor.accept(rewound)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            eprintln!("[trace={trace_id} client={client_addr} sni={raw_sni}] TLS error: {err}");
            return;
        }
        Err(_) => {
            eprintln!(
                "[trace={trace_id} client={client_addr} sni={raw_sni}] TLS handshake timeout"
            );
            return;
        }
    };

    // Defensive check in case cert appeared/disappeared mid-handshake
    let Some(cert) = cert_opt.or_else(|| state.config.load().certs.find_by_host(&raw_sni)) else {
        return;
    };

    let (_, tls_conn) = tls_stream.get_ref();
    let is_h2 = tls_conn.alpn_protocol() == Some(ALPN_H2);
    let tls_version = match tls_conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
        _ => "unknown",
    };

    let conn_ctx = Arc::new(ConnContext {
        trace_id: Arc::clone(&trace_id),
        client_addr,
        raw_sni,
        ja4: tlvs.ja4,
        sni_shop,
        cert,
        tls_version,
    });

    // =========================================================================
    // STAGE 4: Serve HTTP/2 or HTTP/1.x depending on negotiated ALPN
    // =========================================================================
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

/// Plain HTTP internal listener for `/config_version` & `/healthz` (no PROXY v2, no TLS).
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

    // Build ONE `ServerConfig` + `TlsAcceptor` for this entire worker thread!
    // Per-worker isolated session cache -> ZERO mutex contention across CPU cores.
    let mut server_cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 & 1.3")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(DynamicCertResolver {
            state: Arc::clone(&state),
        }));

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

fn extract_host<B>(req: &Request<B>) -> Option<&str> {
    if let Some(host) = req.uri().host() {
        return Some(host);
    }
    let raw = req.headers().get(HOST)?.to_str().ok()?;
    Some(raw.split_once(':').map_or(raw, |(h, _)| h))
}

fn text_response(status: StatusCode, text: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(text)))
        .expect("static headers are always valid")
}

fn seed_sandbox_data(config: &ConfigManager) -> Result<(), Box<dyn std::error::Error>> {
    let shop_uuid = uuid::Uuid::parse_str("a0bf22c03494446fa7ab256a3d6fd3dc")?;
    let shop = ShopConfig::try_new(shop_uuid, ["example.com", "www.example.com"])?;

    let generated = rcgen::generate_simple_self_signed(vec![
        "example.com".to_owned(),
        "*.example.com".to_owned(),
    ])?;
    let cert_pem = generated.cert.pem();
    let key_pem = generated.signing_key.serialize_pem();

    let cert_uuid = uuid::Uuid::new_v4();
    let cert_entry = CertEntry::try_new(
        cert_uuid,
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        ["example.com", "*.example.com"],
    )?;

    config.apply_delta_batch(
        Some(0),
        [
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

    let config = ConfigManager::new(ConfigSnapshot::default());
    seed_sandbox_data(&config)?;

    let state = Arc::new(GlobalState {
        started_at: Instant::now(),
        total_connections: AtomicU64::new(0),
        total_requests: AtomicU64::new(0),
        config,
    });

    // Spawn lightweight background thread for admin HTTP port (:9090) & future gRPC control-plane client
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
