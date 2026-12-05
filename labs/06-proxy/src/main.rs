mod cert_store;
mod config_state;
mod pre_tls_filter;
mod prefixed_io;
mod router;

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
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
use tokio_rustls::LazyConfigAcceptor;

use crate::cert_store::{CertEntry, CertOp};
use crate::config_state::{ConfigManager, ConfigOp, ConfigSnapshot, VersionedOp};
use crate::pre_tls_filter::{PreTlsInput, PreTlsVerdict};
use crate::prefixed_io::PrefixedStream;
use crate::router::{RouteOp, ShopConfig};

use proxy_v2::{ParseStatus, ProxyHeader};

const BIND_ADDR: &str = "127.0.0.1:8082";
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
    sni_shop: Arc<ShopConfig>,
    cert: Arc<CertEntry>,
    tls_version: &'static str,
}

/// Trivial single-cert resolver used after we already looked up `CertEntry` for the connection.
#[derive(Debug)]
struct FixedCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// Local executor adapter allowing `hyper` HTTP/2 to spawn stream tasks inside `LocalSet` (`!Send` friendly, zero cross-thread atomics).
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

/// Base template owned exclusively by a single worker thread (no cross-CPU cache-line contention on session storage!).
struct WorkerTlsTemplate {
    session_cache: Arc<dyn rustls::server::StoresServerSessions>,
    ticketer: Arc<dyn rustls::server::ProducesTickets>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl WorkerTlsTemplate {
    fn build_conn_config(&self, certified_key: Arc<CertifiedKey>) -> Arc<ServerConfig> {
        let mut cfg = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()
            .expect("ring supports TLS 1.2 & 1.3")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCertResolver(certified_key)));

        cfg.session_storage = Arc::clone(&self.session_cache);
        cfg.ticketer = Arc::clone(&self.ticketer);
        cfg.alpn_protocols = vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()];

        Arc::new(cfg)
    }
}

struct HandshakeOutput {
    tls_stream: tokio_rustls::server::TlsStream<PrefixedStream<TcpStream>>,
    raw_sni: Arc<str>,
    sni_shop: Arc<ShopConfig>,
    cert: Arc<CertEntry>,
}

async fn accept_tls(
    rewound: PrefixedStream<TcpStream>,
    client_ip: IpAddr,
    tlv_authority: Option<Arc<str>>,
    tlv_ja4: Option<&str>,
    tls_template: &WorkerTlsTemplate,
    state: &GlobalState,
) -> Result<HandshakeOutput, String> {
    // 1. Read TLS ClientHello via rustls
    let start_hs = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), rewound)
        .await
        .map_err(|e| format!("TLS ClientHello error: {e}"))?;

    // 2. Prefer case-preserved SNI from `hlb` TLV, fallback to rustls ClientHello SNI
    let raw_sni: Arc<str> = match tlv_authority {
        Some(sni) => sni,
        None => start_hs
            .client_hello()
            .server_name()
            .map(Arc::from)
            .ok_or_else(|| "missing SNI in both TLV and ClientHello".to_owned())?,
    };

    // 3. Load ONE consistent configuration snapshot for Shop + Pre-TLS Filter + Certificate!
    let snap = state.config.load();

    let sni_shop = snap
        .routes
        .find_by_host(&raw_sni)
        .ok_or_else(|| format!("unknown shop SNI '{raw_sni}'"))?;

    // 4. Evaluate pre-TLS filter BEFORE spending CPU on ECDSA/RSA handshake signing
    let pre_tls_input = PreTlsInput {
        client_ip,
        sni: &raw_sni,
        ja4: tlv_ja4,
        shop_uuid: sni_shop.uuid,
    };

    match snap.pre_tls.evaluate(&pre_tls_input) {
        PreTlsVerdict::Allow {
            matched_shadow_rule,
        } => {
            if let Some(rule_id) = matched_shadow_rule {
                eprintln!("[SHADOW pre-tls] matched rule={rule_id} ip={client_ip} sni={raw_sni}");
            }
        }
        PreTlsVerdict::Reject { rule_id } => {
            return Err(format!("blocked by pre-tls rule '{rule_id}'"));
        }
    }

    let cert = snap
        .certs
        .find_by_host(&raw_sni)
        .ok_or_else(|| format!("no TLS certificate for SNI '{raw_sni}'"))?;

    // Drop the snapshot guard before awaiting network I/O so we don't pin old generations during slow handshakes
    drop(snap);

    // 5. Complete TLS handshake with this worker's isolated session cache + selected cert
    let server_cfg = tls_template.build_conn_config(Arc::clone(&cert.certified_key));
    let tls_stream = start_hs
        .into_stream(server_cfg)
        .await
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    Ok(HandshakeOutput {
        tls_stream,
        raw_sni,
        sni_shop,
        cert,
    })
}

async fn handle_request(
    req: Request<Incoming>,
    conn: Arc<ConnContext>,
    state: Arc<GlobalState>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let req_seq = state.total_requests.fetch_add(1, Ordering::Relaxed) + 1;
    let snap = state.config.load();

    // 1. Internal node endpoint
    if req.method() == Method::GET && req.uri().path() == "/config_version" {
        let ver = snap.version;
        let uptime = state.started_at.elapsed().as_secs();
        let body = format!("version={ver}\nuptime_secs={uptime}\nrequests={req_seq}\n");
        return Ok(text_response(StatusCode::OK, body));
    }

    // 2. Extract HTTP Host (works for both HTTP/1.x `Host` header and HTTP/2 `:authority` pseudo-header!)
    let Some(host) = extract_host(&req) else {
        return Ok(text_response(
            StatusCode::BAD_REQUEST,
            "400 Bad Request: missing or invalid Host / :authority\n".to_owned(),
        ));
    };

    // 3. Security Check #1: Does the presented TLS certificate actually cover this HTTP Host?
    if !conn.cert.covers_host(host) {
        return Ok(text_response(
            StatusCode::MISDIRECTED_REQUEST,
            format!(
                "421 Misdirected Request: TLS certificate {} does not cover Host '{host}'\n",
                conn.cert.uuid
            ),
        ));
    }

    // 4. Resolve target shop by Host from the consistent snapshot
    let Some(host_shop) = snap.routes.find_by_host(host) else {
        return Ok(text_response(
            StatusCode::NOT_FOUND,
            format!("404 Unknown Shop Domain: {host}\n"),
        ));
    };

    // 5. Security Check #2: Tenant isolation (vital for shared wildcard certs like `*.horoshop.ua`!)
    if host_shop.uuid != conn.sni_shop.uuid {
        return Ok(text_response(
            StatusCode::MISDIRECTED_REQUEST,
            format!(
                "421 Misdirected Request: SNI ({}) and Host ({host}) belong to different tenants\n",
                conn.raw_sni
            ),
        ));
    }

    // 6. Shop routing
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
    tls_template: RcOrArcTls,
    state: Arc<GlobalState>,
) {
    let conn_num = state.total_connections.fetch_add(1, Ordering::Relaxed) + 1;
    let mut buf = BytesMut::with_capacity(2048);

    // =========================================================================
    // STAGE 1: Read & strip PROXY protocol v2 header from `hlb`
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
        ProxyHeader::Local => {
            // L4 TCP healthcheck from `hlb` — close cleanly without errors.
            return;
        }
        ProxyHeader::Proxied {
            client_addr, tlvs, ..
        } => (client_addr, tlvs),
    };

    let trace_id: Arc<str> = tlvs
        .unique_id
        .unwrap_or_else(|| Arc::from(uuid::Uuid::new_v4().to_string()));

    // =========================================================================
    // STAGE 2: Rewind remaining TLS bytes + run LazyConfigAcceptor handshake
    // =========================================================================
    let rewound = PrefixedStream::new(buf.freeze(), tcp_stream);

    let hs = match timeout(
        TLS_HANDSHAKE_TIMEOUT,
        accept_tls(
            rewound,
            client_addr.ip(),
            tlvs.authority,
            tlvs.ja4.as_deref(),
            &tls_template,
            &state,
        ),
    )
    .await
    {
        Ok(Ok(hs)) => hs,
        Ok(Err(reason)) => {
            eprintln!("[trace={trace_id} client={client_addr}] TLS rejected: {reason}");
            return;
        }
        Err(_) => {
            eprintln!("[trace={trace_id} client={client_addr}] TLS handshake timeout");
            return;
        }
    };

    let (_, tls_conn) = hs.tls_stream.get_ref();
    let is_h2 = tls_conn.alpn_protocol() == Some(ALPN_H2);
    let tls_version = match tls_conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
        _ => "unknown",
    };

    let conn_ctx = Arc::new(ConnContext {
        trace_id: Arc::clone(&trace_id),
        client_addr,
        raw_sni: hs.raw_sni,
        ja4: tlvs.ja4,
        sni_shop: hs.sni_shop,
        cert: hs.cert,
        tls_version,
    });

    // =========================================================================
    // STAGE 3: Serve HTTP/2 or HTTP/1.x (1.1 + 1.0) depending on negotiated ALPN
    // =========================================================================
    let io = TokioIo::new(hs.tls_stream);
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

type RcOrArcTls = std::rc::Rc<WorkerTlsTemplate>;

/// Reads from `stream` until the full `PROXY v2` header arrives, then strips `consumed` bytes
/// from `buf` so index `0` points directly at the first TLS `0x16` byte!
async fn read_proxy_v2_header(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
) -> Result<ProxyHeader, String> {
    loop {
        match proxy_v2::parse(buf) {
            Ok(ParseStatus::Complete { value, consumed }) => {
                let _ = buf.split_to(consumed); // Strip PROXY v2 header in O(1)!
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

/// Creates a non-blocking TCP listener socket with `SO_REUSEPORT` so the Linux kernel
/// distributes incoming connections evenly across independent single-threaded workers.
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

    // Per-worker isolated session cache -> ZERO mutex/futex contention across CPU cores!
    let tls_template = std::rc::Rc::new(WorkerTlsTemplate {
        session_cache: ServerSessionMemoryCache::new(2048),
        ticketer: shared_ticketer,
        provider: Arc::new(default_provider()),
    });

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

            let worker_tls = std::rc::Rc::clone(&tls_template);
            let conn_state = Arc::clone(&state);

            // `spawn_local` keeps the entire connection pinned to THIS worker thread!
            tokio::task::spawn_local(async move {
                handle_connection(tcp_stream, peer_addr, worker_tls, conn_state).await;
            });
        }
    })
}

fn extract_host<B>(req: &Request<B>) -> Option<&str> {
    // HTTP/2 puts `:authority` into `req.uri().host()`; HTTP/1.x puts it in `Host` header.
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

/// Seeds initial sandbox Shop + ECDSA P-256 Certificate via transactional delta batch.
fn seed_sandbox_data(config: &ConfigManager) -> Result<(), Box<dyn std::error::Error>> {
    let shop_uuid = uuid::Uuid::parse_str("a0bf22c03494446fa7ab256a3d6fd3dc")?;
    let shop = ShopConfig::try_new(shop_uuid, ["example.com", "www.example.com"])?;

    // rcgen generates ECDSA P-256 PEM by default!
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
        Option::from(100_039),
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

    // Shared TLS 1.3 ticket rotator so session resumption works across all worker threads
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
