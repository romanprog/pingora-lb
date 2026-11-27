mod router;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::router::{DynamicRouter, RouteOp, RoutingTable, ShopConfig};
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::HOST;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
// Shared server state (lives for the entire lifetime of the process).
struct AppState {
    started_at: Instant,
    config_version: AtomicU64,
    total_requests: AtomicU64,
    router: DynamicRouter,
}
// The `AppState` struct is wrapped in an `Arc` (atomic reference counter) so that it can be shared across multiple tasks safely. Each task can read and update the atomic counters without needing locks, which allows for efficient concurrent access.
const BIND_ADDR: &str = "127.0.0.1:8082";

// Main handler for a single HTTP request.
// Returns Infallible as the error type since any business error is turned into a valid HTTP response (404/500).
async fn handle_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    state: Arc<AppState>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let req_num = state.total_requests.fetch_add(1, Ordering::Relaxed) + 1;

    // 1. Node-level internal endpoint (works regardless of Host header)
    if req.method() == Method::GET && req.uri().path() == "/config_version" {
        let ver = state.config_version.load(Ordering::Relaxed);
        let uptime = state.started_at.elapsed().as_secs();
        let body = format!("version={ver}\nuptime_secs={uptime}\nrequests={req_num}\n");
        return Ok(text_response(StatusCode::OK, body));
    }

    // 2. Extract Host and resolve tenant shop
    let Some(host) = extract_host(&req) else {
        return Ok(text_response(
            StatusCode::BAD_REQUEST,
            "400 Bad Request: missing or invalid Host header\n".to_owned(),
        ));
    };

    let Some(shop) = state.router.find_by_host(host) else {
        return Ok(text_response(
            StatusCode::NOT_FOUND,
            format!("404 Unknown Shop Domain: {host}\n"),
        ));
    };

    // 3. Shop-scoped routing
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/hello") | (&Method::GET, "/") => {
            let body = format!(
                "Hello from hproxy sandbox!\nShop UUID: {}\nMatched Host: {}\nYour IP: {}\nProtocol: {:?}\nRequest #: {}\n",
                shop.uuid.simple(),
                host,
                peer_addr,
                req.version(),
                req_num
            );
            Ok(text_response(StatusCode::OK, body))
        }

        _ => Ok(text_response(
            StatusCode::NOT_FOUND,
            format!("404 Path Not Found on shop {}\n", shop.uuid.simple()),
        )),
    }
}

// Helper function to pack a String into a typed hyper HTTP response.
fn text_response(status: StatusCode, text: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(text)))
        .expect("static headers are always valid")
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr: SocketAddr = BIND_ADDR.parse()?;
    let listener = TcpListener::bind(addr).await?;
    println!("Listening on http://{addr}");

    let router = DynamicRouter::new(RoutingTable::default());

    let shop_uuid = uuid::Uuid::parse_str("a0bf22c03494446fa7ab256a3d6fd3dc")?;
    let shop = ShopConfig::try_new(shop_uuid, ["Example.com", "www.example.com"])?;

    router.apply_batch([router::RouteOp::Upsert(shop)])?;

    // Wrap the state in Arc (atomic reference counter on the heap).
    let state = Arc::new(AppState {
        started_at: Instant::now(),
        config_version: AtomicU64::new(100_042),
        total_requests: AtomicU64::new(0),
        router,
    });

    loop {
        // 1. Wait for an incoming TCP connection
        let (tcp_stream, peer_addr) = listener.accept().await?;

        // Clone #1: create a new Arc pointer specifically for this TCP connection's task
        let conn_state = Arc::clone(&state);

        // Wrap the Tokio socket in an adapter understood by hyper 1.x
        let io = TokioIo::new(tcp_stream);

        // 2. Spawn a separate lightweight task (similar to a goroutine in Go) per connection
        tokio::spawn(async move {
            // service_fn is called for EVERY HTTP request within a keep-alive connection
            let service = service_fn(move |req| {
                // Clone #2: create an Arc pointer for this specific HTTP request
                let req_state = Arc::clone(&conn_state);
                handle_request(req, peer_addr, req_state)
            });

            if let Err(err) = http1::Builder::new().serve_connection(io, service).await {
                eprintln!("Connection error from {peer_addr}: {err}");
            }
        });
    }
}
fn extract_host<B>(req: &Request<B>) -> Option<&str> {
    // If the request URI has a host, return it. Otherwise, fall back to the Host header.
    if let Some(host) = req.uri().host() {
        return Some(host);
    }
    let raw = req.headers().get(HOST)?.to_str().ok()?;
    Some(raw.split_once(':').map_or(raw, |(h, _)| h))
}
