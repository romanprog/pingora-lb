use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use proxy_v2::{ProxyHeader, ProxyTlvs};
use tls_hello::{ClientHelloInfo, InspectStatus, MAX_CLIENT_HELLO_HANDSHAKE_BYTES};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use uuid::Uuid;

const LISTEN_ADDR: &str = "127.0.0.1:443";
const UPSTREAM_ADDR: &str = "127.0.0.1:8082";
const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PEEK_BYTES: usize = MAX_CLIENT_HELLO_HANDSHAKE_BYTES + 1024;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind(LISTEN_ADDR).await?;
    println!("proxy-v2-front listening on {LISTEN_ADDR} -> {UPSTREAM_ADDR}");

    loop {
        let (client, client_addr) = listener.accept().await?;
        let _ = client.set_nodelay(true);

        tokio::spawn(async move {
            if let Err(err) = handle_connection(client, client_addr).await {
                eprintln!("[{client_addr}] error: {err}");
            }
        });
    }
}

async fn handle_connection(
    mut client: TcpStream,
    client_addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let dest_addr = client.local_addr()?;
    let mut peek_buf = BytesMut::with_capacity(2048);

    let hello = timeout(
        CLIENT_HELLO_TIMEOUT,
        read_client_hello(&mut client, &mut peek_buf),
    )
    .await
    .map_err(|_| "TLS ClientHello timeout")??;

    let ja4 = match tls_hello::compute_ja4(&peek_buf) {
        Ok(fp) => Some(fp),
        Err(err) => {
            eprintln!("[{client_addr}] ja4 compute failed: {err}");
            None
        }
    };
    let trace_id: Arc<str> = Arc::from(Uuid::new_v4().to_string());

    let proxy_hdr = ProxyHeader::Proxied {
        client_addr,
        dest_addr,
        tlvs: ProxyTlvs {
            authority: Some(Arc::clone(&hello.sni)),
            unique_id: Some(Arc::clone(&trace_id)),
            ja4: ja4.clone(),
        },
    };
    let wire_hdr = proxy_v2::encode_to_bytes(&proxy_hdr)?;

    println!(
        "[{client_addr}] trace={trace_id} sni={} ja4={}",
        hello.sni,
        ja4.as_deref().unwrap_or("-")
    );

    let mut upstream = TcpStream::connect(UPSTREAM_ADDR).await?;
    let _ = upstream.set_nodelay(true);

    upstream.write_all(&wire_hdr).await?;
    upstream.write_all(&peek_buf).await?;

    copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

async fn read_client_hello(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
) -> Result<ClientHelloInfo, Box<dyn std::error::Error + Send + Sync>> {
    loop {
        match tls_hello::inspect_client_hello(buf)? {
            InspectStatus::Complete(info) => return Ok(info),
            InspectStatus::Incomplete { min_needed } => {
                if buf.len() >= MAX_PEEK_BYTES {
                    return Err("ClientHello exceeds max peek buffer".into());
                }
                if let Some(needed) = min_needed
                    && needed > buf.capacity()
                {
                    buf.reserve(needed.min(MAX_PEEK_BYTES).saturating_sub(buf.len()));
                }
                if stream.read_buf(buf).await? == 0 {
                    return Err("EOF before TLS ClientHello completed".into());
                }
            }
        }
    }
}
