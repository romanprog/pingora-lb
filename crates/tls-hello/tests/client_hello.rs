//! Black-box integration tests exercising only the public `tls_hello` crate API.

use std::sync::Arc;
use tls_hello::{ClientHelloInfo, HelloError, InspectStatus, inspect_client_hello};

const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const SNI_NAME_TYPE_HOST_NAME: u8 = 0x00;

fn build_client_hello_handshake(
    tls_version: [u8; 2],
    sni: Option<&[u8]>,
    dummy_padding_len: usize,
) -> Vec<u8> {
    let mut extensions = Vec::new();

    if dummy_padding_len > 0 {
        // TLS Padding extension (0x0015) simulating large Post-Quantum key share payload
        extensions.extend_from_slice(&0x0015u16.to_be_bytes());
        extensions.extend_from_slice(&u16::try_from(dummy_padding_len).unwrap().to_be_bytes());
        extensions.resize(extensions.len() + dummy_padding_len, 0x00);
    }

    if let Some(host) = sni {
        let host_len = u16::try_from(host.len()).unwrap();
        let list_len = 1 + 2 + host_len;
        let ext_len = 2 + list_len;

        extensions.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
        extensions.extend_from_slice(&ext_len.to_be_bytes());
        extensions.extend_from_slice(&list_len.to_be_bytes());
        extensions.push(SNI_NAME_TYPE_HOST_NAME);
        extensions.extend_from_slice(&host_len.to_be_bytes());
        extensions.extend_from_slice(host);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&tls_version);
    body.extend_from_slice(&[0xAA; 32]); // random
    body.push(32); // session_id len
    body.extend_from_slice(&[0xBB; 32]); // session_id
    body.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites len
    body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
    body.push(1); // compression_methods len
    body.push(0x00);

    if !extensions.is_empty() {
        body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&extensions);
    }

    let hs_len = body.len();
    let mut handshake = Vec::with_capacity(4 + hs_len);
    handshake.push(TLS_HANDSHAKE_CLIENT_HELLO);
    handshake.push(u8::try_from((hs_len >> 16) & 0xFF).unwrap());
    handshake.push(u8::try_from((hs_len >> 8) & 0xFF).unwrap());
    handshake.push(u8::try_from(hs_len & 0xFF).unwrap());
    handshake.extend_from_slice(&body);
    handshake
}

fn wrap_handshake_records(handshake: &[u8], chunk_sizes: &[usize]) -> Vec<u8> {
    let mut wire = Vec::new();
    let mut pos = 0;
    let mut idx = 0;
    while pos < handshake.len() {
        let chunk_len = chunk_sizes
            .get(idx)
            .copied()
            .unwrap_or(handshake.len() - pos)
            .min(handshake.len() - pos);
        wire.extend_from_slice(&[TLS_CONTENT_TYPE_HANDSHAKE, 0x03, 0x01]);
        wire.extend_from_slice(&u16::try_from(chunk_len).unwrap().to_be_bytes());
        wire.extend_from_slice(&handshake[pos..pos + chunk_len]);
        pos += chunk_len;
        idx += 1;
    }
    wire
}

fn build_client_hello_record(sni: Option<&[u8]>, dummy_padding_len: usize) -> Vec<u8> {
    let handshake = build_client_hello_handshake([0x03, 0x03], sni, dummy_padding_len);
    wrap_handshake_records(&handshake, &[handshake.len()])
}

#[test]
fn inspects_single_record_client_hello() {
    let mut wire = build_client_hello_record(Some(b"Shop-123.Horoshop.UA"), 0);
    wire.extend_from_slice(b"TRAILING_PIPELINED_BYTES");

    let status = inspect_client_hello(&wire).expect("valid ClientHello");
    assert_eq!(
        status,
        InspectStatus::Complete(ClientHelloInfo {
            sni: Arc::from("Shop-123.Horoshop.UA"),
            tls_version: 0x0303,
        })
    );
}

#[test]
fn rejects_client_hello_without_sni() {
    // 1. Legacy ClientHello with no extensions block at all
    let no_ext = build_client_hello_record(None, 0);
    assert_eq!(inspect_client_hello(&no_ext), Err(HelloError::MissingSni));

    // 2. ClientHello with other extensions (padding) but no SNI extension
    let ext_without_sni = build_client_hello_record(None, 16);
    assert_eq!(
        inspect_client_hello(&ext_without_sni),
        Err(HelloError::MissingSni)
    );
}

#[test]
fn inspects_large_post_quantum_and_multi_record_client_hello_across_every_prefix() {
    // Split even the 4-byte handshake header (2 bytes in record #1, 40 bytes in #2, rest in #3)
    let handshake =
        build_client_hello_handshake([0x03, 0x03], Some(b"Multi-Record.Horoshop.UA"), 3_000);
    let wire = wrap_handshake_records(&handshake, &[2, 40]);

    for n in 0..wire.len() {
        match inspect_client_hello(&wire[..n]).expect("valid prefix") {
            InspectStatus::Incomplete { min_needed } => {
                let needed = min_needed.expect("min_needed hint should be present");
                assert!(
                    needed > n && needed <= wire.len(),
                    "at n={n}, expected {n} < min_needed ({needed}) <= {}",
                    wire.len()
                );
            }
            InspectStatus::Complete(_) => {
                panic!("unexpected Complete at partial prefix n={n}/{}", wire.len());
            }
        }
    }

    assert_eq!(
        inspect_client_hello(&wire).unwrap(),
        InspectStatus::Complete(ClientHelloInfo {
            sni: Arc::from("Multi-Record.Horoshop.UA"),
            tls_version: 0x0303,
        })
    );
}

#[test]
fn rejects_invalid_sni_hostnames() {
    let long_label = format!("{}.horoshop.ua", "a".repeat(64));
    for bad in [
        b"".as_slice(),
        b"shop.ua.".as_slice(),
        b".shop.ua".as_slice(),
        b"shop..horoshop.ua".as_slice(),
        b"shop.ua/admin".as_slice(),
        long_label.as_bytes(),
    ] {
        let wire = build_client_hello_record(Some(bad), 0);
        assert_eq!(
            inspect_client_hello(&wire),
            Err(HelloError::InvalidSni),
            "expected InvalidSni for {:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn rejects_non_tls_immediately_even_on_short_buffer() {
    assert_eq!(inspect_client_hello(b"G"), Err(HelloError::NotTlsHandshake));
    assert_eq!(
        inspect_client_hello(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        Err(HelloError::NotTlsHandshake)
    );
    assert_eq!(
        inspect_client_hello(&[0x16, 0x04]),
        Err(HelloError::NotTlsHandshake)
    );
    assert_eq!(
        inspect_client_hello(&[0x16, 0x03, 0x05]),
        Err(HelloError::NotTlsHandshake)
    );
}

#[test]
fn rejects_oversized_and_excessively_fragmented_records() {
    // Record payload > 16_384
    let oversized_rec = [0x16, 0x03, 0x01, 0x40, 0x01, 0x01];
    assert_eq!(
        inspect_client_hello(&oversized_rec),
        Err(HelloError::RecordTooLarge)
    );

    // Handshake claiming 40_000 bytes (> 32_768)
    let mut huge_hs = vec![TLS_CONTENT_TYPE_HANDSHAKE, 0x03, 0x01, 0x00, 0x08];
    huge_hs.extend_from_slice(&[TLS_HANDSHAKE_CLIENT_HELLO, 0x00, 0x9C, 0x40, 0, 0, 0, 0]);
    assert_eq!(
        inspect_client_hello(&huge_hs),
        Err(HelloError::RecordTooLarge)
    );

    // Non-handshake second record mid-ClientHello
    let handshake = build_client_hello_handshake([0x03, 0x03], Some(b"bad.horoshop.ua"), 0);
    let mut bad_second = wrap_handshake_records(&handshake[..10], &[10]);
    bad_second.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4]);
    assert_eq!(
        inspect_client_hello(&bad_second),
        Err(HelloError::NotTlsHandshake)
    );

    // Exceeding MAX_HANDSHAKE_RECORDS (9 records of 10 bytes each)
    let fragmented = wrap_handshake_records(&handshake, &[10; 9]);
    assert_eq!(
        inspect_client_hello(&fragmented),
        Err(HelloError::MalformedHandshake)
    );
}

#[test]
fn error_display_and_std_error_work() {
    for err in [
        HelloError::NotTlsHandshake,
        HelloError::RecordTooLarge,
        HelloError::MalformedHandshake,
        HelloError::InvalidSni,
        HelloError::MissingSni,
    ] {
        let dyn_err: &dyn std::error::Error = &err;
        assert!(!dyn_err.to_string().is_empty());
    }
}
