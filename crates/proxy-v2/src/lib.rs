//! Zero-allocation synchronous `HAProxy` `PROXY` protocol v2 binary header parser.
//!
//! Designed to parse the binary headers emitted by `hlb` (or any spec-compliant
//! `PROXY` v2 sender) directly from a byte slice `&[u8]` without async runtime or
//! stream dependencies.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// 12-byte `PROXY` protocol v2 binary signature (`\r\n\r\n\0\r\nQUIT\n`).
pub const SIGNATURE: [u8; 12] = *b"\r\n\r\n\x00\r\nQUIT\n";

/// Minimum valid `PROXY` v2 header length (`12`-byte signature + `4`-byte fixed framing).
pub const MIN_HEADER_LEN: usize = 16;

/// Standard `TCP` over `IPv4` header length without TLVs (`16 + 12`).
pub const IPV4_HEADER_LEN: usize = 28;

/// Standard `TCP` over `IPv6` header length without TLVs (`16 + 36`).
pub const IPV6_HEADER_LEN: usize = 52;

const VER_CMD_LOCAL: u8 = 0x20;
const VER_CMD_PROXY: u8 = 0x21;

const FAM_TCP_IPV4: u8 = 0x11;
const FAM_TCP_IPV6: u8 = 0x21;

const IPV4_ADDR_PAYLOAD_LEN: usize = 12;
const IPV6_ADDR_PAYLOAD_LEN: usize = 36;

/// Incremental parse outcome for a synchronous byte-slice parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseStatus<T> {
    /// Header is fully parsed.
    /// `consumed` indicates the exact byte count to strip from the buffer before the pre-SSL stage.
    Complete { value: T, consumed: usize },
    /// Buffer lacks enough bytes. `min_needed` hints the required total length if already known.
    Incomplete { min_needed: Option<usize> },
}

/// Decoded `PROXY` protocol v2 header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyHeader {
    /// Real client connection proxied through `hlb`.
    Proxied {
        client_addr: SocketAddr,
        dest_addr: SocketAddr,
        // Custom TLV fields can be added here later if `hlb` sends metadata.
    },
    /// Healthcheck or self-originated connection from the load balancer (`LOCAL` command in v2 spec).
    Local,
}

/// Errors returned when a buffer does not contain a valid `PROXY` protocol v2 header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    InvalidMagic,
    UnsupportedVersionOrCommand(u8),
    UnsupportedAddressFamily(u8),
    MalformedLength,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "invalid PROXY protocol v2 signature"),
            Self::UnsupportedVersionOrCommand(byte) => {
                write!(f, "unsupported PROXY v2 version/command byte: 0x{byte:02x}")
            }
            Self::UnsupportedAddressFamily(byte) => {
                write!(
                    f,
                    "unsupported PROXY v2 address family/protocol: 0x{byte:02x}"
                )
            }
            Self::MalformedLength => write!(f, "malformed PROXY v2 payload length"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Pure synchronous `PROXY` protocol v2 parser with zero heap allocations.
///
/// Fails fast with [`ParseError::InvalidMagic`] as soon as any prefix byte disagrees with
/// the 12-byte v2 signature. When more bytes are needed, returns [`ParseStatus::Incomplete`]
/// with the exact `min_needed` total buffer length.
///
/// Any trailing TLV payload bytes beyond the IPv4 (`12`-byte) or IPv6 (`36`-byte) address block
/// are accounted for in `consumed` so the caller strips the entire `PROXY` v2 header cleanly.
pub fn parse(buf: &[u8]) -> Result<ParseStatus<ProxyHeader>, ParseError> {
    let prefix_len = buf.len().min(SIGNATURE.len());
    if buf[..prefix_len] != SIGNATURE[..prefix_len] {
        return Err(ParseError::InvalidMagic);
    }

    if buf.len() < MIN_HEADER_LEN {
        return Ok(ParseStatus::Incomplete {
            min_needed: Some(MIN_HEADER_LEN),
        });
    }

    let ver_cmd = buf[12];
    let fam_proto = buf[13];
    let payload_len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    let total_len = MIN_HEADER_LEN + payload_len;

    match ver_cmd {
        VER_CMD_LOCAL => {
            // Per PROXY v2 spec §2.2, `LOCAL` ignores address family and discards any payload.
            if buf.len() < total_len {
                return Ok(ParseStatus::Incomplete {
                    min_needed: Some(total_len),
                });
            }
            Ok(ParseStatus::Complete {
                value: ProxyHeader::Local,
                consumed: total_len,
            })
        }
        VER_CMD_PROXY => match fam_proto {
            FAM_TCP_IPV4 => {
                if payload_len < IPV4_ADDR_PAYLOAD_LEN {
                    return Err(ParseError::MalformedLength);
                }
                if buf.len() < total_len {
                    return Ok(ParseStatus::Incomplete {
                        min_needed: Some(total_len),
                    });
                }

                let src_ip = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
                let dst_ip = Ipv4Addr::new(buf[20], buf[21], buf[22], buf[23]);
                let src_port = u16::from_be_bytes([buf[24], buf[25]]);
                let dst_port = u16::from_be_bytes([buf[26], buf[27]]);

                Ok(ParseStatus::Complete {
                    value: ProxyHeader::Proxied {
                        client_addr: SocketAddr::V4(SocketAddrV4::new(src_ip, src_port)),
                        dest_addr: SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port)),
                    },
                    consumed: total_len,
                })
            }
            FAM_TCP_IPV6 => {
                if payload_len < IPV6_ADDR_PAYLOAD_LEN {
                    return Err(ParseError::MalformedLength);
                }
                if buf.len() < total_len {
                    return Ok(ParseStatus::Incomplete {
                        min_needed: Some(total_len),
                    });
                }

                let src_octets: [u8; 16] = buf[16..32]
                    .try_into()
                    .map_err(|_| ParseError::MalformedLength)?;
                let dst_octets: [u8; 16] = buf[32..48]
                    .try_into()
                    .map_err(|_| ParseError::MalformedLength)?;
                let src_port = u16::from_be_bytes([buf[48], buf[49]]);
                let dst_port = u16::from_be_bytes([buf[50], buf[51]]);

                Ok(ParseStatus::Complete {
                    value: ProxyHeader::Proxied {
                        client_addr: SocketAddr::V6(SocketAddrV6::new(
                            Ipv6Addr::from(src_octets),
                            src_port,
                            0,
                            0,
                        )),
                        dest_addr: SocketAddr::V6(SocketAddrV6::new(
                            Ipv6Addr::from(dst_octets),
                            dst_port,
                            0,
                            0,
                        )),
                    },
                    consumed: total_len,
                })
            }
            other => Err(ParseError::UnsupportedAddressFamily(other)),
        },
        other => Err(ParseError::UnsupportedVersionOrCommand(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_ipv4(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        tlv: &[u8],
    ) -> Vec<u8> {
        let payload_len = u16::try_from(IPV4_ADDR_PAYLOAD_LEN + tlv.len()).unwrap();
        let mut buf = Vec::with_capacity(MIN_HEADER_LEN + usize::from(payload_len));
        buf.extend_from_slice(&SIGNATURE);
        buf.push(VER_CMD_PROXY);
        buf.push(FAM_TCP_IPV4);
        buf.extend_from_slice(&payload_len.to_be_bytes());
        buf.extend_from_slice(&src_ip.octets());
        buf.extend_from_slice(&dst_ip.octets());
        buf.extend_from_slice(&src_port.to_be_bytes());
        buf.extend_from_slice(&dst_port.to_be_bytes());
        buf.extend_from_slice(tlv);
        buf
    }

    fn encode_ipv6(
        src_ip: Ipv6Addr,
        src_port: u16,
        dst_ip: Ipv6Addr,
        dst_port: u16,
        tlv: &[u8],
    ) -> Vec<u8> {
        let payload_len = u16::try_from(IPV6_ADDR_PAYLOAD_LEN + tlv.len()).unwrap();
        let mut buf = Vec::with_capacity(MIN_HEADER_LEN + usize::from(payload_len));
        buf.extend_from_slice(&SIGNATURE);
        buf.push(VER_CMD_PROXY);
        buf.push(FAM_TCP_IPV6);
        buf.extend_from_slice(&payload_len.to_be_bytes());
        buf.extend_from_slice(&src_ip.octets());
        buf.extend_from_slice(&dst_ip.octets());
        buf.extend_from_slice(&src_port.to_be_bytes());
        buf.extend_from_slice(&dst_port.to_be_bytes());
        buf.extend_from_slice(tlv);
        buf
    }

    fn encode_local(tlv: &[u8]) -> Vec<u8> {
        let payload_len = u16::try_from(tlv.len()).unwrap();
        let mut buf = Vec::with_capacity(MIN_HEADER_LEN + tlv.len());
        buf.extend_from_slice(&SIGNATURE);
        buf.push(VER_CMD_LOCAL);
        buf.push(0x00);
        buf.extend_from_slice(&payload_len.to_be_bytes());
        buf.extend_from_slice(tlv);
        buf
    }

    #[test]
    fn parses_hlb_ipv4_header_and_preserves_trailing_bytes() {
        let mut wire = encode_ipv4(
            Ipv4Addr::new(185, 10, 20, 30),
            51234,
            Ipv4Addr::new(91, 200, 10, 5),
            443,
            &[],
        );
        wire.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x05]);

        let status = parse(&wire).expect("valid IPv4 PROXY v2 header");
        assert_eq!(
            status,
            ParseStatus::Complete {
                value: ProxyHeader::Proxied {
                    client_addr: "185.10.20.30:51234".parse().unwrap(),
                    dest_addr: "91.200.10.5:443".parse().unwrap(),
                },
                consumed: IPV4_HEADER_LEN,
            }
        );
        assert_eq!(&wire[IPV4_HEADER_LEN..], &[0x16, 0x03, 0x01, 0x00, 0x05]);
    }

    #[test]
    fn parses_hlb_ipv6_header() {
        let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let wire = encode_ipv6(src, 54321, dst, 443, &[]);

        assert_eq!(
            parse(&wire).expect("valid IPv6 PROXY v2 header"),
            ParseStatus::Complete {
                value: ProxyHeader::Proxied {
                    client_addr: "[2001:db8::1]:54321".parse().unwrap(),
                    dest_addr: "[2001:db8::2]:443".parse().unwrap(),
                },
                consumed: IPV6_HEADER_LEN,
            }
        );
    }

    #[test]
    fn parses_local_header_with_and_without_tlv_payload() {
        let bare = encode_local(&[]);
        assert_eq!(
            parse(&bare).unwrap(),
            ParseStatus::Complete {
                value: ProxyHeader::Local,
                consumed: MIN_HEADER_LEN,
            }
        );

        let with_tlv = encode_local(&[0x01, 0x00, 0x02, b'h', b'i']);
        assert_eq!(
            parse(&with_tlv).unwrap(),
            ParseStatus::Complete {
                value: ProxyHeader::Local,
                consumed: MIN_HEADER_LEN + 5,
            }
        );
    }

    #[test]
    fn consumes_trailing_tlv_bytes_for_proxied_headers() {
        let tlv = [0x02, 0x00, 0x04, b't', b'e', b's', b't'];
        let wire = encode_ipv4(Ipv4Addr::LOCALHOST, 40000, Ipv4Addr::LOCALHOST, 8443, &tlv);

        assert_eq!(
            parse(&wire).unwrap(),
            ParseStatus::Complete {
                value: ProxyHeader::Proxied {
                    client_addr: "127.0.0.1:40000".parse().unwrap(),
                    dest_addr: "127.0.0.1:8443".parse().unwrap(),
                },
                consumed: IPV4_HEADER_LEN + tlv.len(),
            }
        );
    }

    #[test]
    fn reports_exact_min_needed_across_every_partial_prefix() {
        let wire = encode_ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            12345,
            Ipv4Addr::new(10, 0, 0, 2),
            443,
            &[],
        );

        for n in 0..wire.len() {
            let expected_needed = if n < MIN_HEADER_LEN {
                MIN_HEADER_LEN
            } else {
                IPV4_HEADER_LEN
            };
            assert_eq!(
                parse(&wire[..n]).unwrap(),
                ParseStatus::Incomplete {
                    min_needed: Some(expected_needed),
                },
                "unexpected result at prefix length {n}"
            );
        }
        assert!(matches!(
            parse(&wire).unwrap(),
            ParseStatus::Complete {
                consumed: IPV4_HEADER_LEN,
                ..
            }
        ));
    }

    #[test]
    fn rejects_invalid_magic_even_on_short_buffers() {
        assert_eq!(parse(b"G"), Err(ParseError::InvalidMagic));
        assert_eq!(parse(b"GET / HTTP/1.1\r\n"), Err(ParseError::InvalidMagic));
        assert_eq!(
            parse(&[0x16, 0x03, 0x01, 0x00, 0x20]),
            Err(ParseError::InvalidMagic)
        );
    }

    #[test]
    fn rejects_unsupported_version_command_family_and_short_length() {
        // Unsupported version/command (0x11 = v1, 0x22 = invalid cmd)
        let mut bad_ver = encode_local(&[]);
        bad_ver[12] = 0x22;
        assert_eq!(
            parse(&bad_ver),
            Err(ParseError::UnsupportedVersionOrCommand(0x22))
        );

        // Unsupported family under PROXY (0x12 = UDP over IPv4, 0x00 = UNSPEC)
        let mut bad_fam = encode_ipv4(Ipv4Addr::LOCALHOST, 1, Ipv4Addr::LOCALHOST, 2, &[]);
        bad_fam[13] = 0x12;
        assert_eq!(
            parse(&bad_fam),
            Err(ParseError::UnsupportedAddressFamily(0x12))
        );

        // IPv4 with payload length < 12
        let mut short_v4 = encode_local(&[]);
        short_v4[12] = VER_CMD_PROXY;
        short_v4[13] = FAM_TCP_IPV4;
        short_v4[14..16].copy_from_slice(&11u16.to_be_bytes());
        assert_eq!(parse(&short_v4), Err(ParseError::MalformedLength));

        // IPv6 with payload length < 36
        let mut short_v6 = encode_local(&[]);
        short_v6[12] = VER_CMD_PROXY;
        short_v6[13] = FAM_TCP_IPV6;
        short_v6[14..16].copy_from_slice(&35u16.to_be_bytes());
        assert_eq!(parse(&short_v6), Err(ParseError::MalformedLength));
    }

    #[test]
    fn error_display_and_std_error_work() {
        let err: &dyn std::error::Error = &ParseError::UnsupportedAddressFamily(0x31);
        assert!(err.to_string().contains("0x31"));
        assert!(!ParseError::InvalidMagic.to_string().is_empty());
        assert!(
            !ParseError::UnsupportedVersionOrCommand(0x10)
                .to_string()
                .is_empty()
        );
        assert!(!ParseError::MalformedLength.to_string().is_empty());
    }
}
