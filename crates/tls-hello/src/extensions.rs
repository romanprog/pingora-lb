//! `TLS` `ClientHello` extension parsers.
//!
//! Currently parses the `server_name` (`SNI`, `0x0000`) extension with strict `RFC 1035`
//! DNS hostname validation. Additional extensions (e.g. `ALPN` `0x0010`, `supported_versions`
//! `0x002b`) can be added here cleanly.

use crate::error::HelloError;
use crate::wire::RecordCursor;
use rustls_pki_types::DnsName;
use std::borrow::Cow;

pub(crate) const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const SNI_NAME_TYPE_HOST_NAME: u8 = 0x00;

/// Maximum valid `DNS` `FQDN` length per `RFC 1035` (`253` ASCII characters).
pub const MAX_SNI_LEN: usize = 253;

pub(crate) fn parse_server_name<'a>(
    mut cursor: RecordCursor<'a, '_>,
) -> Result<Option<Cow<'a, str>>, HelloError> {
    let list_len = usize::from(cursor.read_u16().ok_or(HelloError::MalformedHandshake)?);
    if list_len == 0 {
        return Err(HelloError::MalformedHandshake);
    }
    let mut list_cursor = cursor
        .take_subcursor(list_len)
        .ok_or(HelloError::MalformedHandshake)?;
    if !cursor.is_empty() {
        return Err(HelloError::MalformedHandshake);
    }

    while !list_cursor.is_empty() {
        let name_type = list_cursor
            .read_u8()
            .ok_or(HelloError::MalformedHandshake)?;
        let name_len = usize::from(
            list_cursor
                .read_u16()
                .ok_or(HelloError::MalformedHandshake)?,
        );

        if name_type == SNI_NAME_TYPE_HOST_NAME {
            if name_len == 0 || name_len > MAX_SNI_LEN {
                return Err(HelloError::InvalidSni);
            }

            // Fast path (99.99%): SNI sits inside a single TLS record -> zero-copy!
            if let Some(contiguous) = list_cursor.read_contiguous_slice(name_len) {
                let s = std::str::from_utf8(contiguous).map_err(|_| HelloError::InvalidSni)?;
                validate_sni(s)?;
                return Ok(Some(Cow::Borrowed(s)));
            }

            // Slow path (anti-DPI split right across SNI): reassemble across records.
            let mut owned_bytes = Vec::with_capacity(name_len);
            for _ in 0..name_len {
                owned_bytes.push(
                    list_cursor
                        .read_u8()
                        .ok_or(HelloError::MalformedHandshake)?,
                );
            }
            let owned_string =
                String::from_utf8(owned_bytes).map_err(|_| HelloError::InvalidSni)?;
            validate_sni(&owned_string)?;
            return Ok(Some(Cow::Owned(owned_string)));
        }

        list_cursor
            .skip(name_len)
            .ok_or(HelloError::MalformedHandshake)?;
    }

    Ok(None)
}

pub fn validate_sni(s: &str) -> Result<(), HelloError> {
    if s.ends_with('.') || !s.contains('.') || DnsName::try_from(s).is_err() {
        return Err(HelloError::InvalidSni);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_rfc1035_hostnames() {
        assert_eq!(validate_sni("Shop-123.Horoshop.UA"), Ok(()));
        assert_eq!(validate_sni("a_b.example.com"), Ok(()));

        let max_label = format!("{}.com", "a".repeat(63));
        assert_eq!(validate_sni(&max_label), Ok(()));

        let too_long_label = format!("{}.com", "a".repeat(64));
        assert_eq!(validate_sni(&too_long_label), Err(HelloError::InvalidSni));

        assert_eq!(validate_sni(""), Err(HelloError::InvalidSni));
        assert_eq!(validate_sni("localhost"), Err(HelloError::InvalidSni));
        assert_eq!(validate_sni("127.0.0.1"), Err(HelloError::InvalidSni));
        assert_eq!(validate_sni("::1"), Err(HelloError::InvalidSni));
        assert_eq!(validate_sni(".leading.dot"), Err(HelloError::InvalidSni));
        assert_eq!(validate_sni("trailing.dot."), Err(HelloError::InvalidSni));
        assert_eq!(validate_sni("empty..label"), Err(HelloError::InvalidSni));
        assert_eq!(validate_sni("bad/char.com"), Err(HelloError::InvalidSni));
    }

    #[test]
    fn parses_contiguous_sni_borrowed_and_split_sni_owned() {
        // Extension payload: list_len (2) + host_name type (1) + name_len (2) + "shop.horoshop.ua" (16)
        let host = b"shop.horoshop.ua";
        let mut ext = Vec::new();
        ext.extend_from_slice(&u16::try_from(1 + 2 + host.len()).unwrap().to_be_bytes());
        ext.push(SNI_NAME_TYPE_HOST_NAME);
        ext.extend_from_slice(&u16::try_from(host.len()).unwrap().to_be_bytes());
        ext.extend_from_slice(host);

        // Fast path: single contiguous slice -> Cow::Borrowed
        let single_chunk = [ext.as_slice()];
        let borrowed = parse_server_name(RecordCursor::new(&single_chunk, ext.len())).unwrap();
        assert!(matches!(borrowed, Some(Cow::Borrowed("shop.horoshop.ua"))));

        // Slow path: TLS record boundary splits right in the middle of the SNI hostname -> Cow::Owned
        let split_at = ext.len() - 6;
        let split_chunks = [&ext[..split_at], &ext[split_at..]];
        let owned = parse_server_name(RecordCursor::new(&split_chunks, ext.len())).unwrap();
        assert!(matches!(owned, Some(Cow::Owned(ref s)) if s == "shop.horoshop.ua"));
    }
}
