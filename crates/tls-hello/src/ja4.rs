//! Standalone FoxIO `JA4` TLS client fingerprint calculation.

use crate::error::HelloError;
use crate::wire::RecordCursor;
use sha2::{Digest, Sha256};
use std::sync::Arc;

const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;

/// Computes `JA4` (`a_b_c`, 36 chars) from reassembled `ClientHello` record slices.
pub(crate) fn compute_from_records(
    chunks: &[&[u8]],
    hs_total: usize,
) -> Result<Arc<str>, HelloError> {
    let mut hs_cursor = RecordCursor::new(chunks, hs_total);

    if hs_cursor.read_u8() != Some(TLS_HANDSHAKE_CLIENT_HELLO) {
        return Err(HelloError::MalformedHandshake);
    }
    let hs_len = hs_cursor.read_u24().ok_or(HelloError::MalformedHandshake)?;
    let mut cursor = hs_cursor
        .take_subcursor(hs_len)
        .ok_or(HelloError::MalformedHandshake)?;

    // 1. Legacy version + skip 32-byte random + skip session_id
    let legacy_version = cursor.read_u16().ok_or(HelloError::MalformedHandshake)?;
    cursor.skip(32).ok_or(HelloError::MalformedHandshake)?;

    let session_id_len = usize::from(cursor.read_u8().ok_or(HelloError::MalformedHandshake)?);
    cursor
        .skip(session_id_len)
        .ok_or(HelloError::MalformedHandshake)?;

    // 2. Cipher suites (collect non-GREASE)
    let ciphers_len = usize::from(cursor.read_u16().ok_or(HelloError::MalformedHandshake)?);
    let mut ciphers_cursor = cursor
        .take_subcursor(ciphers_len)
        .ok_or(HelloError::MalformedHandshake)?;

    let mut ciphers = Vec::with_capacity(ciphers_len / 2);
    while !ciphers_cursor.is_empty() {
        let suite = ciphers_cursor
            .read_u16()
            .ok_or(HelloError::MalformedHandshake)?;
        if !is_grease(suite) {
            ciphers.push(suite);
        }
    }

    // 3. Skip compression methods
    let comp_len = usize::from(cursor.read_u8().ok_or(HelloError::MalformedHandshake)?);
    cursor
        .skip(comp_len)
        .ok_or(HelloError::MalformedHandshake)?;

    // 4. Extensions
    let mut has_sni = false;
    let mut raw_ext_count: usize = 0;
    let mut max_supported_ver: Option<u16> = None;
    let mut alpn_code = ['0', '0'];
    let mut hash_extensions = Vec::new();
    let mut sig_algs = Vec::new();

    if !cursor.is_empty() {
        let exts_len = usize::from(cursor.read_u16().ok_or(HelloError::MalformedHandshake)?);
        let mut ext_cursor = cursor
            .take_subcursor(exts_len)
            .ok_or(HelloError::MalformedHandshake)?;

        while !ext_cursor.is_empty() {
            let ext_type = ext_cursor
                .read_u16()
                .ok_or(HelloError::MalformedHandshake)?;
            let ext_len = usize::from(
                ext_cursor
                    .read_u16()
                    .ok_or(HelloError::MalformedHandshake)?,
            );
            let ext_data = ext_cursor
                .take_subcursor(ext_len)
                .ok_or(HelloError::MalformedHandshake)?;

            if is_grease(ext_type) {
                continue;
            }

            // Part A counts ALL non-GREASE extensions (including SNI and ALPN)
            raw_ext_count += 1;

            // Part C hashes non-GREASE extensions EXCLUDING SNI and ALPN
            if ext_type != EXT_SERVER_NAME && ext_type != EXT_ALPN {
                hash_extensions.push(ext_type);
            }

            match ext_type {
                EXT_SERVER_NAME => has_sni = true,
                EXT_SUPPORTED_VERSIONS => {
                    max_supported_ver = parse_max_version(ext_data)?;
                }
                EXT_ALPN => {
                    if let Some(code) = parse_first_alpn_code(ext_data)? {
                        alpn_code = code;
                    }
                }
                EXT_SIGNATURE_ALGORITHMS => {
                    sig_algs = parse_sig_algs(ext_data)?;
                }
                _ => {}
            }
        }
    }

    // --- Assemble JA4 string: PartA_PartB_PartC ---
    let tls_ver_str = match max_supported_ver.unwrap_or(legacy_version) {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    };
    let sni_char = if has_sni { 'd' } else { 'i' };
    let cipher_cnt = ciphers.len().min(99);
    let ext_cnt = raw_ext_count.min(99);

    // Part B: sorted cipher suites
    ciphers.sort_unstable();
    let part_b = if ciphers.is_empty() {
        "000000000000".to_string()
    } else {
        sha256_first_12(&join_hex(&ciphers))
    };

    // Part C: sorted extensions + '_' + unsorted signature_algorithms
    hash_extensions.sort_unstable();
    let part_c = if hash_extensions.is_empty() && sig_algs.is_empty() {
        "000000000000".to_string()
    } else {
        let ext_csv = join_hex(&hash_extensions);
        let sig_csv = join_hex(&sig_algs);
        let combined = match (ext_csv.is_empty(), sig_csv.is_empty()) {
            (false, false) => format!("{ext_csv}_{sig_csv}"),
            (false, true) => ext_csv,
            (true, false) => sig_csv,
            (true, true) => unreachable!(),
        };
        sha256_first_12(&combined)
    };

    let ja4 = format!(
        "t{tls_ver_str}{sni_char}{cipher_cnt:02}{ext_cnt:02}{}{}_{part_b}_{part_c}",
        alpn_code[0], alpn_code[1]
    );

    Ok(Arc::from(ja4))
}

/// RFC 8701 GREASE check (`0x0a0a`, `0x1a1a`, ..., `0xfafa`).
fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && (val >> 8) == (val & 0xff)
}

fn join_hex(values: &[u16]) -> String {
    values
        .iter()
        .map(|v| format!("{v:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn sha256_first_12(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    // First 6 bytes = 12 hex characters
    format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
    )
}

fn parse_max_version(mut cursor: RecordCursor<'_, '_>) -> Result<Option<u16>, HelloError> {
    let list_len = usize::from(cursor.read_u8().ok_or(HelloError::MalformedHandshake)?);
    let mut list = cursor
        .take_subcursor(list_len)
        .ok_or(HelloError::MalformedHandshake)?;

    let mut max_ver: Option<u16> = None;
    while !list.is_empty() {
        let ver = list.read_u16().ok_or(HelloError::MalformedHandshake)?;
        if !is_grease(ver) {
            max_ver = Some(max_ver.map_or(ver, |cur| cur.max(ver)));
        }
    }
    Ok(max_ver)
}

fn parse_first_alpn_code(
    mut cursor: RecordCursor<'_, '_>,
) -> Result<Option<[char; 2]>, HelloError> {
    let list_len = usize::from(cursor.read_u16().ok_or(HelloError::MalformedHandshake)?);
    let mut list = cursor
        .take_subcursor(list_len)
        .ok_or(HelloError::MalformedHandshake)?;
    if list.is_empty() {
        return Ok(None);
    }

    let proto_len = usize::from(list.read_u8().ok_or(HelloError::MalformedHandshake)?);
    if proto_len == 0 {
        return Err(HelloError::MalformedHandshake);
    }

    let first = list.read_u8().ok_or(HelloError::MalformedHandshake)?;
    let last = if proto_len == 1 {
        first
    } else {
        list.skip(proto_len - 2)
            .ok_or(HelloError::MalformedHandshake)?;
        list.read_u8().ok_or(HelloError::MalformedHandshake)?
    };

    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        Ok(Some([char::from(first), char::from(last)]))
    } else {
        let hex_first = format!("{first:02x}").chars().next().unwrap();
        let hex_last = format!("{last:02x}").chars().nth(1).unwrap();
        Ok(Some([hex_first, hex_last]))
    }
}

fn parse_sig_algs(mut cursor: RecordCursor<'_, '_>) -> Result<Vec<u16>, HelloError> {
    let list_len = usize::from(cursor.read_u16().ok_or(HelloError::MalformedHandshake)?);
    let mut list = cursor
        .take_subcursor(list_len)
        .ok_or(HelloError::MalformedHandshake)?;

    let mut out = Vec::with_capacity(list_len / 2);
    while !list.is_empty() {
        let alg = list.read_u16().ok_or(HelloError::MalformedHandshake)?;
        if !is_grease(alg) {
            out.push(alg);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grease_detection_is_exact() {
        assert!(is_grease(0x0a0a));
        assert!(is_grease(0xfafa));
        assert!(!is_grease(0x0a1a)); // different upper/lower byte -> not GREASE
        assert!(!is_grease(0x1301));
    }
}
