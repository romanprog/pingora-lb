//! Outer `TLS` Record layer framing (`0x16` Handshake, legacy version, and `RFC 8446` §5.1
//! multi-record fragment collection without heap allocation).

use crate::error::HelloError;
use crate::handshake::{
    self, MAX_CLIENT_HELLO_HANDSHAKE_BYTES, TLS_HANDSHAKE_CLIENT_HELLO, TLS_HANDSHAKE_HEADER_LEN,
};
use crate::wire::RecordCursor;
use crate::{ClientHelloInfo, InspectStatus};

use crate::ja4;
use std::sync::Arc;
const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_LEGACY_MAJOR_VERSION: u8 = 0x03;
const TLS_MAX_LEGACY_MINOR_VERSION: u8 = 0x04;

/// Maximum `TLSPlaintext` record payload per `RFC 8446` §5.1 (`2^14` bytes).
pub const MAX_TLS_RECORD_PAYLOAD: usize = 16_384;

/// Maximum consecutive `TLS` handshake records permitted for a single `ClientHello`.
pub const MAX_HANDSHAKE_RECORDS: usize = 8;

struct CollectedRecords<'a> {
    records: [&'a [u8]; MAX_HANDSHAKE_RECORDS],
    count: usize,
    hs_total: usize,
}

impl<'a> CollectedRecords<'a> {
    fn slices(&self) -> &[&'a [u8]] {
        &self.records[..self.count]
    }
}

pub(crate) fn inspect_records(buf: &[u8]) -> Result<InspectStatus<ClientHelloInfo>, HelloError> {
    match collect_records(buf)? {
        InspectStatus::Complete(col) => {
            let info = handshake::parse_client_hello(col.slices(), col.hs_total)?;
            Ok(InspectStatus::Complete(info))
        }
        InspectStatus::Incomplete { min_needed } => Ok(InspectStatus::Incomplete { min_needed }),
    }
}

pub(crate) fn extract_ja4(buf: &[u8]) -> Result<Arc<str>, HelloError> {
    match collect_records(buf)? {
        InspectStatus::Complete(col) => ja4::compute_from_records(col.slices(), col.hs_total),
        InspectStatus::Incomplete { .. } => Err(HelloError::MalformedHandshake),
    }
}

fn collect_records(buf: &[u8]) -> Result<InspectStatus<CollectedRecords<'_>>, HelloError> {
    let mut records: [&[u8]; MAX_HANDSHAKE_RECORDS] = [&[]; MAX_HANDSHAKE_RECORDS];
    let mut record_count: usize = 0;
    let mut total_payload: usize = 0;
    let mut offset: usize = 0;
    let mut expected_hs_total: Option<usize> = None;

    loop {
        // Validate any partial TLS record header prefix eagerly so non-TLS traffic fails fast.
        let avail = buf.len() - offset;
        if avail < TLS_RECORD_HEADER_LEN {
            validate_record_header_prefix(&buf[offset..])?;
            let remaining_hs = expected_hs_total
                .map(|total| total.saturating_sub(total_payload))
                .unwrap_or(0);
            return Ok(InspectStatus::Incomplete {
                min_needed: Some(offset + TLS_RECORD_HEADER_LEN + remaining_hs),
            });
        }

        let record_len = validate_record_header(&buf[offset..offset + TLS_RECORD_HEADER_LEN])?;
        let next_payload_total = total_payload.saturating_add(record_len);
        if record_count > 0
            && next_payload_total > MAX_CLIENT_HELLO_HANDSHAKE_BYTES + MAX_TLS_RECORD_PAYLOAD
        {
            return Err(HelloError::RecordTooLarge);
        }

        let record_end = offset + TLS_RECORD_HEADER_LEN + record_len;
        if buf.len() < record_end {
            // Fail fast on malformed handshake type or oversized handshake length inside Record #1.
            if record_count == 0 {
                let partial_payload = &buf[offset + TLS_RECORD_HEADER_LEN..];
                if let Some(&first_byte) = partial_payload.first()
                    && first_byte != TLS_HANDSHAKE_CLIENT_HELLO
                {
                    return Err(HelloError::MalformedHandshake);
                }
                if partial_payload.len() >= TLS_HANDSHAKE_HEADER_LEN {
                    let _ = handshake::parse_total_len([
                        partial_payload[0],
                        partial_payload[1],
                        partial_payload[2],
                        partial_payload[3],
                    ])?;
                }
            }
            return Ok(InspectStatus::Incomplete {
                min_needed: Some(record_end),
            });
        }

        let payload = &buf[offset + TLS_RECORD_HEADER_LEN..record_end];
        records[record_count] = payload;
        record_count += 1;
        total_payload = next_payload_total;
        offset = record_end;

        if expected_hs_total.is_none() && total_payload >= TLS_HANDSHAKE_HEADER_LEN {
            let mut hdr_cursor =
                RecordCursor::new(&records[..record_count], TLS_HANDSHAKE_HEADER_LEN);
            let hdr_bytes = [
                hdr_cursor.read_u8().ok_or(HelloError::MalformedHandshake)?,
                hdr_cursor.read_u8().ok_or(HelloError::MalformedHandshake)?,
                hdr_cursor.read_u8().ok_or(HelloError::MalformedHandshake)?,
                hdr_cursor.read_u8().ok_or(HelloError::MalformedHandshake)?,
            ];
            expected_hs_total = Some(handshake::parse_total_len(hdr_bytes)?);
        }

        if let Some(hs_total) = expected_hs_total
            && total_payload >= hs_total
        {
            return Ok(InspectStatus::Complete(CollectedRecords {
                records,
                count: record_count,
                hs_total,
            }));
        }

        if record_count >= MAX_HANDSHAKE_RECORDS {
            return Err(HelloError::MalformedHandshake);
        }
    }
}

fn validate_record_header_prefix(prefix: &[u8]) -> Result<(), HelloError> {
    if let Some(&content_type) = prefix.first()
        && content_type != TLS_CONTENT_TYPE_HANDSHAKE
    {
        return Err(HelloError::NotTlsHandshake);
    }
    if let Some(&major) = prefix.get(1)
        && major != TLS_LEGACY_MAJOR_VERSION
    {
        return Err(HelloError::NotTlsHandshake);
    }
    if let Some(&minor) = prefix.get(2)
        && minor > TLS_MAX_LEGACY_MINOR_VERSION
    {
        return Err(HelloError::NotTlsHandshake);
    }
    Ok(())
}

fn validate_record_header(header: &[u8]) -> Result<usize, HelloError> {
    validate_record_header_prefix(header)?;

    let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if record_len == 0 {
        return Err(HelloError::MalformedHandshake);
    }
    if record_len > MAX_TLS_RECORD_PAYLOAD {
        return Err(HelloError::RecordTooLarge);
    }
    Ok(record_len)
}
