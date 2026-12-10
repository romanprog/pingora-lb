use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IpSet {
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpSetError {
    InvertedRange,
    NotCanonicalOrder,
    InvalidV6ByteLen(usize),
}

impl IpSet {
    /// Zero-sort O(N) constructor for pre-merged canonical ranges arriving over gRPC from MCP.
    /// Enforces strict monotonicity: `start <= end` and `prev_end < start`.
    pub fn from_canonical(v4: Vec<(u32, u32)>, v6: Vec<(u128, u128)>) -> Result<Self, IpSetError> {
        validate_canonical(&v4)?;
        validate_canonical(&v6)?;
        Ok(Self {
            v4: v4.into_boxed_slice(),
            v6: v6.into_boxed_slice(),
        })
    }

    /// Decodes flat protobuf buffers: pairs of `u32` for v4 and 32-byte BE chunks for v6.
    pub fn from_proto_flat(v4_flat: &[u32], v6_bytes: &[u8]) -> Result<Self, IpSetError> {
        if !v4_flat.len().is_multiple_of(2) {
            return Err(IpSetError::InvertedRange);
        }
        if !v6_bytes.len().is_multiple_of(32) {
            return Err(IpSetError::InvalidV6ByteLen(v6_bytes.len()));
        }

        let mut v4 = Vec::with_capacity(v4_flat.len() / 2);
        for &[start, end] in v4_flat.as_chunks::<2>().0 {
            v4.push((start, end));
        }

        let mut v6 = Vec::with_capacity(v6_bytes.len() / 32);
        for &[start_bytes, end_bytes] in v6_bytes.as_chunks::<16>().0.as_chunks::<2>().0 {
            v6.push((
                u128::from_be_bytes(start_bytes),
                u128::from_be_bytes(end_bytes),
            ));
        }

        Self::from_canonical(v4, v6)
    }

    /// Sorts and merges arbitrary/overlapping intervals (handy for inline rules & unit tests).
    pub fn from_ranges(v4: Vec<(u32, u32)>, v6: Vec<(u128, u128)>) -> Result<Self, IpSetError> {
        Ok(Self {
            v4: sort_and_merge_u32(v4)?.into_boxed_slice(),
            v6: sort_and_merge_u128(v6)?.into_boxed_slice(),
        })
    }

    pub fn single(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let n = u32::from(v4);
                Self {
                    v4: Box::new([(n, n)]),
                    v6: Box::new([]),
                }
            }
            IpAddr::V6(v6) => {
                let n = u128::from(v6);
                Self {
                    v4: Box::new([]),
                    v6: Box::new([(n, n)]),
                }
            }
        }
    }

    #[inline(always)]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.contains_v4(v4),
            IpAddr::V6(v6) => self.contains_v6(v6),
        }
    }

    #[inline(always)]
    pub fn contains_v4(&self, ip: Ipv4Addr) -> bool {
        let target = u32::from(ip);
        let idx = self.v4.partition_point(|&(_, end)| end < target);
        idx < self.v4.len() && self.v4[idx].0 <= target
    }

    #[inline(always)]
    pub fn contains_v6(&self, ip: Ipv6Addr) -> bool {
        let target = u128::from(ip);
        let idx = self.v6.partition_point(|&(_, end)| end < target);
        idx < self.v6.len() && self.v6[idx].0 <= target
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

fn validate_canonical<T: Copy + Ord>(ranges: &[(T, T)]) -> Result<(), IpSetError> {
    let mut prev_end: Option<T> = None;
    for &(start, end) in ranges {
        if start > end {
            return Err(IpSetError::InvertedRange);
        }
        if let Some(pe) = prev_end
            && pe >= start
        {
            return Err(IpSetError::NotCanonicalOrder);
        }
        prev_end = Some(end);
    }
    Ok(())
}

fn sort_and_merge_u32(mut ranges: Vec<(u32, u32)>) -> Result<Vec<(u32, u32)>, IpSetError> {
    for &(s, e) in &ranges {
        if s > e {
            return Err(IpSetError::InvertedRange);
        }
    }
    ranges.sort_unstable_by_key(|&(s, _)| s);
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut()
            && s <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(e);
        } else {
            merged.push((s, e));
        }
    }
    Ok(merged)
}

fn sort_and_merge_u128(mut ranges: Vec<(u128, u128)>) -> Result<Vec<(u128, u128)>, IpSetError> {
    for &(s, e) in &ranges {
        if s > e {
            return Err(IpSetError::InvertedRange);
        }
    }
    ranges.sort_unstable_by_key(|&(s, _)| s);
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut()
            && s <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(e);
        } else {
            merged.push((s, e));
        }
    }
    Ok(merged)
}
