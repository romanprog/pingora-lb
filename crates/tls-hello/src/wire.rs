//! Low-level zero-copy cursor over one or more `TLS` record payload slices.
//!
//! Encapsulating the cursor in its own module ensures higher layers (`record`,
//! `handshake`, `extensions`) cannot bypass bounds checks or corrupt internal offsets.

/// Zero-allocation bounded cursor over one or more `TLS` record payload slices.
#[derive(Clone, Copy)]
pub(crate) struct RecordCursor<'a, 's> {
    chunks: &'s [&'a [u8]],
    chunk_idx: usize,
    offset: usize,
    remaining: usize,
}

impl<'a, 's> RecordCursor<'a, 's> {
    pub(crate) const fn new(chunks: &'s [&'a [u8]], remaining: usize) -> Self {
        Self {
            chunks,
            chunk_idx: 0,
            offset: 0,
            remaining,
        }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.remaining == 0
    }

    fn advance_empty_chunks(&mut self) {
        while self.chunk_idx < self.chunks.len() && self.offset >= self.chunks[self.chunk_idx].len()
        {
            self.chunk_idx += 1;
            self.offset = 0;
        }
    }

    pub(crate) fn read_u8(&mut self) -> Option<u8> {
        if self.remaining == 0 {
            return None;
        }
        self.advance_empty_chunks();
        let chunk = self.chunks.get(self.chunk_idx)?;
        let byte = *chunk.get(self.offset)?;
        self.offset += 1;
        self.remaining -= 1;
        Some(byte)
    }

    pub(crate) fn read_u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes([self.read_u8()?, self.read_u8()?]))
    }

    pub(crate) fn read_u24(&mut self) -> Option<usize> {
        let b0 = self.read_u8()?;
        let b1 = self.read_u8()?;
        let b2 = self.read_u8()?;
        Some((usize::from(b0) << 16) | (usize::from(b1) << 8) | usize::from(b2))
    }

    pub(crate) fn skip(&mut self, mut len: usize) -> Option<()> {
        if len > self.remaining {
            return None;
        }
        while len > 0 {
            self.advance_empty_chunks();
            let chunk = self.chunks.get(self.chunk_idx)?;
            let step = (chunk.len() - self.offset).min(len);
            self.offset += step;
            self.remaining -= step;
            len -= step;
        }
        Some(())
    }

    pub(crate) fn take_subcursor(&mut self, len: usize) -> Option<Self> {
        if len > self.remaining {
            return None;
        }
        let sub = Self {
            chunks: self.chunks,
            chunk_idx: self.chunk_idx,
            offset: self.offset,
            remaining: len,
        };
        self.skip(len)?;
        Some(sub)
    }

    pub(crate) fn read_contiguous_slice(&mut self, len: usize) -> Option<&'a [u8]> {
        if len > self.remaining {
            return None;
        }
        if len == 0 {
            return Some(&[]);
        }
        self.advance_empty_chunks();
        let chunk = self.chunks.get(self.chunk_idx)?;
        let end = self.offset.checked_add(len)?;
        let slice = chunk.get(self.offset..end)?;
        self.offset = end;
        self.remaining -= len;
        Some(slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_multi_byte_integers_across_chunk_boundaries() {
        let chunks: [&[u8]; 3] = [&[0x01], &[0x02, 0x03], &[0x04, 0x05, 0x06]];
        let mut cursor = RecordCursor::new(&chunks, 6);

        assert_eq!(cursor.read_u16(), Some(0x0102));
        assert_eq!(cursor.read_u24(), Some(0x030405));
        assert_eq!(cursor.read_u8(), Some(0x06));
        assert!(cursor.is_empty());
        assert_eq!(cursor.read_u8(), None);
    }

    #[test]
    fn subcursor_enforces_length_bounds_and_advances_parent() {
        let chunks: [&[u8]; 2] = [&[0xAA, 0xBB], &[0xCC, 0xDD]];
        let mut cursor = RecordCursor::new(&chunks, 4);

        let mut sub = cursor.take_subcursor(3).unwrap();
        assert_eq!(sub.read_u16(), Some(0xAABB));
        assert_eq!(sub.read_u8(), Some(0xCC));
        assert_eq!(sub.read_u8(), None);

        assert_eq!(cursor.read_u8(), Some(0xDD));
        assert!(cursor.is_empty());
    }

    #[test]
    fn read_contiguous_slice_borrows_within_chunk_and_rejects_split_slice() {
        let chunks: [&[u8]; 2] = [b"ab", b"cd"];
        let mut cursor = RecordCursor::new(&chunks, 4);

        assert_eq!(cursor.read_contiguous_slice(2), Some(b"ab".as_slice()));
        assert_eq!(cursor.read_contiguous_slice(2), Some(b"cd".as_slice()));

        let mut split_cursor = RecordCursor::new(&chunks, 4);
        assert_eq!(split_cursor.read_contiguous_slice(3), None);
    }
}
