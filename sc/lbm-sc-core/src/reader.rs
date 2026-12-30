//! Safe, bounded binary reader/writer primitives (no `unsafe`, no panics).

use crate::types::{MAX_STRING_BYTES, ScError, ScHash, ScSpan};

/// Bounded slice cursor used by all fail-closed decoders.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Create a reader over `bytes` starting at offset zero.
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    /// Number of unread bytes.
    pub(crate) fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    /// Current byte offset.
    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    /// Consume exactly `n` bytes using checked arithmetic.
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], ScError> {
        let end = self.pos.checked_add(n).ok_or(ScError::LengthOverflow)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(ScError::UnexpectedEof)?;
        self.pos = end;
        Ok(slice)
    }

    /// Consume a single byte.
    pub(crate) fn byte(&mut self) -> Result<u8, ScError> {
        Ok(self.take(1)?[0])
    }

    /// Consume a little-endian `u16`.
    pub(crate) fn u16_le(&mut self) -> Result<u16, ScError> {
        let raw = self.take(2)?;
        Ok(u16::from_le_bytes([raw[0], raw[1]]))
    }

    /// Consume a little-endian `u32`.
    pub(crate) fn u32_le(&mut self) -> Result<u32, ScError> {
        let raw = self.take(4)?;
        Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    /// Consume a little-endian `u64`.
    pub(crate) fn u64_le(&mut self) -> Result<u64, ScError> {
        let raw = self.take(8)?;
        let mut out = [0u8; 8];
        out.copy_from_slice(raw);
        Ok(u64::from_le_bytes(out))
    }

    /// Consume a 32-byte hash.
    pub(crate) fn hash(&mut self) -> Result<ScHash, ScError> {
        let raw = self.take(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(raw);
        Ok(out)
    }

    /// Consume a `[u32 LE length][utf8]` string with bounded length.
    pub(crate) fn string(&mut self) -> Result<String, ScError> {
        let len = usize::try_from(self.u32_le()?).map_err(|_| ScError::LimitExceeded)?;
        if len > MAX_STRING_BYTES {
            return Err(ScError::LimitExceeded);
        }
        let raw = self.take(len)?;
        String::from_utf8(raw.to_vec()).map_err(|_| ScError::InvalidUtf8)
    }

    /// Consume an optional string (`0x00` absent / `0x01` present).
    pub(crate) fn opt_string(&mut self) -> Result<Option<String>, ScError> {
        match self.byte()? {
            0 => Ok(None),
            1 => Ok(Some(self.string()?)),
            _ => Err(ScError::InvalidTag),
        }
    }

    /// Consume a bounded list of strings.
    pub(crate) fn string_vec(&mut self, max_len: usize) -> Result<Vec<String>, ScError> {
        let count = self.bounded_count(max_len)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.string()?);
        }
        Ok(out)
    }

    /// Consume a `u32 LE` count bounded by `max_len`.
    pub(crate) fn bounded_count(&mut self, max_len: usize) -> Result<usize, ScError> {
        let count = usize::try_from(self.u32_le()?).map_err(|_| ScError::LimitExceeded)?;
        if count > max_len {
            return Err(ScError::LimitExceeded);
        }
        Ok(count)
    }

    /// Consume a bounded optional source span.
    pub(crate) fn opt_span(&mut self) -> Result<Option<ScSpan>, ScError> {
        match self.byte()? {
            0 => Ok(None),
            1 => {
                let start = self.u32_le()?;
                let end = self.u32_le()?;
                if start > end {
                    return Err(ScError::InvalidSpan);
                }
                Ok(Some(ScSpan { start, end }))
            }
            _ => Err(ScError::InvalidTag),
        }
    }

    /// Require that every byte of the underlying slice has been consumed.
    pub(crate) fn finish(self) -> Result<(), ScError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(ScError::TrailingBytes)
        }
    }
}

/// Growable canonical byte buffer with checked length helpers.
#[derive(Default)]
pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// Create an empty writer.
    pub(crate) fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Create a writer with a preallocated capacity hint.
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    /// Append raw bytes, enforcing `max_total` on the resulting length.
    pub(crate) fn bytes(&mut self, raw: &[u8], max_total: usize) -> Result<(), ScError> {
        let next = self
            .buf
            .len()
            .checked_add(raw.len())
            .ok_or(ScError::LengthOverflow)?;
        if next > max_total {
            return Err(ScError::LimitExceeded);
        }
        self.buf.extend_from_slice(raw);
        Ok(())
    }

    /// Append a single byte.
    pub(crate) fn byte(&mut self, byte: u8, max_total: usize) -> Result<(), ScError> {
        self.bytes(&[byte], max_total)
    }

    /// Append a little-endian `u32`.
    pub(crate) fn u32_le(&mut self, val: u32, max_total: usize) -> Result<(), ScError> {
        self.bytes(&val.to_le_bytes(), max_total)
    }

    /// Append a little-endian `u64`.
    pub(crate) fn u64_le(&mut self, val: u64, max_total: usize) -> Result<(), ScError> {
        self.bytes(&val.to_le_bytes(), max_total)
    }

    /// Append a 32-byte hash.
    pub(crate) fn hash(&mut self, hash: &ScHash, max_total: usize) -> Result<(), ScError> {
        self.bytes(hash, max_total)
    }

    /// Append a `[u32 LE length][utf8]` string.
    pub(crate) fn string(&mut self, s: &str, max_total: usize) -> Result<(), ScError> {
        let len = u32::try_from(s.len()).map_err(|_| ScError::LimitExceeded)?;
        self.u32_le(len, max_total)?;
        self.bytes(s.as_bytes(), max_total)
    }

    /// Append an optional string.
    pub(crate) fn opt_string(
        &mut self,
        s: &Option<String>,
        max_total: usize,
    ) -> Result<(), ScError> {
        match s {
            None => self.byte(0, max_total),
            Some(s) => {
                self.byte(1, max_total)?;
                self.string(s, max_total)
            }
        }
    }

    /// Append a bounded list of strings.
    pub(crate) fn string_vec(&mut self, list: &[String], max_total: usize) -> Result<(), ScError> {
        let len = u32::try_from(list.len()).map_err(|_| ScError::LimitExceeded)?;
        self.u32_le(len, max_total)?;
        for item in list {
            self.string(item, max_total)?;
        }
        Ok(())
    }

    /// Append an optional source span.
    pub(crate) fn opt_span(
        &mut self,
        span: &Option<ScSpan>,
        max_total: usize,
    ) -> Result<(), ScError> {
        match span {
            None => self.byte(0, max_total),
            Some(ScSpan { start, end }) => {
                if start > end {
                    return Err(ScError::InvalidSpan);
                }
                self.byte(1, max_total)?;
                self.u32_le(*start, max_total)?;
                self.u32_le(*end, max_total)
            }
        }
    }

    /// Consume the buffer.
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}
