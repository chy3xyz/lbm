//! `lbm-memory`: bounded memory meter owned by the runtime.
//!
//! All module memory goes through this meter. There is no host allocator escape
//! hatch: a module that wants bytes must obtain them from an opcode, and every
//! byte produced is accounted for here.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use thiserror::Error;

/// Error returned when a memory allocation would exceed the configured limit.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MemoryError {
    /// The allocation was refused: `requested` bytes do not fit in `available`.
    #[error("memory limit exceeded: requested {requested} bytes, {available} available")]
    LimitExceeded {
        /// Bytes the caller attempted to allocate.
        requested: u64,
        /// Bytes still available under the limit before the attempt.
        available: u64,
    },
}

/// Bounded memory meter tracking currently used, peak and total allocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryMeter {
    limit: u64,
    used: u64,
    peak: u64,
    allocations: u64,
}

impl MemoryMeter {
    /// Create a meter with a hard `limit` in bytes and zero usage.
    pub fn new(limit: u64) -> Self {
        Self {
            limit,
            used: 0,
            peak: 0,
            allocations: 0,
        }
    }

    /// Configured byte limit.
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Bytes currently allocated.
    pub fn used(&self) -> u64 {
        self.used
    }

    /// Highest value of [`MemoryMeter::used`] observed so far.
    pub fn peak(&self) -> u64 {
        self.peak
    }

    /// Number of successful allocations recorded.
    pub fn allocations(&self) -> u64 {
        self.allocations
    }

    /// Account an allocation. Fails without mutating state when the limit would
    /// be exceeded.
    pub fn alloc(&mut self, bytes: u64) -> Result<(), MemoryError> {
        let available = self.limit.saturating_sub(self.used);
        if bytes > available {
            return Err(MemoryError::LimitExceeded {
                requested: bytes,
                available,
            });
        }
        self.used += bytes;
        self.peak = self.peak.max(self.used);
        self.allocations += 1;
        Ok(())
    }

    /// Release `bytes` back to the meter, saturating at zero.
    pub fn free(&mut self, bytes: u64) {
        self.used = self.used.saturating_sub(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meter_enforces_limit() {
        let mut meter = MemoryMeter::new(16);
        meter.alloc(8).unwrap();
        assert_eq!(meter.used(), 8);
        assert!(meter.alloc(9).is_err());
        assert_eq!(meter.peak(), 8);
        meter.free(4);
        meter.alloc(8).unwrap();
        assert_eq!(meter.peak(), 12);
    }
}
