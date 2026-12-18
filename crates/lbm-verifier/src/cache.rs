//! Bounded verified-module cache (ADR-018, P1-4).
//!
//! Verification is pure and deterministic in `(canonical module bytes,
//! VerifyPolicy)`. A cache entry is keyed by exactly that pair: the module's
//! canonical hash and the policy hash. A hit returns the previously issued
//! [`VerifiedModule`] token, which is still bound to the same policy hash and
//! canonical bytes, so the cache can never widen authority or return a token
//! for a module that was not verified under the caller's policy.
//!
//! The cache is intentionally an in-memory, bounded FIFO. It is a performance
//! aid, not a trust store: clearing it or missing it simply re-runs `verify`.

use std::collections::{HashMap, VecDeque};

use lbm_canonical::CanonicalModule;
use lbm_core::Hash256;

use crate::{VerificationError, VerifiedModule, VerifyPolicy, verify};

/// Default maximum number of cached module/policy pairs.
pub const DEFAULT_CACHE_CAPACITY: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    module_hash: Hash256,
    policy_hash: Hash256,
}

/// Bounded in-memory cache of verification results.
#[derive(Debug)]
pub struct VerificationCache {
    capacity: usize,
    entries: HashMap<CacheKey, VerifiedModule>,
    order: VecDeque<CacheKey>,
    hits: u64,
    misses: u64,
}

impl VerificationCache {
    /// Create a cache holding at most `capacity` module/policy pairs
    /// (`capacity` is clamped to at least 1).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
            hits: 0,
            misses: 0,
        }
    }

    /// Cache with [`DEFAULT_CACHE_CAPACITY`] entries.
    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_CACHE_CAPACITY)
    }

    /// Verify `module` under `policy`, reusing a cached token when the exact
    /// `(module_hash, policy_hash)` pair was verified before.
    ///
    /// Returns `(verified, cache_hit)`. Rejections are never cached.
    pub fn verify(
        &mut self,
        module: &CanonicalModule,
        policy: &VerifyPolicy,
    ) -> Result<(VerifiedModule, bool), VerificationError> {
        let key = CacheKey {
            module_hash: module.module_hash(),
            policy_hash: policy.hash(),
        };
        if let Some(verified) = self.entries.get(&key) {
            self.hits += 1;
            return Ok((verified.clone(), true));
        }
        self.misses += 1;
        let verified = verify(module, policy)?;
        if self.entries.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key, verified.clone());
        self.order.push_back(key);
        Ok((verified, false))
    }

    /// Number of cache hits since creation.
    pub fn hits(&self) -> u64 {
        self.hits
    }

    /// Number of cache misses since creation.
    pub fn misses(&self) -> u64 {
        self.misses
    }

    /// Number of entries currently cached.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no entries are cached.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Maximum number of entries.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Drop all cached entries (statistics are kept).
    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

impl Default for VerificationCache {
    fn default() -> Self {
        Self::with_default_capacity()
    }
}
