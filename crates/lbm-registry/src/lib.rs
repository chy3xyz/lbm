//! `lbm-registry`: Semantic Module Registry 0.1.
//!
//! The registry is a **store of artifacts and audit history**, never an
//! authority:
//!
//! * Modules are stored **content-addressed** by `ModuleHash` of their
//!   canonical bytes. Logical identity `(module_id, version)` is pinned to
//!   exactly one hash; names are unique among all entries.
//! * [`Registry::register`] re-parses the bytes, re-canonicalizes them and
//!   runs the verifier under the caller-supplied policy. Rejected modules are
//!   never stored, but a [`VerificationRecord`] describing the attempt is
//!   appended to the history.
//! * A stored `VerificationRecord` (even an accepted one, even under the very
//!   same policy hash) **never substitutes for verification**.
//!   [`Registry::instantiate`] parses and verifies the bytes from scratch
//!   under the caller's own [`VerifyPolicy`] before handing out a
//!   [`VerifiedModule`].
//! * Revocation is a registry-local flag: a revoked module stays visible for
//!   audit, can no longer be found by lookup queries and cannot be
//!   instantiated. Revocation never rewrites history.
//!
//! Wire format (`registry.lbmreg`, all integers little-endian):
//!
//! ```text
//! Header (32 bytes)
//!   0..8   magic "LBMREG01"
//!   8..10  version u16 = 1
//!   10..12 flags u16 = 0
//!   12..16 entry_count u32
//!   16..20 record_count u32
//!   20..24 reserved u32 = 0
//!   24..32 next_sequence u64
//!
//! Entry (sorted strictly ascending by module_hash)
//!   module_hash [32] | major u16 | minor u16 | patch u16 |
//!   declared_effects u64 | registered_sequence u64 | revoked u8 |
//!   name_len u16 | module_id_len u16 | intent_len u16 | reason_len u16 |
//!   bytes_len u32 | name | module_id | intent_id | revoke_reason | bytes
//!
//! Record
//!   sequence u64 | module_hash [32] | policy_hash [32] |
//!   verifier_version_len u16 | purpose u8 | accepted u8 |
//!   diagnostic_count u32 | digest [32] | verifier_version
//! ```
//!
//! A record's `digest` is
//! `SHA-256("LBM-REGISTRY-RECORD-V0.1|seq|module_hash|policy_hash|verifier_version|purpose|accepted|diagnostic_count")`.
//! It makes history self-checking (accidental corruption is detected); it
//! is not a signature and proves nothing about the verifier.
//!
//! # Crash safety and concurrency
//!
//! [`Registry::save_to_dir`] takes an advisory writer lock (`registry.lock`,
//! created with `create_new` so it fails closed when held) and writes every
//! file atomically: bytes go to a fixed `<name>.tmp` sibling, are `fsync`ed,
//! renamed over the destination and the parent directory is `fsync`ed on Unix.
//! Objects are written before the index, so a crash leaves either the previous
//! complete image or the new one, never a mix. Leftover `*.tmp` files are
//! ignored by [`Registry::load_from_dir`] and removed by the next save.
//! [`Registry::load_from_dir`] also re-checks every object file against the
//! index, so a missing or altered object is reported as
//! [`RegistryError::CorruptObject`] instead of being served.
//!
//! A lock left behind by a crashed writer is not broken automatically (pids
//! are not portable): the operator confirms no writer is active and removes
//! `registry.lock`. On-disk images carry a format version; older versions go
//! through [`migrate_image`], newer versions are rejected.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use lbm_canonical::{CanonicalModule, CodecLimits, from_parsed};
use lbm_core::{Diagnostic, EffectSet, Hash256, ModuleVersion, VERIFIER_VERSION};
use lbm_hash::{module_hash, sha256};
use lbm_parser::{ParserConfig, parse_module};
use lbm_verifier::{VerifiedModule, VerifyPolicy, verify};
use thiserror::Error;

/// Magic bytes at the start of a registry image.
pub const REGISTRY_MAGIC: [u8; 8] = *b"LBMREG01";
/// On-disk registry image format version written by this crate.
pub const REGISTRY_VERSION: u16 = 1;
/// Oldest on-disk image version [`Registry::decode`] can migrate. Version 1 is
/// the first published format, so today there is no older version.
pub const OLDEST_SUPPORTED_VERSION: u16 = 1;
/// File name of the self-contained index inside a registry directory.
pub const REGISTRY_FILE: &str = "registry.lbmreg";
/// Sub-directory holding one `<module_hash>.lbm` copy per stored module.
pub const OBJECTS_DIR: &str = "objects";
/// Advisory writer lock file inside a registry directory.
pub const LOCK_FILE: &str = "registry.lock";
/// Suffix of in-flight atomic-write files inside a registry directory.
pub const TEMP_SUFFIX: &str = ".tmp";
/// Domain prefix for the digest of a [`VerificationRecord`].
pub const RECORD_DOMAIN: &str = "LBM-REGISTRY-RECORD-V0.1";

/// Fixed size of the registry image header in bytes.
pub const HEADER_SIZE: usize = 32;
/// Maximum number of module entries a registry may hold.
pub const MAX_ENTRIES: usize = 1_024;
/// Maximum number of verification records a registry may hold.
pub const MAX_RECORDS: usize = 16_384;
/// Maximum byte length of a registered module name.
pub const MAX_NAME_LEN: usize = 256;
/// Maximum byte length of a revocation reason.
pub const MAX_REVOKE_REASON_LEN: usize = 1_024;
/// Maximum canonical module size accepted by the registry (8 MiB).
pub const MAX_MODULE_BYTES: usize = 8 << 20;
/// Maximum encoded registry image size accepted (64 MiB).
pub const MAX_REGISTRY_BYTES: usize = 64 << 20;

/// Errors returned by registry operations.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum RegistryError {
    /// The module name is empty, too long or contains invalid characters.
    #[error("invalid module name: {0}")]
    InvalidName(String),
    /// The supplied bytes are not a valid module.
    #[error("invalid module bytes: {0}")]
    InvalidModule(String),
    /// The verifier rejected the module under the supplied policy.
    #[error("module '{module_hash:?}' was rejected by the verifier")]
    VerificationFailed {
        /// Hash of the rejected module.
        module_hash: Hash256,
        /// Diagnostics explaining the rejection.
        diagnostics: Vec<Diagnostic>,
    },
    /// Another active module already uses the requested name.
    #[error("name '{name}' is already used by registered module {existing:?}")]
    NameConflict {
        /// Requested name.
        name: String,
        /// Hash of the module already holding the name.
        existing: Hash256,
    },
    /// The same module id and version is already pinned to another content hash.
    #[error("module '{module_id}' version {version:?} is already pinned to another hash")]
    VersionConflict {
        /// Logical module id.
        module_id: String,
        /// Conflicting version.
        version: ModuleVersion,
        /// Content hash already registered for that id and version.
        existing: Hash256,
    },
    /// No module with the given hash is registered.
    #[error("module {0:?} is not registered")]
    UnknownModule(Hash256),
    /// The module is revoked and cannot be used.
    #[error("module {module_hash:?} is revoked: {reason}")]
    Revoked {
        /// Hash of the revoked module.
        module_hash: Hash256,
        /// Recorded revocation reason.
        reason: String,
    },
    /// The module is already in revoked state.
    #[error("module {0:?} is already revoked")]
    AlreadyRevoked(Hash256),
    /// A revocation was attempted with an empty reason.
    #[error("revocation reason must not be empty")]
    EmptyRevocationReason,
    /// A registry capacity limit would be exceeded.
    #[error("registry limit exceeded: {0}")]
    LimitExceeded(String),
    /// The image bytes are not a valid registry image.
    #[error("malformed registry image: {0}")]
    MalformedRegistry(String),
    /// Another writer holds the registry lock.
    #[error(
        "registry at '{path}' is locked by another writer (remove the lock file only if no writer is active)"
    )]
    Locked {
        /// Path of the lock file.
        path: String,
    },
    /// A stored module object is missing or fails its integrity check.
    #[error("stored object {module_hash:?} is missing or corrupt: {reason}")]
    CorruptObject {
        /// Hash the object was stored under.
        module_hash: Hash256,
        /// Why the object failed validation.
        reason: String,
    },
    /// Filesystem or stream I/O failed.
    #[error("registry I/O error: {0}")]
    Io(String),
}

/// Advisory exclusive writer lock for a registry directory.
///
/// The lock is a `registry.lock` file created with `create_new(true)`, so two
/// writers cannot both hold it; a second [`RegistryLock::acquire`] (in this or
/// another process) fails with [`RegistryError::Locked`]. Dropping the guard
/// removes the file. The lock is not re-entrant: do not call
/// [`Registry::save_to_dir`] while holding a guard for the same directory, use
/// [`Registry::save_to_dir_locked`] instead.
#[derive(Debug)]
pub struct RegistryLock {
    path: PathBuf,
}

impl RegistryLock {
    /// Take the writer lock for `dir`, creating the directory if needed.
    pub fn acquire(dir: impl AsRef<Path>) -> Result<Self, RegistryError> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir).map_err(|error| RegistryError::Io(error.to_string()))?;
        let path = dir.join(LOCK_FILE);
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(RegistryError::Locked {
                    path: path.display().to_string(),
                });
            }
            Err(error) => return Err(RegistryError::Io(error.to_string())),
        };
        let body = format!("pid={}\nversion={REGISTRY_VERSION}\n", std::process::id());
        if let Err(error) = file
            .write_all(body.as_bytes())
            .and_then(|()| file.sync_all())
        {
            let _ = std::fs::remove_file(&path);
            return Err(RegistryError::Io(error.to_string()));
        }
        sync_dir(dir);
        Ok(Self { path })
    }

    /// Path of the lock file held by this guard.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for RegistryLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Migration hook for older on-disk registry images.
///
/// [`Registry::decode`] calls this only when an image's version is below
/// [`REGISTRY_VERSION`]; the returned image is parsed and fully re-validated
/// as the current format. Version 1 is both the current and the oldest
/// published format, so there is nothing to migrate yet and every call is
/// rejected. A future format bump adds its migration step here.
pub fn migrate_image(from_version: u16, _image: &[u8]) -> Result<Vec<u8>, RegistryError> {
    Err(RegistryError::MalformedRegistry(format!(
        "no migration path from registry version {from_version} to {REGISTRY_VERSION}"
    )))
}

/// Why a verification was run. Every run appends a [`VerificationRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordPurpose {
    /// Record written when a module was registered.
    Registration = 1,
    /// Record written when a module was instantiated.
    Instantiation = 2,
}

impl RecordPurpose {
    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Registration),
            2 => Some(Self::Instantiation),
            _ => None,
        }
    }
}

/// Self-checking audit record of one verification run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationRecord {
    /// Monotonic record sequence number (starts at 0).
    pub sequence: u64,
    /// Hash of the verified module.
    pub module_hash: Hash256,
    /// Hash of the policy used for verification.
    pub policy_hash: Hash256,
    /// Verifier version string.
    pub verifier_version: String,
    /// Why verification was run.
    pub purpose: RecordPurpose,
    /// Whether verification was accepted.
    pub accepted: bool,
    /// Number of diagnostics produced.
    pub diagnostic_count: u32,
    /// Self-check digest binding the fields above.
    pub digest: Hash256,
}

impl VerificationRecord {
    fn new(
        sequence: u64,
        module_hash: Hash256,
        policy_hash: Hash256,
        purpose: RecordPurpose,
        accepted: bool,
        diagnostic_count: u32,
    ) -> Self {
        let mut record = Self {
            sequence,
            module_hash,
            policy_hash,
            verifier_version: VERIFIER_VERSION.to_string(),
            purpose,
            accepted,
            diagnostic_count,
            digest: Hash256::ZERO,
        };
        record.digest = record.compute_digest();
        record
    }

    fn compute_digest(&self) -> Hash256 {
        let material = format!(
            "{RECORD_DOMAIN}|{}|{}|{}|{}|{}|{}|{}",
            self.sequence,
            self.module_hash.to_hex(),
            self.policy_hash.to_hex(),
            self.verifier_version,
            self.purpose as u8,
            u8::from(self.accepted),
            self.diagnostic_count
        );
        sha256(material.as_bytes())
    }

    /// Recompute and compare the record digest.
    pub fn digest_valid(&self) -> bool {
        self.digest == self.compute_digest()
    }
}

/// A stored module together with its registry metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryEntry {
    /// Content hash of the module.
    pub module_hash: Hash256,
    /// Exchange name the module was registered under.
    pub name: String,
    /// Logical module id.
    pub module_id: String,
    /// Module version.
    pub version: ModuleVersion,
    /// Intent id the module implements.
    pub intent_id: String,
    /// Effects declared by the module.
    pub declared_effects: EffectSet,
    /// Sequence number of the registration record.
    pub registered_sequence: u64,
    revoked_reason: Option<String>,
    bytes: Vec<u8>,
    canonical: CanonicalModule,
}

impl RegistryEntry {
    /// True when the module has been revoked.
    pub fn is_revoked(&self) -> bool {
        self.revoked_reason.is_some()
    }

    /// Reason recorded when the module was revoked, if it was.
    pub fn revoke_reason(&self) -> Option<&str> {
        self.revoked_reason.as_deref()
    }

    /// Canonical module bytes exactly as registered.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The canonical module (already re-parsed and hash-checked at load).
    pub fn canonical(&self) -> &CanonicalModule {
        &self.canonical
    }
}

/// Result of `register*`. `newly_registered` is false when the exact same
/// module bytes were already stored (idempotent re-verification).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    /// Hash of the registered module.
    pub module_hash: Hash256,
    /// False when identical bytes were already stored (idempotent re-registration).
    pub newly_registered: bool,
    /// Verification record appended for this registration.
    pub record: VerificationRecord,
}

/// Content-addressed store of canonical modules plus its verification log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry {
    entries: BTreeMap<Hash256, RegistryEntry>,
    records: Vec<VerificationRecord>,
    next_sequence: u64,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            records: Vec::new(),
            next_sequence: 0,
        }
    }

    /// Number of stored module entries, including revoked ones.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no modules are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every stored module, including revoked ones, ordered by module hash.
    pub fn entries(&self) -> impl Iterator<Item = &RegistryEntry> {
        self.entries.values()
    }

    /// Look up an entry by content hash (including revoked modules).
    pub fn get(&self, module_hash: &Hash256) -> Option<&RegistryEntry> {
        self.entries.get(module_hash)
    }

    /// Active (non-revoked) module with a given exchange name.
    pub fn find_by_name(&self, name: &str) -> Option<&RegistryEntry> {
        self.entries
            .values()
            .find(|entry| entry.name == name && !entry.is_revoked())
    }

    /// Active module with a given logical identity.
    pub fn find_version(&self, module_id: &str, version: ModuleVersion) -> Option<&RegistryEntry> {
        self.entries.values().find(|entry| {
            entry.module_id == module_id && entry.version == version && !entry.is_revoked()
        })
    }

    /// Active modules implementing an intent id, ordered by module hash.
    pub fn find_by_intent(&self, intent_id: &str) -> Vec<&RegistryEntry> {
        self.entries
            .values()
            .filter(|entry| entry.intent_id == intent_id && !entry.is_revoked())
            .collect()
    }

    /// Active modules whose declared effects cover every effect in `required`.
    pub fn entries_with_effects(&self, required: EffectSet) -> Vec<&RegistryEntry> {
        self.entries
            .values()
            .filter(|entry| !entry.is_revoked() && entry.declared_effects.contains(required))
            .collect()
    }

    /// All verification records in sequence order.
    pub fn records(&self) -> &[VerificationRecord] {
        &self.records
    }

    /// Retain only the newest `keep` verification records, returning how many
    /// were removed.
    ///
    /// Retention hook for long-running services: sequence numbers are never
    /// reused, so pruning old attempts does not change the meaning of the
    /// remaining self-checking records. Module entries and revocation state
    /// are never pruned — only verification attempts are.
    pub fn prune_records(&mut self, keep: usize) -> usize {
        let removed = self.records.len().saturating_sub(keep);
        if removed > 0 {
            self.records.drain(..removed);
        }
        removed
    }

    /// Verification records concerning one module, in sequence order.
    pub fn records_for(&self, module_hash: &Hash256) -> Vec<&VerificationRecord> {
        self.records
            .iter()
            .filter(|record| record.module_hash == *module_hash)
            .collect()
    }

    fn push_record(
        &mut self,
        module_hash: Hash256,
        policy_hash: Hash256,
        purpose: RecordPurpose,
        accepted: bool,
        diagnostic_count: u32,
    ) -> Result<VerificationRecord, RegistryError> {
        if self.records.len() >= MAX_RECORDS {
            return Err(RegistryError::LimitExceeded(
                "verification history is full".into(),
            ));
        }
        let record = VerificationRecord::new(
            self.next_sequence,
            module_hash,
            policy_hash,
            purpose,
            accepted,
            diagnostic_count,
        );
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| RegistryError::LimitExceeded("sequence overflow".into()))?;
        self.records.push(record.clone());
        Ok(record)
    }

    /// Verify `canonical` under `policy`, appending an audit record whichever
    /// way the verdict goes.
    fn verify_and_record(
        &mut self,
        module_hash: Hash256,
        policy: &VerifyPolicy,
        purpose: RecordPurpose,
        canonical: &CanonicalModule,
    ) -> Result<VerificationRecord, RegistryError> {
        let policy_hash = policy.hash();
        match verify(canonical, policy) {
            Ok(_) => self.push_record(module_hash, policy_hash, purpose, true, 0),
            Err(error) => {
                let diagnostic_count = error.report.diagnostics.len() as u32;
                self.push_record(module_hash, policy_hash, purpose, false, diagnostic_count)?;
                Err(RegistryError::VerificationFailed {
                    module_hash,
                    diagnostics: error.report.diagnostics,
                })
            }
        }
    }

    /// Register a canonical module under an exchange name.
    ///
    /// The module is stored only when the receiver's verifier accepts it
    /// under `policy`; a rejected attempt is logged and returns
    /// [`RegistryError::VerificationFailed`].
    pub fn register(
        &mut self,
        name: &str,
        canonical: &CanonicalModule,
        policy: &VerifyPolicy,
    ) -> Result<Registration, RegistryError> {
        self.register_bytes(name, canonical.bytes(), policy)
    }

    /// Register canonical module **bytes**. The bytes are re-parsed,
    /// re-canonicalized and compared before anything else so a caller cannot
    /// smuggle in a mismatched in-memory module object.
    pub fn register_bytes(
        &mut self,
        name: &str,
        bytes: &[u8],
        policy: &VerifyPolicy,
    ) -> Result<Registration, RegistryError> {
        validate_name(name)?;
        let canonical = decode_canonical(bytes)?;
        let module_hash = canonical.module_hash();

        if let Some(existing) = self.entries.get(&module_hash) {
            if existing.name != name {
                return Err(RegistryError::NameConflict {
                    name: name.to_string(),
                    existing: module_hash,
                });
            }
            if let Some(reason) = existing.revoke_reason() {
                return Err(RegistryError::Revoked {
                    module_hash,
                    reason: reason.to_string(),
                });
            }
            let record = self.verify_and_record(
                module_hash,
                policy,
                RecordPurpose::Registration,
                &canonical,
            )?;
            return Ok(Registration {
                module_hash,
                newly_registered: false,
                record,
            });
        }

        // Logical identity is pinned across the entire history: names, and
        // `(module_id, version)` pairs, can never point at two different
        // artifacts (revoked entries included).
        if let Some(other) = self
            .entries
            .values()
            .find(|entry| entry.name == name && entry.module_hash != module_hash)
        {
            return Err(RegistryError::NameConflict {
                name: name.to_string(),
                existing: other.module_hash,
            });
        }
        let header = &canonical.module().header;
        if let Some(other) = self.entries.values().find(|entry| {
            entry.module_id == header.module_id.0
                && entry.version == header.version
                && entry.module_hash != module_hash
        }) {
            return Err(RegistryError::VersionConflict {
                module_id: header.module_id.0.clone(),
                version: header.version,
                existing: other.module_hash,
            });
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(RegistryError::LimitExceeded("too many modules".into()));
        }

        let record =
            self.verify_and_record(module_hash, policy, RecordPurpose::Registration, &canonical)?;

        let module = canonical.module();
        let entry = RegistryEntry {
            module_hash,
            name: name.to_string(),
            module_id: module.header.module_id.0.clone(),
            version: module.header.version,
            intent_id: module.intent.intent_id.clone(),
            declared_effects: module.effects.declared,
            registered_sequence: record.sequence,
            revoked_reason: None,
            bytes: canonical.bytes().to_vec(),
            canonical: canonical.clone(),
        };
        self.entries.insert(module_hash, entry);
        Ok(Registration {
            module_hash,
            newly_registered: true,
            record,
        })
    }

    /// Revoke a stored module. The entry stays for audit but disappears from
    /// lookup queries and can no longer be instantiated.
    pub fn revoke(&mut self, module_hash: &Hash256, reason: &str) -> Result<(), RegistryError> {
        if reason.trim().is_empty() {
            return Err(RegistryError::EmptyRevocationReason);
        }
        if reason.len() > MAX_REVOKE_REASON_LEN {
            return Err(RegistryError::LimitExceeded(
                "revocation reason too long".into(),
            ));
        }
        let entry = self
            .entries
            .get_mut(module_hash)
            .ok_or(RegistryError::UnknownModule(*module_hash))?;
        if entry.is_revoked() {
            return Err(RegistryError::AlreadyRevoked(*module_hash));
        }
        entry.revoked_reason = Some(reason.to_string());
        Ok(())
    }

    /// Freshly verify a stored module under the **caller's** policy and
    /// return the resulting token. Stored verification records are ignored
    /// for this decision; every attempt is appended to the history.
    pub fn instantiate(
        &mut self,
        module_hash: &Hash256,
        policy: &VerifyPolicy,
    ) -> Result<VerifiedModule, RegistryError> {
        let entry = self
            .entries
            .get(module_hash)
            .ok_or(RegistryError::UnknownModule(*module_hash))?;
        if let Some(reason) = entry.revoke_reason() {
            return Err(RegistryError::Revoked {
                module_hash: *module_hash,
                reason: reason.to_string(),
            });
        }
        let canonical = entry.canonical.clone();
        let policy_hash = policy.hash();
        match verify(&canonical, policy) {
            Ok(verified) => {
                self.push_record(
                    *module_hash,
                    policy_hash,
                    RecordPurpose::Instantiation,
                    true,
                    0,
                )?;
                Ok(verified)
            }
            Err(error) => {
                let diagnostic_count = error.report.diagnostics.len() as u32;
                self.push_record(
                    *module_hash,
                    policy_hash,
                    RecordPurpose::Instantiation,
                    false,
                    diagnostic_count,
                )?;
                Err(RegistryError::VerificationFailed {
                    module_hash: *module_hash,
                    diagnostics: error.report.diagnostics,
                })
            }
        }
    }

    /// Deterministic registry image.
    pub fn encode(&self) -> Result<Vec<u8>, RegistryError> {
        let entry_count = u32::try_from(self.entries.len())
            .map_err(|_| RegistryError::LimitExceeded("too many modules".into()))?;
        let record_count = u32::try_from(self.records.len())
            .map_err(|_| RegistryError::LimitExceeded("too many records".into()))?;
        let mut out = Vec::new();
        out.extend_from_slice(&REGISTRY_MAGIC);
        out.extend_from_slice(&REGISTRY_VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&entry_count.to_le_bytes());
        out.extend_from_slice(&record_count.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&self.next_sequence.to_le_bytes());

        for entry in self.entries.values() {
            let name = entry.name.as_bytes();
            let module_id = entry.module_id.as_bytes();
            let intent = entry.intent_id.as_bytes();
            let reason = entry.revoke_reason().unwrap_or("").as_bytes();
            let too_long = || RegistryError::LimitExceeded("metadata field too long".into());
            let name_len = u16::try_from(name.len()).map_err(|_| too_long())?;
            let id_len = u16::try_from(module_id.len()).map_err(|_| too_long())?;
            let intent_len = u16::try_from(intent.len()).map_err(|_| too_long())?;
            let reason_len = u16::try_from(reason.len()).map_err(|_| too_long())?;
            let bytes_len = u32::try_from(entry.bytes.len())
                .map_err(|_| RegistryError::LimitExceeded("module too large".into()))?;
            out.extend_from_slice(entry.module_hash.as_bytes());
            out.extend_from_slice(&entry.version.major.to_le_bytes());
            out.extend_from_slice(&entry.version.minor.to_le_bytes());
            out.extend_from_slice(&entry.version.patch.to_le_bytes());
            out.extend_from_slice(&entry.declared_effects.bits().to_le_bytes());
            out.extend_from_slice(&entry.registered_sequence.to_le_bytes());
            out.push(u8::from(entry.is_revoked()));
            for length in [name_len, id_len, intent_len, reason_len] {
                out.extend_from_slice(&length.to_le_bytes());
            }
            out.extend_from_slice(&bytes_len.to_le_bytes());
            out.extend_from_slice(name);
            out.extend_from_slice(module_id);
            out.extend_from_slice(intent);
            out.extend_from_slice(reason);
            out.extend_from_slice(&entry.bytes);
        }

        for record in &self.records {
            let version = record.verifier_version.as_bytes();
            let version_len = u16::try_from(version.len())
                .map_err(|_| RegistryError::LimitExceeded("verifier version too long".into()))?;
            out.extend_from_slice(&record.sequence.to_le_bytes());
            out.extend_from_slice(record.module_hash.as_bytes());
            out.extend_from_slice(record.policy_hash.as_bytes());
            out.extend_from_slice(&version_len.to_le_bytes());
            out.push(record.purpose as u8);
            out.push(u8::from(record.accepted));
            out.extend_from_slice(&record.diagnostic_count.to_le_bytes());
            out.extend_from_slice(record.digest.as_bytes());
            out.extend_from_slice(version);
        }

        if out.len() > MAX_REGISTRY_BYTES {
            return Err(RegistryError::LimitExceeded(format!(
                "registry image exceeds {MAX_REGISTRY_BYTES} bytes"
            )));
        }
        Ok(out)
    }

    /// Parse and validate a registry image. Every invariant is re-checked:
    /// canonical ordering, module bytes vs. declared metadata, record digests.
    pub fn decode(bytes: &[u8]) -> Result<Self, RegistryError> {
        if bytes.len() > MAX_REGISTRY_BYTES {
            return Err(RegistryError::LimitExceeded(
                "registry image too large".into(),
            ));
        }
        if bytes.len() < 8 {
            return Err(RegistryError::MalformedRegistry("bad magic".into()));
        }
        if bytes[..8] != REGISTRY_MAGIC {
            return Err(RegistryError::MalformedRegistry("bad magic".into()));
        }
        if bytes.len() < HEADER_SIZE {
            return Err(RegistryError::MalformedRegistry(
                "registry image is shorter than its header".into(),
            ));
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        let image: Cow<'_, [u8]> = match version.cmp(&REGISTRY_VERSION) {
            std::cmp::Ordering::Equal => Cow::Borrowed(bytes),
            std::cmp::Ordering::Less => {
                if version < OLDEST_SUPPORTED_VERSION {
                    return Err(RegistryError::MalformedRegistry(format!(
                        "unsupported registry version {version} (supported: {OLDEST_SUPPORTED_VERSION}..={REGISTRY_VERSION})"
                    )));
                }
                Cow::Owned(migrate_image(version, bytes)?)
            }
            std::cmp::Ordering::Greater => {
                return Err(RegistryError::MalformedRegistry(format!(
                    "unsupported registry version {version}: newer than supported version {REGISTRY_VERSION}"
                )));
            }
        };
        let mut reader = Reader::new(image.as_ref());
        if reader.take(8)? != REGISTRY_MAGIC {
            return Err(RegistryError::MalformedRegistry("bad magic".into()));
        }
        let version = reader.u16()?;
        if version != REGISTRY_VERSION {
            return Err(RegistryError::MalformedRegistry(format!(
                "unsupported registry version {version}"
            )));
        }
        let flags = reader.u16()?;
        if flags != 0 {
            return Err(RegistryError::MalformedRegistry(
                "non-zero header flags".into(),
            ));
        }
        let entry_count = reader.u32()? as usize;
        let record_count = reader.u32()? as usize;
        let reserved = reader.u32()?;
        if reserved != 0 {
            return Err(RegistryError::MalformedRegistry(
                "non-zero reserved field".into(),
            ));
        }
        let next_sequence = reader.u64()?;
        if entry_count > MAX_ENTRIES || record_count > MAX_RECORDS {
            return Err(RegistryError::LimitExceeded(
                "header count exceeds registry limit".into(),
            ));
        }

        let mut registry = Self {
            entries: BTreeMap::new(),
            records: Vec::with_capacity(record_count),
            next_sequence,
        };
        let mut previous_hash: Option<Hash256> = None;
        for _ in 0..entry_count {
            let hash_bytes = reader.take(32)?;
            let mut hash_array = [0u8; 32];
            hash_array.copy_from_slice(hash_bytes);
            let declared_hash = Hash256::from_bytes(hash_array);
            let version = ModuleVersion {
                major: reader.u16()?,
                minor: reader.u16()?,
                patch: reader.u16()?,
            };
            let effects_bits = reader.u64()?;
            let declared_effects = EffectSet::from_bits(effects_bits).ok_or_else(|| {
                RegistryError::MalformedRegistry(format!("unknown effect bits {effects_bits:#x}"))
            })?;
            let registered_sequence = reader.u64()?;
            let revoked = reader.u8()?;
            let name_len = reader.u16()? as usize;
            let module_id_len = reader.u16()? as usize;
            let intent_len = reader.u16()? as usize;
            let reason_len = reader.u16()? as usize;
            let bytes_len = reader.u32()? as usize;
            if name_len == 0
                || name_len > MAX_NAME_LEN
                || module_id_len > 4_096
                || intent_len > 4_096
                || reason_len > MAX_REVOKE_REASON_LEN
                || bytes_len > MAX_MODULE_BYTES
            {
                return Err(RegistryError::LimitExceeded(
                    "entry field length exceeds limit".into(),
                ));
            }
            let name = reader.utf8(name_len)?;
            validate_name(&name)?;
            let module_id = reader.utf8(module_id_len)?;
            let intent_id = reader.utf8(intent_len)?;
            let reason = reader.utf8(reason_len)?;
            let module_bytes = reader.take(bytes_len)?;
            let revoked_reason = match revoked {
                0 => {
                    if reason_len != 0 {
                        return Err(RegistryError::MalformedRegistry(
                            "non-revoked entry carries a revocation reason".into(),
                        ));
                    }
                    None
                }
                1 => {
                    if reason.trim().is_empty() {
                        return Err(RegistryError::MalformedRegistry(
                            "revoked entry needs a reason".into(),
                        ));
                    }
                    Some(reason)
                }
                other => {
                    return Err(RegistryError::MalformedRegistry(format!(
                        "invalid revoked flag {other}"
                    )));
                }
            };
            let canonical = decode_canonical(module_bytes).map_err(|error| {
                RegistryError::MalformedRegistry(format!("stored module '{name}' invalid: {error}"))
            })?;
            if canonical.module_hash() != declared_hash
                || module_hash(module_bytes) != declared_hash
            {
                return Err(RegistryError::MalformedRegistry(format!(
                    "module '{name}' does not match its content address"
                )));
            }
            let header = &canonical.module().header;
            if header.module_id.0 != module_id
                || header.version != version
                || canonical.module().intent.intent_id != intent_id
                || canonical.module().effects.declared != declared_effects
            {
                return Err(RegistryError::MalformedRegistry(format!(
                    "module '{name}' metadata does not match its bytes"
                )));
            }
            if registered_sequence >= next_sequence {
                return Err(RegistryError::MalformedRegistry(
                    "entry registered_sequence is out of range".into(),
                ));
            }
            if previous_hash.is_some_and(|previous| declared_hash <= previous) {
                return Err(RegistryError::MalformedRegistry(
                    "entries are not strictly sorted by module hash".into(),
                ));
            }
            if registry
                .entries
                .values()
                .any(|entry| entry.name == name && entry.module_hash != declared_hash)
            {
                return Err(RegistryError::MalformedRegistry(format!(
                    "duplicate module name '{name}'"
                )));
            }
            if registry.entries.values().any(|entry| {
                entry.module_id == module_id
                    && entry.version == version
                    && entry.module_hash != declared_hash
            }) {
                return Err(RegistryError::MalformedRegistry(format!(
                    "duplicate logical identity '{module_id}' {version:?}"
                )));
            }
            previous_hash = Some(declared_hash);
            registry.entries.insert(
                declared_hash,
                RegistryEntry {
                    module_hash: declared_hash,
                    name,
                    module_id,
                    version,
                    intent_id,
                    declared_effects,
                    registered_sequence,
                    revoked_reason,
                    bytes: module_bytes.to_vec(),
                    canonical,
                },
            );
        }

        let mut previous_sequence: Option<u64> = None;
        for _ in 0..record_count {
            let sequence = reader.u64()?;
            let hash_bytes = reader.take(32)?;
            let mut hash_array = [0u8; 32];
            hash_array.copy_from_slice(hash_bytes);
            let module_hash_value = Hash256::from_bytes(hash_array);
            let policy_bytes = reader.take(32)?;
            let mut policy_array = [0u8; 32];
            policy_array.copy_from_slice(policy_bytes);
            let policy_hash = Hash256::from_bytes(policy_array);
            let version_len = reader.u16()? as usize;
            let purpose_code = reader.u8()?;
            let accepted_byte = reader.u8()?;
            let diagnostic_count = reader.u32()?;
            let digest_bytes = reader.take(32)?;
            let mut digest_array = [0u8; 32];
            digest_array.copy_from_slice(digest_bytes);
            let digest = Hash256::from_bytes(digest_array);
            if version_len == 0 || version_len > 256 {
                return Err(RegistryError::LimitExceeded(
                    "verifier version length out of range".into(),
                ));
            }
            let verifier_version = reader.utf8(version_len)?;
            let purpose = RecordPurpose::from_code(purpose_code).ok_or_else(|| {
                RegistryError::MalformedRegistry(format!("unknown record purpose {purpose_code}"))
            })?;
            let accepted = match accepted_byte {
                0 => false,
                1 => true,
                other => {
                    return Err(RegistryError::MalformedRegistry(format!(
                        "invalid accepted flag {other}"
                    )));
                }
            };
            if sequence >= next_sequence {
                return Err(RegistryError::MalformedRegistry(
                    "record sequence is out of range".into(),
                ));
            }
            if previous_sequence.is_some_and(|previous| sequence <= previous) {
                return Err(RegistryError::MalformedRegistry(
                    "records are not in append order".into(),
                ));
            }
            let record = VerificationRecord {
                sequence,
                module_hash: module_hash_value,
                policy_hash,
                verifier_version,
                purpose,
                accepted,
                diagnostic_count,
                digest,
            };
            if !record.digest_valid() {
                return Err(RegistryError::MalformedRegistry(format!(
                    "record {} digest mismatch",
                    record.sequence
                )));
            }
            previous_sequence = Some(sequence);
            registry.records.push(record);
        }

        if !reader.is_empty() {
            return Err(RegistryError::MalformedRegistry(
                "trailing bytes after registry image".into(),
            ));
        }
        Ok(registry)
    }

    /// Persist the registry into `dir`: `dir/registry.lbmreg` holds the
    /// self-contained index, `dir/objects/<hash>.lbm` holds one canonical copy
    /// of every stored module (revoked ones included, for audit).
    ///
    /// The call takes the directory's writer lock and fails with
    /// [`RegistryError::Locked`] if another writer holds it. Every file is
    /// replaced atomically (temp file, `fsync`, rename, directory `fsync` on
    /// Unix) and objects are written before the index, so an interrupted save
    /// leaves the previous complete registry or the new one.
    pub fn save_to_dir(&self, dir: impl AsRef<Path>) -> Result<(), RegistryError> {
        let dir = dir.as_ref();
        let lock = RegistryLock::acquire(dir)?;
        self.save_to_dir_locked(dir, &lock)
    }

    /// Persist the registry while already holding the directory's writer
    /// lock, for read-modify-write sequences that must stay exclusive across
    /// load and save. The lock must have been acquired for `dir`.
    pub fn save_to_dir_locked(
        &self,
        dir: impl AsRef<Path>,
        _lock: &RegistryLock,
    ) -> Result<(), RegistryError> {
        let dir = dir.as_ref();
        let objects = dir.join(OBJECTS_DIR);
        std::fs::create_dir_all(&objects).map_err(|error| RegistryError::Io(error.to_string()))?;
        let image = self.encode()?;
        for entry in self.entries.values() {
            let path = objects.join(object_name(entry.module_hash));
            // Objects are content-addressed and immutable: an identical copy
            // is already the committed value.
            if std::fs::read(&path).is_ok_and(|existing| existing == entry.bytes) {
                continue;
            }
            atomic_write(&path, &entry.bytes)?;
        }
        // The index is the commit point: it is replaced only after every
        // object it references is durable.
        atomic_write(&dir.join(REGISTRY_FILE), &image)?;
        remove_stale_temps(&objects, true);
        remove_stale_temps(dir, false);
        Ok(())
    }

    /// Load a registry written by [`Registry::save_to_dir`].
    ///
    /// The index is fully re-validated by [`Registry::decode`], then every
    /// object file it references is read back and compared byte-for-byte with
    /// the module bytes embedded in the index. A missing or altered object is
    /// [`RegistryError::CorruptObject`]. Unreferenced object files (possible
    /// after a crash between object write and index rename) and leftover
    /// `*.tmp` files are ignored.
    pub fn load_from_dir(dir: impl AsRef<Path>) -> Result<Self, RegistryError> {
        let dir = dir.as_ref();
        let path = dir.join(REGISTRY_FILE);
        let image = std::fs::read(&path).map_err(|error| RegistryError::Io(error.to_string()))?;
        let registry = Self::decode(&image)?;
        registry.verify_objects(dir)?;
        Ok(registry)
    }

    fn verify_objects(&self, dir: &Path) -> Result<(), RegistryError> {
        let objects = dir.join(OBJECTS_DIR);
        for entry in self.entries.values() {
            let path = objects.join(object_name(entry.module_hash));
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(RegistryError::CorruptObject {
                        module_hash: entry.module_hash,
                        reason: format!("object file '{}' is missing", path.display()),
                    });
                }
                Err(error) => return Err(RegistryError::Io(error.to_string())),
            };
            if bytes != entry.bytes {
                return Err(RegistryError::CorruptObject {
                    module_hash: entry.module_hash,
                    reason: format!(
                        "object file '{}' holds {} bytes that differ from the {} bytes in the index",
                        path.display(),
                        bytes.len(),
                        entry.bytes.len()
                    ),
                });
            }
        }
        Ok(())
    }
}

fn object_name(module_hash: Hash256) -> String {
    format!("{}.lbm", module_hash.to_hex())
}

fn temp_sibling(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(TEMP_SUFFIX);
    PathBuf::from(name)
}

/// Write `bytes` to `path` atomically: temp sibling, `fsync`, rename, then
/// `fsync` the parent directory on Unix.
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), RegistryError> {
    let temp = temp_sibling(path);
    let _ = std::fs::remove_file(&temp);
    let result = (|| -> std::io::Result<()> {
        let mut file = std::fs::File::create(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = std::fs::remove_file(&temp);
        return Err(RegistryError::Io(format!(
            "cannot atomically write '{}': {error}",
            path.display()
        )));
    }
    if let Some(parent) = path.parent() {
        sync_dir(parent);
    }
    Ok(())
}

/// Best-effort directory `fsync` so a rename survives a crash on Unix. Other
/// platforms have no portable directory handle in `std`, so this is a no-op.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(handle) = std::fs::File::open(dir) {
        let _ = handle.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Remove temp files left behind by a crashed writer. Only names this module
/// creates are touched: `registry.lbmreg.tmp` in the registry directory, or
/// `<hash>.lbm.tmp` in the objects directory.
fn remove_stale_temps(dir: &Path, objects: bool) {
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(stem) = name.strip_suffix(TEMP_SUFFIX) else {
            continue;
        };
        let stale = if objects {
            stem.strip_suffix(".lbm")
                .is_some_and(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        } else {
            stem == REGISTRY_FILE
        };
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn validate_name(name: &str) -> Result<(), RegistryError> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(RegistryError::InvalidName(format!(
            "name must be 1..={MAX_NAME_LEN} bytes"
        )));
    }
    if name.chars().any(|c| c.is_control() || c == '\0') {
        return Err(RegistryError::InvalidName(
            "name contains control characters".into(),
        ));
    }
    Ok(())
}

/// Freshly parse, canonicalize and self-check module bytes. Never trusts the
/// caller's claim that the bytes are canonical.
fn decode_canonical(bytes: &[u8]) -> Result<CanonicalModule, RegistryError> {
    if bytes.len() > MAX_MODULE_BYTES {
        return Err(RegistryError::LimitExceeded(
            "module bytes too large".into(),
        ));
    }
    let parsed = parse_module(bytes, &ParserConfig::default())
        .map_err(|error| RegistryError::InvalidModule(error.to_string()))?;
    let canonical = from_parsed(&parsed, CodecLimits::default())
        .map_err(|error| RegistryError::InvalidModule(error.to_string()))?;
    if canonical.bytes() != bytes {
        return Err(RegistryError::InvalidModule(
            "module bytes are not in canonical form".into(),
        ));
    }
    if module_hash(bytes) != canonical.module_hash() {
        return Err(RegistryError::InvalidModule(
            "module hash does not match its bytes".into(),
        ));
    }
    Ok(canonical)
}

/// Bounds-checked, panic-free reader for registry images.
struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], RegistryError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| RegistryError::MalformedRegistry("offset overflow".into()))?;
        let slice = self.data.get(self.position..end).ok_or_else(|| {
            RegistryError::MalformedRegistry("unexpected end of registry image".into())
        })?;
        self.position = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, RegistryError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, RegistryError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, RegistryError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, RegistryError> {
        let bytes = self.take(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(array))
    }

    fn utf8(&mut self, length: usize) -> Result<String, RegistryError> {
        let bytes = self.take(length)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| RegistryError::MalformedRegistry("field is not valid UTF-8".into()))
    }

    fn is_empty(&self) -> bool {
        self.position == self.data.len()
    }
}
