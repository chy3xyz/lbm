//! Opt-in brokered capability hosts for LBM 0.1 (ADR-025).
//!
//! The 0.1 core vocabulary stays unchanged. This crate adds four host-side
//! operations — `FILE_WRITE`, `NET_CONNECT`, `CLOCK_READ` and `CRYPTO_SIGN` —
//! that are only reachable when the module declares the matching effect and
//! the host policy explicitly grants the capability. Every call is sandboxed,
//! quota-limited and written to an append-only JSONL audit log.
//!
//! The broker is a library linked into the host process. It never changes the
//! verifier's authority: a `VerifiedModule` is still required before any call
//! reaches [`BrokerHost::invoke`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fs::{File, OpenOptions, create_dir_all};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use lbm_capability::{
    CapabilityError, CapabilityHost, CapabilityRequest, CapabilityValue, HostCallBudget,
    is_supported_operation,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Domain prefix for request digests stored in the audit log.
pub const AUDIT_DOMAIN: &str = "LBM-BROKER-AUDIT-V0.1";
/// Default connect/read timeout in milliseconds for `NET_CONNECT`.
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 2_000;
/// Default maximum payload size in bytes for each brokered operation.
pub const DEFAULT_MAX_BYTES: usize = 1 << 20;

/// Errors returned while loading a broker configuration or writing its audit log.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum BrokerConfigError {
    /// The configuration file is not valid JSON or has an invalid field.
    #[error("invalid broker configuration: {0}")]
    Invalid(String),
    /// A signing seed was supplied with the wrong length or encoding.
    #[error("invalid signing seed: {0}")]
    InvalidSeed(String),
    /// The audit log cannot be opened or written.
    #[error("audit log error: {0}")]
    Audit(String),
}

/// Serialisable form of [`BrokerPolicy`]. Secrets are accepted here but never
/// logged or serialised back out.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct BrokerPolicyFile {
    /// Root directory for relative file resources.
    pub root: String,
    /// Relative paths (or `prefix/*` rules) writable through `FILE_WRITE`.
    pub allow_write: Vec<String>,
    /// `host:port` targets (or `host:*`) reachable through `NET_CONNECT`.
    pub network_allowlist: Vec<String>,
    /// Maximum bytes returned by a file read.
    pub max_read_bytes: Option<usize>,
    /// Maximum bytes accepted by a file write.
    pub max_write_bytes: Option<usize>,
    /// Maximum bytes accepted by a network or signing call.
    pub max_network_bytes: Option<usize>,
    /// Maximum bytes accepted by a signing call.
    pub max_sign_bytes: Option<usize>,
    /// Connect and read timeout in milliseconds.
    pub connect_timeout_ms: Option<u64>,
    /// Ed25519 seed (64 hex characters) used by `CRYPTO_SIGN`.
    pub signing_seed_hex: Option<String>,
    /// Signer id recorded in the audit log.
    pub signer_id: Option<String>,
    /// Fixed logical clock; when absent, `CLOCK_READ` returns system time.
    pub logical_now: Option<u64>,
    /// Revocation ids that this host treats as revoked.
    pub revoked: Vec<String>,
    /// Append-only JSONL audit log path.
    pub audit_path: Option<String>,
}

/// In-memory, validated broker policy.
#[derive(Clone, Debug)]
pub struct BrokerPolicy {
    /// Root directory for all relative file resources.
    pub root: PathBuf,
    /// Relative paths (or `prefix/*` rules) writable through `FILE_WRITE`.
    pub allow_write: Vec<String>,
    /// `host:port` targets (or `host:*`) reachable through `NET_CONNECT`.
    pub network_allowlist: Vec<String>,
    /// Maximum bytes returned by a file read.
    pub max_read_bytes: usize,
    /// Maximum bytes accepted by a file write.
    pub max_write_bytes: usize,
    /// Maximum bytes returned by a network read.
    pub max_network_bytes: usize,
    /// Maximum bytes accepted by a signing call.
    pub max_sign_bytes: usize,
    /// Connect and read timeout in milliseconds.
    pub connect_timeout_ms: u64,
    /// Ed25519 signing key; `None` means `CRYPTO_SIGN` is denied.
    pub signing_key: Option<SigningKey>,
    /// Signer id recorded in the audit log.
    pub signer_id: String,
    /// Fixed logical clock; when absent, `CLOCK_READ` returns system time.
    pub logical_now: Option<u64>,
    /// Revocation ids that this host treats as revoked.
    pub revoked: Vec<String>,
    /// Append-only JSONL audit log path.
    pub audit_path: Option<PathBuf>,
}

impl BrokerPolicy {
    /// Validate and convert a serialisable configuration.
    pub fn from_file(config: &BrokerPolicyFile) -> Result<Self, BrokerConfigError> {
        if config.root.is_empty() {
            return Err(BrokerConfigError::Invalid("root must not be empty".into()));
        }
        let root = PathBuf::from(&config.root);
        let signing_key = match &config.signing_seed_hex {
            Some(hex_seed) => {
                let bytes = hex::decode(hex_seed)
                    .map_err(|error| BrokerConfigError::InvalidSeed(error.to_string()))?;
                let array: [u8; 32] = bytes.try_into().map_err(|_| {
                    BrokerConfigError::InvalidSeed("expected 32 bytes (64 hex characters)".into())
                })?;
                Some(SigningKey::from_bytes(&array))
            }
            None => None,
        };
        for rule in config
            .allow_write
            .iter()
            .chain(config.network_allowlist.iter())
        {
            if rule.is_empty() || rule == "/" {
                return Err(BrokerConfigError::Invalid(
                    "allow rules must be specific, not empty or '/'".into(),
                ));
            }
        }
        Ok(Self {
            root,
            allow_write: config.allow_write.clone(),
            network_allowlist: config.network_allowlist.clone(),
            max_read_bytes: config.max_read_bytes.unwrap_or(DEFAULT_MAX_BYTES),
            max_write_bytes: config.max_write_bytes.unwrap_or(DEFAULT_MAX_BYTES),
            max_network_bytes: config.max_network_bytes.unwrap_or(DEFAULT_MAX_BYTES),
            max_sign_bytes: config.max_sign_bytes.unwrap_or(DEFAULT_MAX_BYTES),
            connect_timeout_ms: config
                .connect_timeout_ms
                .unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS),
            signing_key,
            signer_id: config
                .signer_id
                .clone()
                .unwrap_or_else(|| "local.broker".into()),
            logical_now: config.logical_now,
            revoked: config.revoked.clone(),
            audit_path: config.audit_path.as_ref().map(PathBuf::from),
        })
    }

    /// Load a JSON configuration file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, BrokerConfigError> {
        let bytes = std::fs::read_to_string(path)
            .map_err(|error| BrokerConfigError::Invalid(error.to_string()))?;
        let file: BrokerPolicyFile = serde_json::from_str(&bytes)
            .map_err(|error| BrokerConfigError::Invalid(error.to_string()))?;
        Self::from_file(&file)
    }
}

/// One append-only audit entry. Never contains request payloads or key material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditEvent {
    /// Monotonic sequence number within this host instance.
    pub sequence: u64,
    /// Unix timestamp in milliseconds when the call was recorded.
    pub timestamp_ms: u64,
    /// Operation requested by the module.
    pub operation: String,
    /// Resource named by the module.
    pub resource_id: String,
    /// `ok` or `denied`.
    pub outcome: String,
    /// Stable reason code, e.g. `CAPABILITY_SCOPE`.
    pub code: String,
    /// Domain-separated digest of the request, for correlation.
    pub request_digest: String,
}

/// Sandboxing, quota-enforcing capability host for the brokered operations.
#[derive(Clone, Debug)]
pub struct BrokerHost {
    policy: BrokerPolicy,
    audit: Vec<AuditEvent>,
    writes: usize,
    network_calls: usize,
    sign_calls: usize,
}

impl BrokerHost {
    /// Create a host from a validated policy.
    pub fn new(policy: BrokerPolicy) -> Self {
        Self {
            policy,
            audit: Vec::new(),
            writes: 0,
            network_calls: 0,
            sign_calls: 0,
        }
    }

    /// The validated policy used by this host.
    pub fn policy(&self) -> &BrokerPolicy {
        &self.policy
    }

    /// Audit events recorded so far, in call order.
    pub fn audit_events(&self) -> &[AuditEvent] {
        &self.audit
    }

    /// Number of accepted `FILE_WRITE` calls.
    pub fn writes(&self) -> usize {
        self.writes
    }

    /// Number of accepted `NET_CONNECT` calls.
    pub fn network_calls(&self) -> usize {
        self.network_calls
    }

    /// Number of accepted `CRYPTO_SIGN` calls.
    pub fn sign_calls(&self) -> usize {
        self.sign_calls
    }

    fn now_ms(&self) -> u64 {
        self.policy.logical_now.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_millis() as u64)
                .unwrap_or(0)
        })
    }

    fn record(&mut self, request: &CapabilityRequest, code: &str) {
        let mut hasher = Sha256::new();
        hasher.update(AUDIT_DOMAIN.as_bytes());
        hasher.update(b"|");
        hasher.update(request.capability_id.as_bytes());
        hasher.update(b"|");
        hasher.update(request.resource_id.as_bytes());
        hasher.update(b"|");
        hasher.update(request.operation.as_bytes());
        hasher.update(b"|");
        hasher.update(&request.argument);
        let digest = hex::encode(hasher.finalize());
        let outcome = if code == "OK" { "ok" } else { "denied" };
        let event = AuditEvent {
            sequence: self.audit.len() as u64,
            timestamp_ms: self.now_ms(),
            operation: request.operation.clone(),
            resource_id: request.resource_id.clone(),
            outcome: outcome.into(),
            code: code.into(),
            request_digest: digest,
        };
        if let Some(path) = &self.policy.audit_path {
            let _ = append_audit(path, &event);
        }
        self.audit.push(event);
    }

    /// Open an existing resource for reading, then verify that the opened
    /// handle still names the canonical path under the host root. Opening
    /// first closes the canonicalize-then-open race in which a symlink is
    /// swapped for a different target between the check and the read.
    fn open_existing_verified(&self, resource: &str) -> Result<File, CapabilityError> {
        let relative = relative_path(resource)?;
        let root = std::fs::canonicalize(&self.policy.root).map_err(|error| {
            CapabilityError::new("CAPABILITY_HOST", format!("cannot resolve root: {error}"))
        })?;
        let candidate = root.join(&relative);
        let file = File::open(&candidate).map_err(|error| {
            CapabilityError::new(
                "CAPABILITY_RESOURCE",
                format!("resource unavailable: {error}"),
            )
        })?;
        let resolved = std::fs::canonicalize(&candidate).map_err(|error| {
            CapabilityError::new(
                "CAPABILITY_RESOURCE",
                format!("resource unavailable: {error}"),
            )
        })?;
        if !resolved.starts_with(&root) {
            return Err(CapabilityError::new(
                "CAPABILITY_SCOPE",
                "resource escapes the host root",
            ));
        }
        verify_open_file(&file, &resolved)?;
        Ok(file)
    }

    /// Create a new resource under the write allowlist, then verify that the
    /// new handle and its canonical path both stay under the host root. An
    /// existing file is never overwritten (`create_new`).
    fn create_new_verified(&self, resource: &str) -> Result<File, CapabilityError> {
        let relative = relative_path(resource)?;
        let text = relative.to_string_lossy();
        if !self.policy.allow_write.iter().any(|rule| {
            if let Some(prefix) = rule.strip_suffix("/*") {
                text.starts_with(prefix) && text.len() > prefix.len()
            } else {
                text.as_ref() == rule.as_str()
            }
        }) {
            return Err(CapabilityError::new(
                "CAPABILITY_SCOPE",
                "resource is not in the write allowlist",
            ));
        }
        let root = std::fs::canonicalize(&self.policy.root).map_err(|error| {
            CapabilityError::new("CAPABILITY_HOST", format!("cannot resolve root: {error}"))
        })?;
        let candidate = root.join(&relative);
        let parent = candidate.parent().ok_or_else(|| {
            CapabilityError::new("CAPABILITY_SCOPE", "resource has no parent directory")
        })?;
        let resolved_parent = std::fs::canonicalize(parent).map_err(|error| {
            CapabilityError::new("CAPABILITY_SCOPE", format!("parent unavailable: {error}"))
        })?;
        if !resolved_parent.starts_with(&root) {
            return Err(CapabilityError::new(
                "CAPABILITY_SCOPE",
                "resource escapes the host root",
            ));
        }
        if candidate.exists() {
            return Err(CapabilityError::new(
                "CAPABILITY_RESOURCE",
                "FILE_WRITE never overwrites an existing file",
            ));
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
            .map_err(|error| CapabilityError::new("CAPABILITY_RESOURCE", error.to_string()))?;
        let resolved = std::fs::canonicalize(&candidate).map_err(|error| {
            CapabilityError::new(
                "CAPABILITY_RESOURCE",
                format!("resource unavailable: {error}"),
            )
        })?;
        if !resolved.starts_with(&root) {
            return Err(CapabilityError::new(
                "CAPABILITY_SCOPE",
                "resource escapes the host root",
            ));
        }
        verify_open_file(&file, &resolved)?;
        Ok(file)
    }

    fn network_target(&self, resource: &str) -> Result<(String, u16), CapabilityError> {
        let (host, port) = resource.rsplit_once(':').ok_or_else(|| {
            CapabilityError::new("CAPABILITY_SCOPE", "NET_CONNECT resource must be host:port")
        })?;
        if host.is_empty() {
            return Err(CapabilityError::new(
                "CAPABILITY_SCOPE",
                "empty network host",
            ));
        }
        let port: u16 = port
            .parse()
            .map_err(|_| CapabilityError::new("CAPABILITY_SCOPE", "invalid network port"))?;
        let allowed = self.policy.network_allowlist.iter().any(|rule| {
            if let Some(prefix) = rule.strip_suffix(":*") {
                host == prefix
            } else {
                rule == resource
            }
        });
        if !allowed {
            return Err(CapabilityError::new(
                "CAPABILITY_SCOPE",
                "network target is not in the allowlist",
            ));
        }
        Ok((host.to_string(), port))
    }

    fn invoke_inner(
        &mut self,
        request: CapabilityRequest,
        budget: Option<HostCallBudget>,
    ) -> Result<CapabilityValue, CapabilityError> {
        if !is_supported_operation(&request.operation) {
            return Err(CapabilityError::new(
                "CAPABILITY_UNSUPPORTED",
                format!("unknown operation {}", request.operation),
            ));
        }
        match request.operation.as_str() {
            "FILE_READ" => {
                let mut file = self.open_existing_verified(&request.resource_id)?;
                let metadata = file.metadata().map_err(|error| {
                    CapabilityError::new("CAPABILITY_RESOURCE", error.to_string())
                })?;
                if metadata.len() > self.policy.max_read_bytes as u64 {
                    return Err(CapabilityError::new(
                        "CAPABILITY_QUOTA",
                        "file exceeds host read limit",
                    ));
                }
                // The handle, not the path, is the source of bytes; cap the
                // read so a file that grows after the metadata check still
                // cannot exceed the host read limit.
                let mut bytes = Vec::new();
                let limit = (self.policy.max_read_bytes as u64).saturating_add(1);
                (&mut file)
                    .take(limit)
                    .read_to_end(&mut bytes)
                    .map_err(|error| {
                        CapabilityError::new("CAPABILITY_RESOURCE", error.to_string())
                    })?;
                if bytes.len() > self.policy.max_read_bytes {
                    return Err(CapabilityError::new(
                        "CAPABILITY_QUOTA",
                        "file exceeds host read limit",
                    ));
                }
                Ok(CapabilityValue::Bytes(bytes))
            }
            "HASH_COMPUTE" => Ok(CapabilityValue::Bytes(
                Sha256::digest(&request.argument).to_vec(),
            )),
            "MEMORY_ALLOC" => {
                if request.argument.len() > self.policy.max_read_bytes {
                    return Err(CapabilityError::new(
                        "CAPABILITY_QUOTA",
                        "allocation exceeds host limit",
                    ));
                }
                Ok(CapabilityValue::Bytes(vec![0u8; request.argument.len()]))
            }
            "OUTPUT_EMIT" => {
                if request.argument.len() > self.policy.max_read_bytes {
                    return Err(CapabilityError::new(
                        "CAPABILITY_QUOTA",
                        "output exceeds host limit",
                    ));
                }
                Ok(CapabilityValue::Bytes(Vec::new()))
            }
            "FILE_WRITE" => {
                if request.argument.len() > self.policy.max_write_bytes {
                    return Err(CapabilityError::new(
                        "CAPABILITY_QUOTA",
                        "write exceeds host limit",
                    ));
                }
                let mut file = self.create_new_verified(&request.resource_id)?;
                file.write_all(&request.argument)
                    .and_then(|()| file.sync_all())
                    .map_err(|error| CapabilityError::new("CAPABILITY_HOST", error.to_string()))?;
                self.writes += 1;
                Ok(CapabilityValue::Bytes(Vec::new()))
            }
            "NET_CONNECT" => {
                if request.argument.len() > self.policy.max_network_bytes {
                    return Err(CapabilityError::new(
                        "CAPABILITY_QUOTA",
                        "request exceeds host network limit",
                    ));
                }
                let (host, port) = self.network_target(&request.resource_id)?;
                let timeout_ms = budget
                    .map(|value| value.remaining_ms)
                    .unwrap_or(self.policy.connect_timeout_ms)
                    .min(self.policy.connect_timeout_ms);
                let timeout = Duration::from_millis(timeout_ms);
                let addresses = (host.as_str(), port).to_socket_addrs().map_err(|error| {
                    CapabilityError::new("CAPABILITY_RESOURCE", error.to_string())
                })?;
                let mut last_error = None;
                for address in addresses {
                    match TcpStream::connect_timeout(&address, timeout) {
                        Ok(mut stream) => {
                            let _ = stream.set_read_timeout(Some(timeout));
                            let _ = stream.set_write_timeout(Some(timeout));
                            stream.write_all(&request.argument).map_err(|error| {
                                CapabilityError::new("CAPABILITY_HOST", error.to_string())
                            })?;
                            let mut response = Vec::new();
                            let mut buffer = [0u8; 8192];
                            loop {
                                if response.len() >= self.policy.max_network_bytes {
                                    break;
                                }
                                match stream.read(&mut buffer) {
                                    Ok(0) => break,
                                    Ok(count) => response.extend_from_slice(&buffer[..count]),
                                    Err(error)
                                        if error.kind() == std::io::ErrorKind::WouldBlock =>
                                    {
                                        break;
                                    }
                                    Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                                        return Err(CapabilityError::new(
                                            "CAPABILITY_TIMEOUT",
                                            "network read timed out",
                                        ));
                                    }
                                    Err(error) => {
                                        return Err(CapabilityError::new(
                                            "CAPABILITY_HOST",
                                            error.to_string(),
                                        ));
                                    }
                                }
                            }
                            response.truncate(self.policy.max_network_bytes);
                            self.network_calls += 1;
                            return Ok(CapabilityValue::Bytes(response));
                        }
                        Err(error) => last_error = Some(error),
                    }
                }
                Err(CapabilityError::new(
                    "CAPABILITY_RESOURCE",
                    format!(
                        "cannot connect: {}",
                        last_error
                            .map(|error| error.to_string())
                            .unwrap_or_default()
                    ),
                ))
            }
            "CLOCK_READ" => Ok(CapabilityValue::Bytes(self.now_ms().to_be_bytes().to_vec())),
            "CRYPTO_SIGN" => {
                if request.argument.len() > self.policy.max_sign_bytes {
                    return Err(CapabilityError::new(
                        "CAPABILITY_QUOTA",
                        "payload exceeds host signing limit",
                    ));
                }
                let key = self.policy.signing_key.as_ref().ok_or_else(|| {
                    CapabilityError::new(
                        "CAPABILITY_UNSUPPORTED",
                        "no signing key configured for this host",
                    )
                })?;
                let signature = key.sign(&request.argument);
                self.sign_calls += 1;
                Ok(CapabilityValue::Bytes(signature.to_bytes().to_vec()))
            }
            _ => unreachable!("operation was checked against the supported vocabulary"),
        }
    }
}

impl CapabilityHost for BrokerHost {
    fn invoke(&mut self, request: CapabilityRequest) -> Result<CapabilityValue, CapabilityError> {
        self.invoke_within(request, None)
    }

    fn invoke_within(
        &mut self,
        request: CapabilityRequest,
        budget: Option<HostCallBudget>,
    ) -> Result<CapabilityValue, CapabilityError> {
        let result = self.invoke_inner(request.clone(), budget);
        let code = match &result {
            Ok(_) => "OK",
            Err(error) => error.code,
        };
        self.record(&request, code);
        result
    }

    fn now(&self) -> Option<u64> {
        self.policy.logical_now
    }

    fn is_revoked(&self, revocation_id: &str) -> bool {
        self.policy.revoked.iter().any(|id| id == revocation_id)
    }
}

fn relative_path(resource: &str) -> Result<PathBuf, CapabilityError> {
    let path = Path::new(resource);
    if path.is_absolute() || resource.is_empty() {
        return Err(CapabilityError::new(
            "CAPABILITY_SCOPE",
            "resource must be a non-empty relative path",
        ));
    }
    for component in path.components() {
        if !matches!(component, Component::Normal(_)) {
            return Err(CapabilityError::new(
                "CAPABILITY_SCOPE",
                "resource path must stay inside the host root",
            ));
        }
    }
    Ok(path.to_path_buf())
}

/// Verify that an already-opened file handle still refers to the file named
/// by `resolved` (a canonical path already checked to be under the root).
///
/// On Unix this compares `(device, inode)` of the handle with the resolved
/// path, so a symlink swapped in between resolution and open is rejected
/// instead of granting access to another file. Other platforms expose no
/// comparable file identity through `std`, so only the canonical-path
/// containment check applies there (documented residual limitation, ADR-032).
fn verify_open_file(file: &File, resolved: &Path) -> Result<(), CapabilityError> {
    let opened = file.metadata().map_err(|error| {
        CapabilityError::new(
            "CAPABILITY_RESOURCE",
            format!("cannot stat opened file: {error}"),
        )
    })?;
    let named = std::fs::metadata(resolved).map_err(|error| {
        CapabilityError::new(
            "CAPABILITY_RESOURCE",
            format!("cannot stat resolved path: {error}"),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
            return Err(CapabilityError::new(
                "CAPABILITY_SCOPE",
                "resource changed between resolution and open",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (opened, named);
    Ok(())
}

fn append_audit(path: &Path, event: &AuditEvent) -> Result<(), BrokerConfigError> {
    if let Some(parent) = path.parent() {
        create_dir_all(parent).map_err(|error| BrokerConfigError::Audit(error.to_string()))?;
    }
    let mut line =
        serde_json::to_vec(event).map_err(|error| BrokerConfigError::Audit(error.to_string()))?;
    line.push(b'\n');
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| BrokerConfigError::Audit(error.to_string()))?;
    file.write_all(&line)
        .and_then(|()| file.sync_all())
        .map_err(|error| BrokerConfigError::Audit(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(root: &Path) -> BrokerHost {
        let config = BrokerPolicyFile {
            root: root.to_string_lossy().into_owned(),
            allow_write: vec!["out/*".into()],
            network_allowlist: vec!["example.test:443".into()],
            signing_seed_hex: Some("11".repeat(32)),
            logical_now: Some(42),
            revoked: vec!["rev-bad".into()],
            ..Default::default()
        };
        BrokerHost::new(BrokerPolicy::from_file(&config).unwrap())
    }

    fn request(operation: &str, resource: &str, argument: &[u8]) -> CapabilityRequest {
        CapabilityRequest {
            capability_id: "cap.broker".into(),
            resource_id: resource.into(),
            operation: operation.into(),
            scope: "broker".into(),
            argument: argument.to_vec(),
        }
    }

    #[test]
    fn writes_are_sandboxed_and_audited() {
        let dir = std::env::temp_dir().join(format!("lbm-broker-test-{}", std::process::id()));
        let root = dir.join("root");
        create_dir_all(root.join("out")).unwrap();
        let mut host = host(&root);
        let result = host.invoke(request("FILE_WRITE", "out/hello.txt", b"payload"));
        assert!(result.is_ok());
        assert_eq!(host.writes(), 1);
        assert_eq!(
            std::fs::read(root.join("out/hello.txt")).unwrap(),
            b"payload"
        );
        assert!(
            host.invoke(request("FILE_WRITE", "secret.txt", b"x"))
                .is_err()
        );
        assert!(
            host.invoke(request("FILE_WRITE", "../escape.txt", b"x"))
                .is_err()
        );
        assert!(
            host.invoke(request("FILE_WRITE", "out/hello.txt", b"again"))
                .is_err()
        );
        assert_eq!(host.audit_events().len(), 4);
        assert_eq!(host.audit_events()[1].code, "CAPABILITY_SCOPE");
        drop(host);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_allowlist_and_signing_are_enforced() {
        let dir = std::env::temp_dir().join(format!("lbm-broker-net-{}", std::process::id()));
        create_dir_all(&dir).unwrap();
        let mut host = host(&dir);
        assert!(
            host.invoke(request("NET_CONNECT", "blocked.test:80", b"GET"))
                .is_err()
        );
        assert_eq!(host.network_calls(), 0);
        let signature = host
            .invoke(request("CRYPTO_SIGN", "key", b"payload"))
            .unwrap()
            .into_bytes();
        assert_eq!(signature.len(), 64);
        assert_eq!(host.sign_calls(), 1);
        assert_eq!(host.now(), Some(42));
        assert!(host.is_revoked("rev-bad"));
        drop(host);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_cannot_escape_the_host_root() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!(
            "lbm-broker-link-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let root = dir.join("root");
        let outside = dir.join("outside");
        create_dir_all(root.join("out")).unwrap();
        create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"top secret").unwrap();
        std::fs::write(root.join("out/data.txt"), b"inside data").unwrap();
        // An escaping file symlink, an escaping directory symlink and a
        // symlink that stays inside the root.
        symlink(outside.join("secret.txt"), root.join("secret.txt")).unwrap();
        symlink(&outside, root.join("out/escape")).unwrap();
        symlink("out/data.txt", root.join("alias.txt")).unwrap();

        let mut host = host(&root);
        let read = host.invoke(request("FILE_READ", "secret.txt", b""));
        assert!(read.is_err(), "read through an escaping symlink must fail");
        assert_eq!(host.audit_events()[0].code, "CAPABILITY_SCOPE");

        let write = host.invoke(request("FILE_WRITE", "out/escape/pwn.txt", b"x"));
        assert!(
            write.is_err(),
            "write through an escaping symlink must fail"
        );
        assert!(!outside.join("pwn.txt").exists());
        assert_eq!(host.writes(), 0);
        assert_eq!(host.audit_events()[1].code, "CAPABILITY_SCOPE");

        let inside = host
            .invoke(request("FILE_READ", "alias.txt", b""))
            .expect("symlink that stays inside the root is resolved");
        assert_eq!(inside.into_bytes(), b"inside data");

        drop(host);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_open_file_rejects_a_different_file_identity() {
        let dir = std::env::temp_dir().join(format!(
            "lbm-broker-identity-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        create_dir_all(&dir).unwrap();
        let first = dir.join("first.txt");
        let second = dir.join("second.txt");
        std::fs::write(&first, b"first").unwrap();
        std::fs::write(&second, b"second").unwrap();
        let handle = File::open(&first).unwrap();
        verify_open_file(&handle, &first).expect("the same file passes");
        #[cfg(unix)]
        {
            let error = verify_open_file(&handle, &second)
                .expect_err("a handle to another file must not verify");
            assert_eq!(error.code, "CAPABILITY_SCOPE");
        }
        #[cfg(not(unix))]
        let _ = &second;
        drop(handle);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
