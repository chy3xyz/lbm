//! `lbm-capability`: capability vocabulary, delegation and the broker interface.
//!
//! Capabilities are granted by the host, never by the module. The broker only
//! understands operations from the 0.1 vocabulary and hands out opaque values;
//! a module can never fabricate a file handle, socket or key handle because it
//! never names one — it names a capability index declared in its own CAP table,
//! which the verifier already checked against the host policy.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fmt;
use std::path::{Component, Path, PathBuf};

use lbm_core::EffectSet;
use lbm_ir::CapabilityGrant;
use sha2::{Digest, Sha256};

/// Operations allowed in the 0.1 MVP. Everything else is rejected by the
/// verifier and by the reference broker.
pub const MVP_OPERATIONS: [&str; 4] = ["FILE_READ", "HASH_COMPUTE", "MEMORY_ALLOC", "OUTPUT_EMIT"];

/// Operations added by the opt-in brokered capability extension (ADR-025).
/// These are *not* available by default: a host policy must explicitly grant
/// them, and only a broker that implements the corresponding sandbox may be
/// used as the `CapabilityHost`.
pub const BROKER_OPERATIONS: [&str; 4] = ["FILE_WRITE", "NET_CONNECT", "CLOCK_READ", "CRYPTO_SIGN"];

/// True when `operation` belongs to the 0.1 MVP capability vocabulary.
pub fn is_mvp_operation(operation: &str) -> bool {
    MVP_OPERATIONS.contains(&operation)
}

/// True when `operation` is part of the brokered extension (ADR-025).
pub fn is_broker_operation(operation: &str) -> bool {
    BROKER_OPERATIONS.contains(&operation)
}

/// True when `operation` is in the verifier's supported vocabulary: the four
/// MVP operations plus the four opt-in brokered extensions. Every other
/// operation (including `NETWORK`, `PROCESS_SPAWN` and state mutation) remains
/// unrepresentable in 0.1.
pub fn is_supported_operation(operation: &str) -> bool {
    is_mvp_operation(operation) || is_broker_operation(operation)
}

/// Effects a module must declare to call `operation`, or `None` if unknown.
pub fn operation_effect(operation: &str) -> Option<EffectSet> {
    match operation {
        "FILE_READ" => Some(EffectSet::FS_READ),
        "FILE_WRITE" => Some(EffectSet::FS_WRITE),
        "NET_CONNECT" => Some(EffectSet::NET_CONNECT),
        "CLOCK_READ" => Some(EffectSet::CLOCK_READ),
        "CRYPTO_SIGN" => Some(EffectSet::CRYPTO_SIGN),
        "HASH_COMPUTE" | "MEMORY_ALLOC" | "OUTPUT_EMIT" => Some(EffectSet::PURE),
        _ => None,
    }
}

/// True when a host-side grant (`parent`) authorizes everything the module-side
/// grant (`child`) asks for. Delegation can only restrict, never expand.
pub fn grant_covers(parent: &CapabilityGrant, child: &CapabilityGrant) -> bool {
    let id_ok = parent.capability_id == "*" || parent.capability_id == child.capability_id;
    let resource_ok = parent.resource_id == "*" || parent.resource_id == child.resource_id;
    if !id_ok || !resource_ok || parent.operation != child.operation {
        return false;
    }
    // Scope: "*" covers everything, otherwise the child must live inside parent.
    let scope_ok = if parent.scope == "*" || parent.scope.is_empty() || child.scope == parent.scope
    {
        true
    } else {
        let prefix = if parent.scope.ends_with('/') {
            parent.scope.clone()
        } else {
            format!("{}/", parent.scope)
        };
        child.scope.starts_with(&prefix)
    };
    if !scope_ok {
        return false;
    }
    // Quota: 0 means unlimited. A limited parent can only cover a limited child
    // within the same bound.
    let quota_ok = parent.quota == 0 || (child.quota != 0 && child.quota <= parent.quota);
    if !quota_ok {
        return false;
    }
    // Expiry: 0 means "never expires".
    let expiry_ok = parent.expiry == 0 || (child.expiry != 0 && child.expiry <= parent.expiry);
    if !expiry_ok {
        return false;
    }
    // Revocation id must be copied so that revoking the parent also revokes the
    // child through the registry.
    if !parent.revocation_id.is_empty() && parent.revocation_id != child.revocation_id {
        return false;
    }
    true
}

/// A capability invocation request handed to the broker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityRequest {
    /// Capability kind from the MVP vocabulary.
    pub capability_id: String,
    /// Resource the call targets (e.g. a relative path).
    pub resource_id: String,
    /// Operation requested on the resource.
    pub operation: String,
    /// Scope the grant was issued for.
    pub scope: String,
    /// Opaque request payload interpreted by the host.
    pub argument: Vec<u8>,
}

/// Value returned by a capability host: opaque bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapabilityValue {
    /// Byte string produced by the host.
    Bytes(Vec<u8>),
}

impl CapabilityValue {
    /// Consume the value and return its raw bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::Bytes(bytes) => bytes,
        }
    }
}

/// Error reported by a capability host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityError {
    /// Stable diagnostic code, e.g. `CAPABILITY_DENIED`.
    pub code: &'static str,
    /// Human-readable detail.
    pub message: String,
}

impl CapabilityError {
    /// Construct an error from a static code and a message.
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for CapabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for CapabilityError {}

/// Error code a host returns from [`CapabilityHost::invoke_within`] when it
/// stopped a blocking operation because the supplied [`HostCallBudget`] ran
/// out. The interpreter maps this code to `ExecutionStatus::Timeout`.
pub const CAPABILITY_TIMEOUT_CODE: &str = "CAPABILITY_TIMEOUT";

/// Wall-clock budget handed to a capability invocation when the run has an
/// active deadline.
///
/// The interpreter passes this to [`CapabilityHost::invoke_within`]. A host
/// that can block (network, subprocess, slow disk) should override
/// `invoke_within` and bound the operation to `remaining_ms` (socket timeouts,
/// non-blocking polls, cancellation tokens). Independently of host
/// cooperation, the interpreter checks the deadline again after the call
/// returns and discards any late result with `ExecutionStatus::Timeout`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostCallBudget {
    /// Milliseconds left before the run's wall-clock deadline.
    pub remaining_ms: u64,
}

/// Lifecycle state of a module-declared grant when a call is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantState {
    /// The grant is within its validity window and not revoked.
    Active,
    /// The grant has an expiry that has passed (or no clock is available).
    Expired,
    /// The grant's revocation id is reported revoked.
    Revoked,
}

/// Classify `grant` for a call made at the host's logical time `now`.
///
/// * `expiry == 0` means "never expires".
/// * A timed grant (`expiry != 0`) is `Expired` when the host supplies no
///   clock (`now == None`) or when `now >= expiry`; a host that cannot tell
///   the time therefore fails closed instead of honoring an unbounded grant.
/// * A non-empty `revocation_id` is `Revoked` when `is_revoked` reports it.
/// * Expiry is checked before revocation.
pub fn grant_state(
    grant: &CapabilityGrant,
    now: Option<u64>,
    is_revoked: &dyn Fn(&str) -> bool,
) -> GrantState {
    if grant.expiry != 0 && now.is_none_or(|now| now >= grant.expiry) {
        return GrantState::Expired;
    }
    if !grant.revocation_id.is_empty() && is_revoked(&grant.revocation_id) {
        return GrantState::Revoked;
    }
    GrantState::Active
}

/// The only channel through which a verified module can reach the outside world.
///
/// The interpreter consults the lifecycle hooks below before every invocation;
/// the defaults preserve the 0.1 behaviour for hosts that do not implement
/// lifecycle management (no clock, nothing revoked).
///
/// Wall-clock deadlines are a host-level guard, disabled by default (deterministic
/// fuel-only execution). When a deadline is enabled the interpreter calls
/// [`CapabilityHost::invoke_within`] so the host can bound a blocking call.
pub trait CapabilityHost {
    /// Perform `request` and return its opaque result.
    fn invoke(&mut self, request: CapabilityRequest) -> Result<CapabilityValue, CapabilityError>;

    /// Invoke a capability with the run's remaining wall-clock budget.
    ///
    /// `budget` is `None` in deterministic (fuel-only) mode and
    /// `Some(HostCallBudget { remaining_ms })` when the caller enabled a
    /// wall-clock deadline. The default implementation ignores the budget and
    /// delegates to [`CapabilityHost::invoke`], which preserves the 0.1
    /// behaviour for hosts that never block. Hosts that may block should
    /// override this method to stop at the budget and report promptly; a host
    /// that keeps blocking forever still blocks the calling thread (the trait
    /// is synchronous), which is why such hosts must either honour this budget
    /// or run out-of-process.
    fn invoke_within(
        &mut self,
        request: CapabilityRequest,
        _budget: Option<HostCallBudget>,
    ) -> Result<CapabilityValue, CapabilityError> {
        self.invoke(request)
    }

    /// Host clock used to enforce grant expiry. `None` (default) means the
    /// host has no clock; timed grants then fail closed as `Expired`.
    fn now(&self) -> Option<u64> {
        None
    }

    /// Revocation oracle consulted before every invocation with a non-empty
    /// `revocation_id`. Default: nothing is revoked.
    fn is_revoked(&self, _revocation_id: &str) -> bool {
        false
    }
}

/// Host that denies everything. Useful as a default and in tests.
#[derive(Clone, Debug, Default)]
pub struct DenyAllHost;

impl CapabilityHost for DenyAllHost {
    fn invoke(&mut self, request: CapabilityRequest) -> Result<CapabilityValue, CapabilityError> {
        Err(CapabilityError::new(
            "CAPABILITY_DENIED",
            format!(
                "host denies {} on {}",
                request.operation, request.resource_id
            ),
        ))
    }
}

/// Reference host for the 0.1 MVP. It only implements the four MVP operations
/// and keeps every resource access inside `root`.
#[derive(Clone, Debug)]
pub struct LocalHost {
    root: PathBuf,
    max_read_bytes: usize,
    max_output_bytes: usize,
    outputs: Vec<Vec<u8>>,
    clock: Option<u64>,
    revoked: Vec<String>,
}

impl LocalHost {
    /// Create a host rooted at `root` with 1 MiB read/output caps and no clock.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            max_read_bytes: 1 << 20,
            max_output_bytes: 1 << 20,
            outputs: Vec::new(),
            clock: None,
            revoked: Vec::new(),
        }
    }

    /// Override the maximum number of bytes a single `FILE_READ` may return.
    pub fn with_max_read_bytes(mut self, max: usize) -> Self {
        self.max_read_bytes = max;
        self
    }

    /// Supply the logical clock used for grant expiry checks.
    pub fn with_clock(mut self, now: u64) -> Self {
        self.clock = Some(now);
        self
    }

    /// Mark a revocation id as revoked for this host instance.
    pub fn with_revoked(mut self, revocation_id: impl Into<String>) -> Self {
        self.revoked.push(revocation_id.into());
        self
    }

    /// Byte payloads emitted through `OUTPUT_EMIT`, in call order.
    pub fn outputs(&self) -> &[Vec<u8>] {
        &self.outputs
    }

    fn resolve(&self, resource: &str) -> Result<PathBuf, CapabilityError> {
        let relative = Path::new(resource);
        if relative.is_absolute() {
            return Err(CapabilityError::new(
                "CAPABILITY_SCOPE",
                "absolute resource paths are not allowed",
            ));
        }
        for component in relative.components() {
            match component {
                Component::Normal(_) => {}
                _ => {
                    return Err(CapabilityError::new(
                        "CAPABILITY_SCOPE",
                        "resource path must not escape the host root",
                    ));
                }
            }
        }
        let root = std::fs::canonicalize(&self.root).map_err(|error| {
            CapabilityError::new("CAPABILITY_HOST", format!("cannot resolve root: {error}"))
        })?;
        let candidate = root.join(relative);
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
        Ok(resolved)
    }
}

impl CapabilityHost for LocalHost {
    fn now(&self) -> Option<u64> {
        self.clock
    }

    fn is_revoked(&self, revocation_id: &str) -> bool {
        self.revoked.iter().any(|revoked| revoked == revocation_id)
    }

    fn invoke(&mut self, request: CapabilityRequest) -> Result<CapabilityValue, CapabilityError> {
        if !is_mvp_operation(&request.operation) {
            return Err(CapabilityError::new(
                "CAPABILITY_UNSUPPORTED",
                format!("operation {} is not part of the 0.1 MVP", request.operation),
            ));
        }
        match request.operation.as_str() {
            "FILE_READ" => {
                let path = self.resolve(&request.resource_id)?;
                let metadata = std::fs::metadata(&path).map_err(|error| {
                    CapabilityError::new("CAPABILITY_RESOURCE", error.to_string())
                })?;
                if metadata.len() > self.max_read_bytes as u64 {
                    return Err(CapabilityError::new(
                        "CAPABILITY_QUOTA",
                        "file exceeds host read limit",
                    ));
                }
                let bytes = std::fs::read(&path).map_err(|error| {
                    CapabilityError::new("CAPABILITY_RESOURCE", error.to_string())
                })?;
                Ok(CapabilityValue::Bytes(bytes))
            }
            "HASH_COMPUTE" => {
                let mut hasher = Sha256::new();
                hasher.update(&request.argument);
                Ok(CapabilityValue::Bytes(hasher.finalize().to_vec()))
            }
            "MEMORY_ALLOC" => {
                let requested = request.argument.len();
                if requested > self.max_read_bytes {
                    return Err(CapabilityError::new(
                        "CAPABILITY_QUOTA",
                        "allocation exceeds host limit",
                    ));
                }
                Ok(CapabilityValue::Bytes(vec![0u8; requested]))
            }
            "OUTPUT_EMIT" => {
                if request.argument.len() > self.max_output_bytes {
                    return Err(CapabilityError::new(
                        "CAPABILITY_QUOTA",
                        "output exceeds host limit",
                    ));
                }
                self.outputs.push(request.argument.clone());
                Ok(CapabilityValue::Bytes(Vec::new()))
            }
            _ => unreachable!("operation was checked against MVP_OPERATIONS"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(operation: &str, resource: &str) -> CapabilityRequest {
        CapabilityRequest {
            capability_id: "cap.file".into(),
            resource_id: resource.into(),
            operation: operation.into(),
            scope: ".".into(),
            argument: Vec::new(),
        }
    }

    fn grant(id: &str, resource: &str, scope: &str, quota: u64, expiry: u64) -> CapabilityGrant {
        CapabilityGrant {
            capability_id: id.into(),
            resource_id: resource.into(),
            operation: "FILE_READ".into(),
            scope: scope.into(),
            quota,
            expiry,
            delegation_policy: 0,
            revocation_id: String::new(),
        }
    }

    #[test]
    fn absolute_and_parent_paths_are_refused_before_touching_the_filesystem() {
        let mut host = LocalHost::new("/nonexistent-root");
        for resource in ["/etc/passwd", "../outside.txt", "dir/../../outside.txt"] {
            let error = host.invoke(request("FILE_READ", resource)).unwrap_err();
            assert_eq!(error.code, "CAPABILITY_SCOPE", "resource {resource}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_is_refused_after_canonicalization() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("lbm-cap-test-{}", std::process::id()));
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
        symlink(outside.join("secret.txt"), root.join("link.txt")).unwrap();
        std::fs::write(root.join("inside.txt"), b"ok").unwrap();

        let mut host = LocalHost::new(&root);
        let error = host
            .invoke(request("FILE_READ", "link.txt"))
            .expect_err("symlink pointing outside the root must be refused");
        assert_eq!(error.code, "CAPABILITY_SCOPE");

        let value = host
            .invoke(request("FILE_READ", "inside.txt"))
            .expect("file inside the root stays readable");
        assert_eq!(value.into_bytes(), b"ok");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn delegation_can_only_narrow() {
        let parent = grant("*", "root/a.txt", "workspace", 1024, 500);
        assert!(grant_covers(
            &parent,
            &grant("cap.read", "root/a.txt", "workspace/logs", 512, 100)
        ));
        // wider quota, longer expiry, wider scope, different operation or foreign scope are rejected
        assert!(!grant_covers(
            &parent,
            &grant("cap.read", "root/a.txt", "workspace", 2048, 100)
        ));
        assert!(!grant_covers(
            &parent,
            &grant("cap.read", "root/a.txt", "workspace", 512, 900)
        ));
        assert!(!grant_covers(
            &parent,
            &grant("cap.read", "elsewhere/a.txt", "workspace", 512, 100)
        ));
        assert!(!grant_covers(
            &parent,
            &CapabilityGrant {
                operation: "OUTPUT_EMIT".into(),
                ..grant("cap.read", "root/a.txt", "workspace", 512, 100)
            }
        ));
    }

    #[test]
    fn deny_all_host_refuses_every_operation() {
        let mut host = DenyAllHost;
        let error = host.invoke(request("OUTPUT_EMIT", "stdout")).unwrap_err();
        assert_eq!(error.code, "CAPABILITY_DENIED");
        // The budget-aware entry point defaults to `invoke`.
        let error = host
            .invoke_within(request("OUTPUT_EMIT", "stdout"), None)
            .unwrap_err();
        assert_eq!(error.code, "CAPABILITY_DENIED");
        let error = host
            .invoke_within(
                request("OUTPUT_EMIT", "stdout"),
                Some(HostCallBudget { remaining_ms: 5 }),
            )
            .unwrap_err();
        assert_eq!(error.code, "CAPABILITY_DENIED");
    }

    #[test]
    fn grant_state_checks_expiry_and_revocation() {
        let never = |_: &str| false;
        let all = |_: &str| true;

        // expiry 0 never expires, with or without a host clock
        let permanent = grant("cap.read", "root/a.txt", "workspace", 1, 0);
        assert_eq!(grant_state(&permanent, None, &all), GrantState::Active);
        assert_eq!(
            grant_state(&permanent, Some(u64::MAX), &all),
            GrantState::Active
        );

        // a timed grant needs a clock and expires at the boundary (now >= expiry)
        let timed = grant("cap.read", "root/a.txt", "workspace", 1, 100);
        assert_eq!(grant_state(&timed, Some(99), &never), GrantState::Active);
        assert_eq!(grant_state(&timed, Some(100), &never), GrantState::Expired);
        assert_eq!(grant_state(&timed, Some(101), &never), GrantState::Expired);
        // no clock: fail closed for timed grants
        assert_eq!(grant_state(&timed, None, &never), GrantState::Expired);

        // revocation only applies to non-empty ids and is reported by the oracle
        let mut revoked = grant("cap.read", "root/a.txt", "workspace", 1, 0);
        revoked.revocation_id = "rev-1".into();
        assert_eq!(grant_state(&revoked, Some(1), &never), GrantState::Active);
        assert_eq!(grant_state(&revoked, Some(1), &all), GrantState::Revoked);
        assert_eq!(
            grant_state(&revoked, Some(1), &|id| id == "other"),
            GrantState::Active
        );
        // an empty id is never queried
        let queried = std::cell::Cell::new(false);
        let _ = grant_state(&permanent, Some(1), &|_| {
            queried.set(true);
            true
        });
        assert!(!queried.get());

        // expiry is reported before revocation when both apply
        let both = CapabilityGrant {
            expiry: 100,
            revocation_id: "rev-1".into(),
            ..grant("cap.read", "root/a.txt", "workspace", 1, 100)
        };
        assert_eq!(grant_state(&both, Some(100), &all), GrantState::Expired);
    }

    #[test]
    fn local_host_exposes_clock_and_revocation_oracle() {
        let host = LocalHost::new(".");
        assert_eq!(host.now(), None);
        assert!(!host.is_revoked("rev-1"));

        let host = LocalHost::new(".").with_clock(42).with_revoked("rev-1");
        assert_eq!(host.now(), Some(42));
        assert!(host.is_revoked("rev-1"));
        assert!(!host.is_revoked("rev-2"));
    }
}
