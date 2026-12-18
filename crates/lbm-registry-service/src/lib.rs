//! HTTP service for LBM semantic module registries (ADR-024).
//!
//! The service is a thin, authenticated facade over [`lbm_registry::Registry`].
//! It does not change the registry format, the verifier, or the trust model:
//! modules are re-parsed, re-canonicalized and re-verified on every register
//! and instantiate request, and stored records never substitute for a fresh
//! verification decision.
//!
//! Product-scoped features in this crate: bearer-token authentication,
//! tenant-isolated registry directories, role-based write/admin permissions,
//! per-tenant module and byte quotas, verification-history retention, an
//! append-only JSONL access log, and a health endpoint. It is a single-node
//! service backed by the crash-safe on-disk registry; replication and
//! multi-node failover are explicitly out of scope (ADR-024).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::HashMap;
use std::fs::{OpenOptions, create_dir_all};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lbm_canonical::{CodecLimits, from_parsed};
use lbm_core::{EffectSet, Hash256};
use lbm_ir::CapabilityGrant;
use lbm_parser::{ParserConfig, parse_module};
use lbm_registry::{Registry, RegistryError};
use lbm_verifier::VerifyPolicy;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Schema id used in every service response.
pub const SERVICE_SCHEMA: &str = "lbm-registry-service/1";
/// Default maximum request body size (16 MiB).
pub const MAX_BODY_BYTES: usize = 16 << 20;
/// Default verification-history retention when not configured.
pub const DEFAULT_RETENTION: usize = 4_096;

/// Errors returned while loading a service configuration.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ServiceConfigError {
    /// The JSON document is malformed or a required field is missing.
    #[error("invalid service configuration: {0}")]
    Invalid(String),
    /// A token hash is not 64 hex characters.
    #[error("invalid token hash for tenant '{0}'")]
    InvalidTokenHash(String),
    /// The role name is not recognised.
    #[error("invalid role '{0}' (expected read, write or admin)")]
    InvalidRole(String),
}

/// Permission level of a tenant token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Read-only access to modules and audit data.
    Read,
    /// Read and write access to this tenant's registry.
    Write,
    /// Write access plus retention/GC operations.
    Admin,
}

impl Role {
    /// True when this role may register, revoke or instantiate modules.
    pub fn can_write(self) -> bool {
        matches!(self, Self::Write | Self::Admin)
    }

    /// True when this role may run retention/GC operations.
    pub fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }
}

/// Serialisable tenant configuration. `token_sha256` holds the hex-encoded
/// SHA-256 of the bearer token, never the token itself.
#[derive(Clone, Debug, Deserialize)]
pub struct TenantConfig {
    /// Tenant id; used as a single directory name under `data_dir/tenants`.
    pub id: String,
    /// Hex-encoded SHA-256 of the bearer token.
    pub token_sha256: String,
    /// Role name: `read`, `write` or `admin`.
    pub role: String,
    /// Maximum number of stored module entries for this tenant.
    #[serde(default = "default_max_modules")]
    pub max_modules: usize,
    /// Maximum canonical module size accepted from this tenant.
    #[serde(default = "default_max_module_bytes")]
    pub max_module_bytes: usize,
}

fn default_max_modules() -> usize {
    128
}
fn default_max_module_bytes() -> usize {
    8 << 20
}

/// Validated service configuration.
#[derive(Clone, Debug)]
pub struct ServiceConfig {
    /// TCP address to listen on, e.g. `127.0.0.1:8080`.
    pub listen: String,
    /// Directory holding tenant registries and the service audit log.
    pub data_dir: PathBuf,
    /// Number of newest verification records to retain after each mutation.
    pub retention_records: usize,
    /// Configured tenants and their tokens.
    pub tenants: Vec<TenantConfig>,
}

/// Serialisable form of [`ServiceConfig`].
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct ServiceConfigFile {
    /// TCP address to listen on.
    pub listen: String,
    /// Directory holding tenant registries and the service audit log.
    pub data_dir: String,
    /// Number of newest verification records to retain.
    pub retention_records: Option<usize>,
    /// Configured tenants.
    pub tenants: Vec<TenantConfig>,
}

impl Default for ServiceConfigFile {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8080".into(),
            data_dir: "./lbm-registry-data".into(),
            retention_records: None,
            tenants: Vec::new(),
        }
    }
}

impl ServiceConfig {
    /// Validate a serialisable configuration file.
    pub fn from_file(file: &ServiceConfigFile) -> Result<Self, ServiceConfigError> {
        if file.listen.is_empty() || file.data_dir.is_empty() {
            return Err(ServiceConfigError::Invalid(
                "listen and data_dir must not be empty".into(),
            ));
        }
        for tenant in &file.tenants {
            if tenant.id.is_empty()
                || tenant
                    .id
                    .chars()
                    .any(|c| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            {
                return Err(ServiceConfigError::Invalid(format!(
                    "invalid tenant id '{}'",
                    tenant.id
                )));
            }
            let decoded = hex::decode(&tenant.token_sha256)
                .map_err(|_| ServiceConfigError::InvalidTokenHash(tenant.id.clone()))?;
            if decoded.len() != 32 {
                return Err(ServiceConfigError::InvalidTokenHash(tenant.id.clone()));
            }
            match tenant.role.as_str() {
                "read" | "write" | "admin" => {}
                other => return Err(ServiceConfigError::InvalidRole(other.into())),
            }
        }
        Ok(Self {
            listen: file.listen.clone(),
            data_dir: PathBuf::from(&file.data_dir),
            retention_records: file.retention_records.unwrap_or(DEFAULT_RETENTION),
            tenants: file.tenants.clone(),
        })
    }

    /// Load a JSON configuration file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ServiceConfigError> {
        let bytes = std::fs::read_to_string(path)
            .map_err(|error| ServiceConfigError::Invalid(error.to_string()))?;
        let file: ServiceConfigFile = serde_json::from_str(&bytes)
            .map_err(|error| ServiceConfigError::Invalid(error.to_string()))?;
        Self::from_file(&file)
    }

    /// Resolve the role for a bearer token, if the token is known.
    pub fn authenticate(&self, token: &str) -> Option<(&TenantConfig, Role)> {
        let digest = hex::encode(Sha256::digest(token.as_bytes()));
        let mut matched = None;
        for tenant in &self.tenants {
            if constant_time_eq(&digest, &tenant.token_sha256.to_lowercase()) {
                matched = Some(tenant);
            }
        }
        matched.map(|tenant| {
            let role = match tenant.role.as_str() {
                "read" => Role::Read,
                "write" => Role::Write,
                _ => Role::Admin,
            };
            (tenant, role)
        })
    }
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

struct App {
    config: ServiceConfig,
    gate: Mutex<()>,
}

/// Start the HTTP server. Each connection is handled on its own thread;
/// registry mutations are serialized by an in-process gate and additionally
/// protected on disk by the registry's advisory writer lock.
pub fn serve(config: ServiceConfig) -> std::io::Result<()> {
    create_dir_all(config.data_dir.join("tenants"))?;
    let listener = TcpListener::bind(&config.listen)?;
    let app = Arc::new(App {
        config,
        gate: Mutex::new(()),
    });
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let app = Arc::clone(&app);
                std::thread::spawn(move || {
                    let _ = handle_connection(stream, &app);
                });
            }
            Err(error) => eprintln!("lbm-registry-server: accept failed: {error}"),
        }
    }
    Ok(())
}

struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

fn read_request(stream: &TcpStream) -> std::io::Result<Request> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream);
    let mut start = String::new();
    let _ = reader.read_line(&mut start)?;
    let mut parts = start.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        let _ = reader.read_line(&mut line)?;
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(
                name.trim().to_ascii_lowercase(),
                value.trim().trim_end_matches('\r').to_string(),
            );
        }
    }
    let length: usize = headers
        .get("content-length")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    if length > MAX_BODY_BYTES {
        return Err(std::io::Error::other("request body too large"));
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body)?;
    Ok(Request {
        method,
        path,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn write_response(mut stream: &TcpStream, status: u16, value: &Value) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Unknown",
    };
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(&body)?;
    stream.flush()
}

fn envelope(status: u16, code: &str, message: &str) -> (u16, Value) {
    (
        status,
        json!({
            "schema": SERVICE_SCHEMA,
            "ok": status < 400,
            "data": null,
            "error": { "code": code, "message": message }
        }),
    )
}

fn ok(data: Value) -> (u16, Value) {
    (
        200,
        json!({
            "schema": SERVICE_SCHEMA,
            "ok": true,
            "data": data,
            "error": null
        }),
    )
}

fn handle_connection(stream: TcpStream, app: &App) -> std::io::Result<()> {
    let request = match read_request(&stream) {
        Ok(request) => request,
        Err(error) => {
            let (status, value) = envelope(400, "bad_request", &error.to_string());
            return write_response(&stream, status, &value);
        }
    };
    let (status, value) = route(&request, app);
    let audit = json!({
        "timestamp_ms": now_ms(),
        "method": request.method,
        "path": request.path,
        "status": status,
        "ok": status < 400
    });
    let _ = append_audit(&app.config.data_dir, &audit);
    write_response(&stream, status, &value)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn append_audit(data_dir: &Path, value: &Value) -> std::io::Result<()> {
    let path = data_dir.join("audit.jsonl");
    let mut line = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    line.push(b'\n');
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(&line)?;
    file.sync_all()
}

fn route(request: &Request, app: &App) -> (u16, Value) {
    let path = request.path.split('?').next().unwrap_or("/");
    if path == "/healthz" && request.method == "GET" {
        return ok(json!({ "status": "ok", "schema": SERVICE_SCHEMA }));
    }
    let token = request
        .headers
        .get("authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    let Some((tenant, role)) = app.config.authenticate(token) else {
        return envelope(401, "unauthorized", "missing or unknown bearer token");
    };
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", ["v1", "modules"]) => list_modules(request, app, tenant),
        ("POST", ["v1", "modules"]) if role.can_write() => register_module(request, app, tenant),
        ("GET", ["v1", "modules", hash]) => get_module(app, tenant, hash),
        ("POST", ["v1", "modules", hash, "instantiate"]) if role.can_write() => {
            instantiate_module(request, app, tenant, hash)
        }
        ("POST", ["v1", "modules", hash, "revoke"]) if role.can_write() => {
            revoke_module(request, app, tenant, hash)
        }
        ("GET", ["v1", "audit"]) => audit_entries(app),
        ("POST", ["v1", "admin", "gc"]) if role.is_admin() => gc(app, tenant),
        ("GET", ["v1", "tenants", id, "quota"]) if id == &tenant.id || role.is_admin() => {
            tenant_quota(app, id)
        }
        (_, _) => envelope(404, "not_found", "unknown endpoint or insufficient role"),
    }
}

fn tenant_dir(app: &App, tenant: &TenantConfig) -> PathBuf {
    app.config.data_dir.join("tenants").join(&tenant.id)
}

fn load_registry(dir: &Path) -> Result<Registry, (u16, Value)> {
    if !dir.join(lbm_registry::REGISTRY_FILE).exists() {
        return Ok(Registry::new());
    }
    Registry::load_from_dir(dir).map_err(|error| {
        envelope(
            500,
            "corrupt_registry",
            &format!("registry image or object failed integrity check: {error}"),
        )
    })
}

fn save_registry(
    app: &App,
    tenant: &TenantConfig,
    registry: &mut Registry,
) -> Result<(), (u16, Value)> {
    let dir = tenant_dir(app, tenant);
    registry.prune_records(app.config.retention_records);
    registry.save_to_dir(&dir).map_err(|error| {
        envelope(
            500,
            "persistence_failed",
            &format!("could not persist registry: {error}"),
        )
    })
}

fn list_modules(request: &Request, app: &App, tenant: &TenantConfig) -> (u16, Value) {
    let name = request
        .path
        .split_once('?')
        .and_then(|(_, query)| query.split('&').find_map(|part| part.strip_prefix("name=")));
    let _gate = app.gate.lock().unwrap();
    let registry = match load_registry(&tenant_dir(app, tenant)) {
        Ok(registry) => registry,
        Err(error) => return error,
    };
    let entries: Vec<Value> = registry
        .entries()
        .filter(|entry| name.is_none_or(|wanted| entry.name == wanted))
        .map(|entry| {
            json!({
                "module_hash": entry.module_hash.to_hex(),
                "name": entry.name,
                "module_id": entry.module_id,
                "version": entry.version.to_string(),
                "revoked": entry.is_revoked(),
                "declared_effects": entry.declared_effects.to_string(),
                "bytes": entry.bytes().len()
            })
        })
        .collect();
    ok(json!({ "tenant": tenant.id, "modules": entries }))
}

fn get_module(app: &App, tenant: &TenantConfig, hash: &str) -> (u16, Value) {
    let Some(hash) = Hash256::from_hex(hash) else {
        return envelope(400, "invalid_hash", "module hash must be 64 hex characters");
    };
    let _gate = app.gate.lock().unwrap();
    let registry = match load_registry(&tenant_dir(app, tenant)) {
        Ok(registry) => registry,
        Err(error) => return error,
    };
    let Some(entry) = registry.get(&hash) else {
        return envelope(404, "unknown_module", "module is not registered");
    };
    ok(json!({
        "module_hash": hash.to_hex(),
        "name": entry.name,
        "module_id": entry.module_id,
        "version": entry.version.to_string(),
        "revoked": entry.is_revoked(),
        "module_hex": hex::encode(entry.bytes())
    }))
}

fn register_module(request: &Request, app: &App, tenant: &TenantConfig) -> (u16, Value) {
    let body: Value = match serde_json::from_str(&request.body) {
        Ok(body) => body,
        Err(error) => return envelope(400, "invalid_json", &error.to_string()),
    };
    let Some(name) = body.get("name").and_then(Value::as_str) else {
        return envelope(400, "invalid_json", "name is required");
    };
    let Some(hex_module) = body.get("module_hex").and_then(Value::as_str) else {
        return envelope(400, "invalid_json", "module_hex is required");
    };
    let bytes = match hex::decode(hex_module) {
        Ok(bytes) => bytes,
        Err(error) => return envelope(400, "invalid_module", &format!("invalid hex: {error}")),
    };
    if bytes.len() > tenant.max_module_bytes {
        return envelope(413, "quota_exceeded", "module exceeds tenant byte quota");
    }
    let policy = match policy_from_json(body.get("policy")) {
        Ok(policy) => policy,
        Err(message) => return envelope(400, "invalid_policy", &message),
    };
    let config = ParserConfig {
        max_module_size: tenant.max_module_bytes as u64,
        ..ParserConfig::default()
    };
    let hash = match parse_module(&bytes, &config)
        .ok()
        .and_then(|parsed| from_parsed(&parsed, CodecLimits::default()).ok())
        .map(|canonical| lbm_hash::module_hash(canonical.bytes()))
    {
        Some(hash) => hash,
        None => {
            return envelope(
                400,
                "invalid_module",
                "module cannot be structurally parsed and canonicalized",
            );
        }
    };
    let _gate = app.gate.lock().unwrap();
    let mut registry = match load_registry(&tenant_dir(app, tenant)) {
        Ok(registry) => registry,
        Err(error) => return error,
    };
    if registry.get(&hash).is_none() && registry.len() >= tenant.max_modules {
        return envelope(429, "quota_exceeded", "tenant module quota reached");
    }
    let registered = registry.register_bytes(name, &bytes, &policy);
    let result = match registered {
        Ok(result) => result,
        Err(error) => {
            let _ = save_registry(app, tenant, &mut registry);
            return match error {
                RegistryError::VerificationFailed { .. } => {
                    envelope(400, "verification_failed", &error.to_string())
                }
                RegistryError::NameConflict { .. } | RegistryError::VersionConflict { .. } => {
                    envelope(409, "conflict", &error.to_string())
                }
                _ => envelope(400, "registration_failed", &error.to_string()),
            };
        }
    };
    if let Err(error) = save_registry(app, tenant, &mut registry) {
        return error;
    }
    (
        201,
        json!({
            "schema": SERVICE_SCHEMA,
            "ok": true,
            "data": {
                "module_hash": result.module_hash.to_hex(),
                "newly_registered": result.newly_registered,
                "record_sequence": result.record.sequence
            },
            "error": null
        }),
    )
}

fn instantiate_module(
    request: &Request,
    app: &App,
    tenant: &TenantConfig,
    hash: &str,
) -> (u16, Value) {
    let Some(hash) = Hash256::from_hex(hash) else {
        return envelope(400, "invalid_hash", "module hash must be 64 hex characters");
    };
    let body: Value = serde_json::from_str(&request.body)
        .map_err(|error| envelope(400, "invalid_json", &error.to_string()))
        .unwrap_or(Value::Null);
    let policy = match policy_from_json(body.get("policy")) {
        Ok(policy) => policy,
        Err(message) => return envelope(400, "invalid_policy", &message),
    };
    let _gate = app.gate.lock().unwrap();
    let mut registry = match load_registry(&tenant_dir(app, tenant)) {
        Ok(registry) => registry,
        Err(error) => return error,
    };
    let verified = match registry.instantiate(&hash, &policy) {
        Ok(verified) => verified,
        Err(error) => return envelope(400, "instantiation_failed", &error.to_string()),
    };
    if let Err(error) = save_registry(app, tenant, &mut registry) {
        return error;
    }
    ok(json!({
        "module_hash": hash.to_hex(),
        "policy_hash": verified.policy_hash().to_hex(),
        "accepting": true
    }))
}

fn revoke_module(request: &Request, app: &App, tenant: &TenantConfig, hash: &str) -> (u16, Value) {
    let Some(hash) = Hash256::from_hex(hash) else {
        return envelope(400, "invalid_hash", "module hash must be 64 hex characters");
    };
    let body: Value = match serde_json::from_str(&request.body) {
        Ok(body) => body,
        Err(error) => return envelope(400, "invalid_json", &error.to_string()),
    };
    let Some(reason) = body.get("reason").and_then(Value::as_str) else {
        return envelope(400, "invalid_json", "reason is required");
    };
    let _gate = app.gate.lock().unwrap();
    let mut registry = match load_registry(&tenant_dir(app, tenant)) {
        Ok(registry) => registry,
        Err(error) => return error,
    };
    if let Err(error) = registry.revoke(&hash, reason) {
        return envelope(400, "revocation_failed", &error.to_string());
    }
    if let Err(error) = save_registry(app, tenant, &mut registry) {
        return error;
    }
    ok(json!({ "module_hash": hash.to_hex(), "revoked": true, "reason": reason }))
}

fn audit_entries(app: &App) -> (u16, Value) {
    let path = app.config.data_dir.join("audit.jsonl");
    let Ok(content) = std::fs::read_to_string(path) else {
        return ok(json!({ "entries": [] }));
    };
    let entries: Vec<Value> = content
        .lines()
        .filter(|line| !line.is_empty())
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    ok(json!({ "entries": entries }))
}

fn gc(app: &App, tenant: &TenantConfig) -> (u16, Value) {
    let _gate = app.gate.lock().unwrap();
    let mut registry = match load_registry(&tenant_dir(app, tenant)) {
        Ok(registry) => registry,
        Err(error) => return error,
    };
    let before = registry.records().len();
    let removed = registry.prune_records(app.config.retention_records);
    if let Err(error) = save_registry(app, tenant, &mut registry) {
        return error;
    }
    ok(json!({
        "tenant": tenant.id,
        "records_before": before,
        "records_after": before - removed,
        "removed": removed
    }))
}

fn tenant_quota(app: &App, id: &str) -> (u16, Value) {
    let Some(tenant) = app.config.tenants.iter().find(|tenant| tenant.id == id) else {
        return envelope(404, "unknown_tenant", "tenant is not configured");
    };
    let dir = app.config.data_dir.join("tenants").join(id);
    let used = if dir.join(lbm_registry::REGISTRY_FILE).exists() {
        Registry::load_from_dir(&dir)
            .map(|registry| registry.len())
            .unwrap_or(0)
    } else {
        0
    };
    ok(json!({
        "tenant": tenant.id,
        "role": tenant.role,
        "max_modules": tenant.max_modules,
        "modules_used": used,
        "max_module_bytes": tenant.max_module_bytes
    }))
}

fn effect_from_name(name: &str) -> Option<EffectSet> {
    match name {
        "PURE" | "NONE" => Some(EffectSet::PURE),
        "FS_READ" => Some(EffectSet::FS_READ),
        "FS_WRITE" => Some(EffectSet::FS_WRITE),
        "NET_CONNECT" => Some(EffectSet::NET_CONNECT),
        "NET_SEND" => Some(EffectSet::NET_SEND),
        "CLOCK_READ" => Some(EffectSet::CLOCK_READ),
        "RANDOM_READ" => Some(EffectSet::RANDOM_READ),
        "PROCESS_SPAWN" => Some(EffectSet::PROCESS_SPAWN),
        "CRYPTO_SIGN" => Some(EffectSet::CRYPTO_SIGN),
        "STATE_MUTATE" => Some(EffectSet::STATE_MUTATE),
        _ => None,
    }
}

fn policy_from_json(value: Option<&Value>) -> Result<VerifyPolicy, String> {
    let Some(value) = value else {
        return Ok(VerifyPolicy::default());
    };
    let mut policy = VerifyPolicy::default();
    if let Some(effects) = value.get("allowed_effects").and_then(Value::as_array) {
        let mut set = EffectSet::PURE;
        for effect in effects {
            let name = effect
                .as_str()
                .ok_or_else(|| "allowed_effects must contain strings".to_string())?;
            let parsed =
                effect_from_name(name).ok_or_else(|| format!("unknown effect name '{name}'"))?;
            set = set.union(parsed);
        }
        policy.allowed_effects = set;
    }
    if let Some(grants) = value.get("allowed_capabilities").and_then(Value::as_array) {
        for grant in grants {
            let field = |name: &str| -> Result<String, String> {
                grant
                    .get(name)
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .ok_or_else(|| format!("allowed_capabilities item needs '{name}'"))
            };
            let number = |name: &str| -> Result<u64, String> {
                grant
                    .get(name)
                    .and_then(Value::as_u64)
                    .ok_or_else(|| format!("allowed_capabilities item needs numeric '{name}'"))
            };
            policy.allowed_capabilities.push(CapabilityGrant {
                capability_id: field("capability_id")?,
                resource_id: field("resource_id")?,
                operation: field("operation")?,
                scope: field("scope")?,
                quota: number("quota")?,
                expiry: number("expiry")?,
                delegation_policy: number("delegation_policy")? as u8,
                revocation_id: field("revocation_id")?,
            });
        }
    }
    if let Some(limit) = value.get("max_fuel").and_then(Value::as_u64) {
        policy.max_fuel = limit;
    }
    if let Some(limit) = value.get("max_memory").and_then(Value::as_u64) {
        policy.max_memory = limit;
    }
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ServiceConfig {
        let digest = hex::encode(Sha256::digest(b"secret"));
        let file = ServiceConfigFile {
            tenants: vec![TenantConfig {
                id: "team-a".into(),
                token_sha256: digest,
                role: "write".into(),
                max_modules: 2,
                max_module_bytes: 1 << 20,
            }],
            ..Default::default()
        };
        ServiceConfig::from_file(&file).unwrap()
    }

    #[test]
    fn auth_and_roles_are_validated() {
        let config = config();
        assert!(config.authenticate("secret").is_some());
        assert!(config.authenticate("wrong").is_none());
        assert!(config.authenticate("secret").unwrap().1.can_write());
        assert!(!config.authenticate("secret").unwrap().1.is_admin());
    }

    #[test]
    fn policy_json_is_parsed() {
        let value = json!({
            "allowed_effects": ["PURE", "FS_READ"],
            "max_fuel": 42,
            "allowed_capabilities": [{
                "capability_id": "cap", "resource_id": "example.txt",
                "operation": "FILE_READ", "scope": "example-data",
                "quota": 1, "expiry": 0, "delegation_policy": 0,
                "revocation_id": "rev"
            }]
        });
        let policy = policy_from_json(Some(&value)).unwrap();
        assert_eq!(policy.max_fuel, 42);
        assert_eq!(policy.allowed_capabilities.len(), 1);
        assert!(policy.allowed_effects.contains(EffectSet::FS_READ));
    }
}
