//! CLI for the P2-4 capability delegation protocol.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ed25519_dalek::SigningKey;
use lbm_delegation::campaign::{Report, run_campaign};
use lbm_delegation::{
    ACTION_SCHEMA, DelegationError, DelegationToken, GrantSpec, RevocationList, TokenSpec,
    verify_chain,
};
use lbm_scp::{TrustStore, TrustedKey};
use serde::Deserialize;

fn usage() {
    eprintln!(
        "Usage: lbm-delegation [--root DIR] <COMMAND> [OPTIONS]\n\n\
         Commands:\n\
           campaign [--out DIR] [--check] [--json]\n\
               Run the deterministic 22-case campaign; --check fails on drift from\n\
               tests/delegation/report.json; --out writes report.json into DIR\n\
           issue --request FILE --out FILE [--json]\n\
               Issue a root token, or a child token when the request names parent_token\n\
           verify --chain FILE[,FILE...] --trust FILE [--now N]\n\
                  [--revoke-token HEX]... [--revoke-grant ID]... [--json]\n\
               Verify a root-to-leaf chain of encoded tokens against a trust store\n\
           inspect FILE [--json]\n\
               Decode and print one token (no signature check)\n\n\
         Global options:\n\
           --root DIR    Resolve relative paths against DIR (default: current directory)\n\
           -h, --help    Show this help"
    );
}

fn resolve(root: &Path, value: &str) -> PathBuf {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        path
    } else {
        root.join(path)
    }
}

fn fail(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("lbm-delegation: {message}");
    ExitCode::FAILURE
}

#[derive(Deserialize)]
struct IssueRequest {
    signing_key_hex: String,
    #[serde(default)]
    delegator: String,
    delegatee: String,
    delegatee_key_hex: String,
    grant: GrantSpec,
    #[serde(default)]
    not_before: u64,
    #[serde(default)]
    not_after: u64,
    #[serde(default)]
    nonce_hex: String,
    #[serde(default)]
    parent_token: Option<String>,
}

#[derive(Deserialize)]
struct TrustFile {
    keys: Vec<TrustKeySpec>,
}

#[derive(Deserialize)]
struct TrustKeySpec {
    signer_id: String,
    public_key_hex: String,
    #[serde(default)]
    not_before: u64,
    #[serde(default)]
    not_after: u64,
    #[serde(default)]
    revoked: bool,
}

fn key_bytes<const N: usize>(hex_text: &str, what: &str) -> Result<[u8; N], DelegationError> {
    let decoded = hex::decode(hex_text.trim())
        .map_err(|error| DelegationError::Request(format!("{what} is not hex: {error}")))?;
    let len = decoded.len();
    let array: [u8; N] = decoded
        .try_into()
        .map_err(|_| DelegationError::Request(format!("{what} must be {N} bytes, got {len}")))?;
    Ok(array)
}

fn signing_key(hex_text: &str) -> Result<SigningKey, DelegationError> {
    Ok(SigningKey::from_bytes(&key_bytes::<32>(
        hex_text,
        "signing key",
    )?))
}

fn nonce(hex_text: &str) -> Result<[u8; 16], DelegationError> {
    let trimmed = hex_text.trim();
    if trimmed.is_empty() {
        return Ok([0u8; 16]);
    }
    key_bytes::<16>(trimmed, "nonce")
}

fn load_trust(path: &Path) -> Result<TrustStore, DelegationError> {
    let text = fs::read_to_string(path)
        .map_err(|error| DelegationError::Io(format!("{}: {error}", path.display())))?;
    let file: TrustFile =
        serde_json::from_str(&text).map_err(|e| DelegationError::Json(e.to_string()))?;
    let mut store = TrustStore::new();
    for spec in &file.keys {
        let key_bytes = key_bytes::<32>(&spec.public_key_hex, "public key")?;
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes)
            .map_err(|_| DelegationError::Request("invalid public key".into()))?;
        let mut trusted = TrustedKey::new(spec.signer_id.clone(), verifying)
            .with_window(spec.not_before, spec.not_after);
        trusted.revoked = spec.revoked;
        store
            .add_key(trusted)
            .map_err(|error| DelegationError::Request(error.to_string()))?;
    }
    Ok(store)
}

fn string_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next().ok_or_else(|| format!("{flag} needs a value"))
}

fn command_campaign(args: Vec<String>, root: &Path) -> ExitCode {
    let mut out_dir: Option<PathBuf> = None;
    let mut json = false;
    let mut check = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--check" => check = true,
            "--out" => match string_arg(&mut iter, "--out") {
                Ok(value) => out_dir = Some(resolve(root, &value)),
                Err(message) => return fail(message),
            },
            other => return fail(format!("unknown campaign option: {other}")),
        }
    }
    let report = run_campaign();
    if check {
        let path = root.join("tests/delegation/report.json");
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => return fail(format!("cannot read {}: {error}", path.display())),
        };
        let committed: Report = match serde_json::from_str(&text) {
            Ok(report) => report,
            Err(error) => return fail(format!("invalid committed report: {error}")),
        };
        if committed != report {
            return fail(format!(
                "committed report {} differs from a fresh run; regenerate with `--out tests/delegation`",
                path.display()
            ));
        }
    }
    if let Some(dir) = out_dir {
        if let Err(error) = fs::create_dir_all(&dir) {
            return fail(format!("cannot create {}: {error}", dir.display()));
        }
        let path = dir.join("report.json");
        let text = serde_json::to_string_pretty(&report).unwrap_or_default();
        if let Err(error) = fs::write(&path, text) {
            return fail(format!("cannot write {}: {error}", path.display()));
        }
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!(
            "delegation campaign: schema={} accepted={} rejected={} cases={}",
            report.schema,
            report.accepted,
            report.rejected,
            report.cases.len()
        );
        for case in &report.cases {
            println!(
                "  [{:>8}] {:<40} stage={:<6} code={}",
                case.outcome, case.case, case.stage, case.code
            );
        }
    }
    ExitCode::SUCCESS
}

fn command_issue(args: Vec<String>, root: &Path) -> ExitCode {
    let mut request_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut json = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--request" => match string_arg(&mut iter, "--request") {
                Ok(value) => request_path = Some(resolve(root, &value)),
                Err(message) => return fail(message),
            },
            "--out" => match string_arg(&mut iter, "--out") {
                Ok(value) => out_path = Some(resolve(root, &value)),
                Err(message) => return fail(message),
            },
            other => return fail(format!("unknown issue option: {other}")),
        }
    }
    let Some(request_path) = request_path else {
        return fail("issue needs --request FILE");
    };
    let Some(out_path) = out_path else {
        return fail("issue needs --out FILE");
    };
    let text = match fs::read_to_string(&request_path) {
        Ok(text) => text,
        Err(error) => return fail(format!("cannot read {}: {error}", request_path.display())),
    };
    let request: IssueRequest = match serde_json::from_str(&text) {
        Ok(request) => request,
        Err(error) => return fail(format!("invalid request JSON: {error}")),
    };
    let result = (|| -> Result<DelegationToken, DelegationError> {
        let signing = signing_key(&request.signing_key_hex)?;
        let spec = TokenSpec {
            delegatee: request.delegatee.clone(),
            delegatee_key: key_bytes::<32>(&request.delegatee_key_hex, "delegatee key")?,
            grant: request.grant.to_grant(),
            not_before: request.not_before,
            not_after: request.not_after,
            nonce: nonce(&request.nonce_hex)?,
        };
        match &request.parent_token {
            Some(parent) => {
                let parent_path = resolve(root, parent);
                let bytes = fs::read(&parent_path).map_err(|error| {
                    DelegationError::Io(format!("{}: {error}", parent_path.display()))
                })?;
                let parent_token = DelegationToken::decode(&bytes)?;
                parent_token.delegate(&signing, spec)
            }
            None => DelegationToken::issue_root(&signing, &request.delegator, spec),
        }
    })();
    let token = match result {
        Ok(token) => token,
        Err(error) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "schema": ACTION_SCHEMA,
                        "action": "issue",
                        "ok": false,
                        "error": {"code": error.code(), "message": error.to_string()},
                    })
                );
            }
            return fail(format!("issue rejected [{}]: {error}", error.code()));
        }
    };
    let bytes = match token.encode() {
        Ok(bytes) => bytes,
        Err(error) => return fail(format!("encode failed: {error}")),
    };
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(error) = fs::create_dir_all(parent) {
                return fail(format!("cannot create {}: {error}", parent.display()));
            }
        }
    }
    if let Err(error) = fs::write(&out_path, &bytes) {
        return fail(format!("cannot write {}: {error}", out_path.display()));
    }
    if json {
        println!(
            "{}",
            serde_json::json!({
                "schema": ACTION_SCHEMA,
                "action": "issue",
                "ok": true,
                "token_id": token.token_id().to_hex(),
                "depth": token.depth(),
                "parent": token.parent().to_hex(),
                "bytes": bytes.len(),
                "out": out_path.display().to_string(),
            })
        );
    } else {
        println!(
            "issued token {} depth={} out={}",
            token.token_id().to_hex(),
            token.depth(),
            out_path.display()
        );
    }
    ExitCode::SUCCESS
}

fn command_verify(args: Vec<String>, root: &Path) -> ExitCode {
    let mut chain_files: Vec<String> = Vec::new();
    let mut trust_path: Option<PathBuf> = None;
    let mut now: Option<u64> = None;
    let mut revoke_tokens: Vec<String> = Vec::new();
    let mut revoke_grants: Vec<String> = Vec::new();
    let mut json = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--chain" => match string_arg(&mut iter, "--chain") {
                Ok(value) => {
                    for part in value.split(',') {
                        if !part.trim().is_empty() {
                            chain_files.push(part.trim().to_string());
                        }
                    }
                }
                Err(message) => return fail(message),
            },
            "--trust" => match string_arg(&mut iter, "--trust") {
                Ok(value) => trust_path = Some(resolve(root, &value)),
                Err(message) => return fail(message),
            },
            "--now" => match string_arg(&mut iter, "--now") {
                Ok(value) => match value.parse::<u64>() {
                    Ok(parsed) => now = Some(parsed),
                    Err(_) => return fail("--now must be a non-negative integer"),
                },
                Err(message) => return fail(message),
            },
            "--revoke-token" => match string_arg(&mut iter, "--revoke-token") {
                Ok(value) => revoke_tokens.push(value),
                Err(message) => return fail(message),
            },
            "--revoke-grant" => match string_arg(&mut iter, "--revoke-grant") {
                Ok(value) => revoke_grants.push(value),
                Err(message) => return fail(message),
            },
            other => return fail(format!("unknown verify option: {other}")),
        }
    }
    if chain_files.is_empty() {
        return fail("verify needs --chain FILE[,FILE...]");
    }
    let Some(trust_path) = trust_path else {
        return fail("verify needs --trust FILE");
    };
    let trust = match load_trust(&trust_path) {
        Ok(trust) => trust,
        Err(error) => return fail(format!("trust store rejected: {error}")),
    };
    let result = (|| -> Result<lbm_delegation::VerifiedChain, DelegationError> {
        let mut tokens = Vec::with_capacity(chain_files.len());
        for file in &chain_files {
            let path = resolve(root, file);
            let bytes = fs::read(&path)
                .map_err(|error| DelegationError::Io(format!("{}: {error}", path.display())))?;
            tokens.push(DelegationToken::decode(&bytes)?);
        }
        let mut revocations = RevocationList::new();
        for token_hex in &revoke_tokens {
            revocations.revoke_token(lbm_core::Hash256::from_hex(token_hex.trim()).ok_or_else(
                || DelegationError::Request("revoked token id must be 64 hex characters".into()),
            )?);
        }
        for grant_id in &revoke_grants {
            revocations.revoke_grant(grant_id.clone());
        }
        verify_chain(&tokens, &trust, now, &revocations)
    })();
    match result {
        Ok(verified) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "schema": ACTION_SCHEMA,
                        "action": "verify",
                        "ok": true,
                        "decision": "accepted",
                        "depth": verified.depth(),
                        "root": verified.root(),
                        "subject": verified.subject(),
                        "chain_id": verified.chain_id().to_hex(),
                        "root_token_id": verified.root_token_id().to_hex(),
                        "effective_grant": GrantSpec::from_grant(verified.effective_grant()),
                    })
                );
            } else {
                println!(
                    "delegation chain accepted: depth={} root={} subject={} chain_id={}",
                    verified.depth(),
                    verified.root(),
                    verified.subject(),
                    verified.chain_id().to_hex()
                );
                println!(
                    "  effective grant: {} {} {} scope={} quota={} policy=0x{:02x} revocation={}",
                    verified.effective_grant().capability_id,
                    verified.effective_grant().operation,
                    verified.effective_grant().resource_id,
                    verified.effective_grant().scope,
                    verified.effective_grant().quota,
                    verified.effective_grant().delegation_policy,
                    verified.effective_grant().revocation_id
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "schema": ACTION_SCHEMA,
                        "action": "verify",
                        "ok": false,
                        "decision": "rejected",
                        "error": {"code": error.code(), "message": error.to_string()},
                    })
                );
            }
            fail(format!(
                "delegation chain rejected [{}]: {error}",
                error.code()
            ))
        }
    }
}

fn command_inspect(args: Vec<String>, root: &Path) -> ExitCode {
    let mut json = false;
    let mut file: Option<String> = None;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            other if other.starts_with('-') => {
                return fail(format!("unknown inspect option: {other}"));
            }
            other => file = Some(other.to_string()),
        }
    }
    let Some(file) = file else {
        return fail("inspect needs a token FILE");
    };
    let path = resolve(root, &file);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => return fail(format!("cannot read {}: {error}", path.display())),
    };
    let token = match DelegationToken::decode(&bytes) {
        Ok(token) => token,
        Err(error) => return fail(format!("token rejected [{}]: {error}", error.code())),
    };
    if json {
        println!(
            "{}",
            serde_json::json!({
                "schema": ACTION_SCHEMA,
                "action": "inspect",
                "ok": true,
                "token_id": token.token_id().to_hex(),
                "depth": token.depth(),
                "parent": token.parent().to_hex(),
                "delegator": token.delegator(),
                "delegator_key": hex::encode(token.delegator_key()),
                "delegatee": token.delegatee(),
                "delegatee_key": hex::encode(token.delegatee_key()),
                "grant": GrantSpec::from_grant(token.grant()),
                "not_before": token.not_before(),
                "not_after": token.not_after(),
                "nonce": hex::encode(token.nonce()),
                "signature": hex::encode(token.signature()),
                "signature_verified": false,
                "note": "inspect decodes only; use verify to check signatures",
            })
        );
    } else {
        println!("token {}", token.token_id().to_hex());
        println!("  depth: {}", token.depth());
        println!("  parent: {}", token.parent().to_hex());
        println!(
            "  delegator: {} key={}",
            token.delegator(),
            hex::encode(token.delegator_key())
        );
        println!(
            "  delegatee: {} key={}",
            token.delegatee(),
            hex::encode(token.delegatee_key())
        );
        println!(
            "  grant: {} {} {} scope={} quota={} expiry={} policy=0x{:02x} revocation={}",
            token.grant().capability_id,
            token.grant().operation,
            token.grant().resource_id,
            token.grant().scope,
            token.grant().quota,
            token.grant().expiry,
            token.grant().delegation_policy,
            token.grant().revocation_id
        );
        println!(
            "  window: not_before={} not_after={}",
            token.not_before(),
            token.not_after()
        );
        println!("  nonce: {}", hex::encode(token.nonce()));
        println!("  signature: unchecked (use verify)");
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let mut root = PathBuf::from(".");
    let mut rest: Vec<String> = Vec::new();
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "--root" {
            match iter.next() {
                Some(value) => root = PathBuf::from(value),
                None => return fail("--root needs a directory"),
            }
        } else {
            rest.push(arg);
        }
    }
    let Some(command) = rest.first().cloned() else {
        usage();
        return fail("missing command");
    };
    let args: Vec<String> = rest.into_iter().skip(1).collect();
    match command.as_str() {
        "-h" | "--help" | "help" => {
            usage();
            ExitCode::SUCCESS
        }
        "campaign" => command_campaign(args, &root),
        "issue" => command_issue(args, &root),
        "verify" => command_verify(args, &root),
        "inspect" => command_inspect(args, &root),
        other => {
            usage();
            fail(format!("unknown command: {other}"))
        }
    }
}
