//! Operator CLI for the brokered capability host.

#![forbid(unsafe_code)]

use std::path::Path;

use lbm_capability_broker::{BrokerConfigError, BrokerPolicy};

fn usage() {
    println!("lbm-broker 0.1 - brokered capability host tools");
    println!();
    println!("USAGE:");
    println!("  lbm-broker check <config.json>          validate a configuration");
    println!("  lbm-broker audit <config.json> [N]      print the last N audit entries");
    println!("  lbm-broker help");
}

fn run() -> Result<(), BrokerConfigError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("help") | None => {
            usage();
            Ok(())
        }
        Some("check") if args.len() == 2 => {
            let policy = BrokerPolicy::load(&args[1])?;
            println!("root           : {}", policy.root.display());
            println!("write rules    : {}", policy.allow_write.len());
            println!("network rules  : {}", policy.network_allowlist.len());
            println!("signer         : {}", policy.signer_id);
            println!(
                "signing key    : {}",
                if policy.signing_key.is_some() {
                    "configured"
                } else {
                    "none"
                }
            );
            println!("logical clock  : {:?}", policy.logical_now);
            println!("audit path     : {:?}", policy.audit_path);
            Ok(())
        }
        Some("audit") if args.len() >= 2 => {
            let policy = BrokerPolicy::load(&args[1])?;
            let limit: usize = args
                .get(2)
                .and_then(|value| value.parse().ok())
                .unwrap_or(20);
            let Some(path) = policy.audit_path else {
                println!("no audit_path configured");
                return Ok(());
            };
            if !Path::new(&path).exists() {
                println!("audit log does not exist yet: {}", path.display());
                return Ok(());
            }
            let content = std::fs::read_to_string(&path)
                .map_err(|error| BrokerConfigError::Audit(error.to_string()))?;
            let lines: Vec<&str> = content.lines().filter(|line| !line.is_empty()).collect();
            for line in lines.iter().skip(lines.len().saturating_sub(limit)) {
                println!("{line}");
            }
            Ok(())
        }
        _ => {
            usage();
            Err(BrokerConfigError::Invalid("invalid arguments".into()))
        }
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("lbm-broker: {error}");
        std::process::exit(1);
    }
}
