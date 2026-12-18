//! Operator CLI for the LBM registry service.

#![forbid(unsafe_code)]

use lbm_registry_service::{ServiceConfig, ServiceConfigError};

fn usage() {
    println!("lbm-registry-server 0.1 - authenticated registry service");
    println!();
    println!("USAGE:");
    println!("  lbm-registry-server <config.json>    serve HTTP requests");
    println!("  lbm-registry-server help             print this help");
    println!();
    println!("Config: {{ listen, data_dir, retention_records?, tenants: [");
    println!("  {{ id, token_sha256, role: read|write|admin, max_modules?, max_module_bytes? }}");
    println!("] }}");
}

fn run() -> Result<(), ServiceConfigError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("help") || args.is_empty() {
        usage();
        return Ok(());
    }
    if args.len() != 1 {
        usage();
        return Err(ServiceConfigError::Invalid(
            "expected one config path".into(),
        ));
    }
    let config = ServiceConfig::load(&args[0])?;
    println!(
        "lbm-registry-server: listening on {}, data_dir={}, tenants={}",
        config.listen,
        config.data_dir.display(),
        config.tenants.len()
    );
    lbm_registry_service::serve(config)
        .map_err(|error| ServiceConfigError::Invalid(error.to_string()))
}

fn main() {
    if let Err(error) = run() {
        eprintln!("lbm-registry-server: {error}");
        std::process::exit(1);
    }
}
