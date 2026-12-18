#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Binary entry point for the LBM MCP stdio server.

use lbm_mcp::{ProcessRunner, serve};

fn main() {
    let runner = ProcessRunner::discover();
    if let Err(error) = serve(&runner) {
        eprintln!("lbm-mcp: {error}");
        std::process::exit(1);
    }
}
