use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use mmcp::cli::{Cli, run_cli};

#[tokio::main]
async fn main() -> Result<()> {
    // Log to stderr so stdio MCP transport on stdout is never polluted.
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    run_cli(cli).await
}
