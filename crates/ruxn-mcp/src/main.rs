//! `ruxn-mcp` CLI entrypoint supporting stdio and Streamable HTTP transports.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use ruxn_backend::{BackendMode, build_backend};
use ruxn_mcp::http_access::{HttpKey, KEY_ENV};
use ruxn_mcp::mcp::{McpServer, run_http, run_stdio};
use serde_json::json;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Transport {
    Stdio,
    Http,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum BackendChoice {
    Auto,
    Local,
    Remote,
}

impl From<BackendChoice> for BackendMode {
    fn from(c: BackendChoice) -> Self {
        match c {
            BackendChoice::Auto => BackendMode::Auto,
            BackendChoice::Local => BackendMode::Local,
            BackendChoice::Remote => BackendMode::Remote,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "ruxn-mcp",
    version,
    about = "Open-core MCP server for Guesthouse VMs and Remoteman hosts"
)]
struct Cli {
    #[arg(long, value_enum, default_value_t = Transport::Stdio)]
    transport: Transport,
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: SocketAddr,
    /// File with the key the HTTP transport asks for, readable by its owner alone (mode 0600). The
    /// key can be in RUXN_MCP_HTTP_KEY instead.
    #[arg(long, value_name = "FILE")]
    http_key_file: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = BackendChoice::Auto)]
    backend: BackendChoice,
    #[arg(long, help = "Print detected providers/capabilities and exit")]
    check: bool,
    #[arg(long, help = "Print MCP client configuration JSON and exit")]
    print_mcp_config: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();

    if cli.print_mcp_config {
        let exe = std::env::current_exe()
            .ok()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "ruxn-mcp".into());
        let cfg = json!({
            "mcpServers": {
                "ruxn": {
                    "command": exe,
                    "args": ["--transport", "stdio"]
                }
            }
        });
        println!("{}", serde_json::to_string_pretty(&cfg)?);
        return Ok(());
    }

    let backend = build_backend(cli.backend.into())?;

    if cli.check {
        let summary = backend.status_summary().await;
        println!("{}", summary.one_line_summary());
        return Ok(());
    }

    let server = McpServer::new(backend);
    match cli.transport {
        Transport::Stdio => run_stdio(server).await,
        Transport::Http => {
            let key = HttpKey::find(std::env::var(KEY_ENV).ok(), cli.http_key_file.as_deref())?;
            run_http(server, cli.listen, key).await
        }
    }
}
