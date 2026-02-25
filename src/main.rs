#![allow(dead_code)]

mod image;
mod result;
mod extractor;
mod checker;
mod analyzer;
mod cli;
mod mcp;

use clap::Parser;
use cli::Cli;

fn main() {
    // Handle EPIPE gracefully (e.g. when piping to `head`)
    #[cfg(unix)]
    {
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }

    let args: Vec<String> = std::env::args().collect();

    // Check for --mcp flag before clap parsing
    if args.iter().any(|a| a == "--mcp") {
        let rt = tokio::runtime::Runtime::new().expect("Failed to create tokio runtime");
        rt.block_on(async {
            if let Err(e) = mcp::run_mcp_server().await {
                eprintln!("MCP server error: {}", e);
                std::process::exit(1);
            }
        });
        return;
    }

    let cli = Cli::parse();
    cli.run();
}
