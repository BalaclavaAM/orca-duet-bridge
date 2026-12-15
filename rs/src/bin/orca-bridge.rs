//! Network-facing binary: serve | snapshot | index | token.
//! It contains no code that can approve or execute a proposal.

use std::time::Duration;

use clap::{Parser, Subcommand};
use orca_bridge::{config, history, server, state};

#[derive(Parser)]
#[command(name = "orca-bridge", version, about = "Puente entre Orca (local) y Claude Duet")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Servidor MCP (lo corre systemd)
    Serve,
    /// Conexión saliente al relay en la nube (lo corre systemd)
    Relay,
    /// Guarda la foto del estado actual
    Snapshot,
    /// Indexa transcripciones nuevas
    Index,
    /// Muestra el token del conector
    Token,
    /// Lee texto por stdin y lo imprime sin secretos
    Redact,
    /// Imprime las herramientas e instrucciones que el relay publica (relay/src/manifest.json)
    Manifest,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Cli::parse().cmd {
        Cmd::Serve => server::serve().await?,
        Cmd::Relay => orca_bridge::relay::run().await?,
        Cmd::Snapshot => {
            let d = state::write_snapshot().await?;
            println!("{}: {} workspaces", if d.live { "en-vivo" } else { "foto-previa" }, d.workspaces.len());
        }
        Cmd::Index => {
            let s = tokio::task::spawn_blocking(|| history::index(Duration::from_secs(120))).await??;
            println!("files={} messages={} complete={} skipped={}", s.files, s.messages, s.complete, s.skipped);
        }
        Cmd::Token => println!("{}", config::token()?),
        Cmd::Manifest => println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "instructions": server::instructions_for("{owner}"),
                "tools": server::tool_list(),
            }))?
        ),
        Cmd::Redact => {
            let text = std::io::read_to_string(std::io::stdin())?;
            print!("{}", orca_bridge::redact::clean(&text, None));
        }
    }
    Ok(())
}
