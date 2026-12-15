//! `cipherloop-agent`: machine-side CLI.

use std::{
    io::{Read, Write},
    path::PathBuf,
};

use anyhow::{Context, Result};
use cipherloop_agent::{Agent, parse_root_pub, upload_update, write_private};
use cipherloop_core::manifest::UpdatePackage;
use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "cipherloop-agent", version, about = "cipherloop machine agent")]
struct Cli {
    /// Directory holding this machine's keys and state (default: ~/.cipherloop).
    #[arg(long, env = "CIPHERLOOP_HOME")]
    home: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate this machine's keys and write an enrollment request for the root.
    Init {
        #[arg(long)]
        id: String,
        #[arg(long)]
        server: String,
        /// File with the hex root public key (`root.pub`).
        #[arg(long)]
        root_pub: PathBuf,
        /// Where to write the enrollment request.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Re-export the enrollment request.
    EnrollRequest {
        #[arg(long)]
        out: PathBuf,
    },
    /// Print this machine's id and key fingerprint.
    Fingerprint,
    /// Encrypt a file (or stdin with `-`) for a group and upload it.
    Put {
        #[arg(long)]
        group: String,
        file: PathBuf,
    },
    /// Download and decrypt a blob.
    Get {
        blob_id: String,
        /// Output file (default: stdout).
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// List blobs of a group visible to this machine.
    Ls {
        #[arg(long)]
        group: String,
        #[arg(long, default_value_t = 0)]
        after: u64,
        #[arg(long, default_value_t = 100)]
        limit: u64,
    },
    /// Leave a group (takes effect on the server immediately).
    Leave { group: String },
    /// Export pending leave requests for the root (`cipherloop-root group apply-leaves`).
    Leaves {
        #[arg(long)]
        out: PathBuf,
    },
    /// Show the verified current manifest.
    Manifest,
    /// Admin: upload a root-signed update package to a server.
    Upload {
        package: PathBuf,
        #[arg(long)]
        server: String,
    },
}

fn passphrase() -> Option<Zeroizing<String>> {
    std::env::var("CIPHERLOOP_AGENT_PASSPHRASE")
        .ok()
        .map(Zeroizing::new)
}

fn home(cli: &Cli) -> Result<PathBuf> {
    match &cli.home {
        Some(h) => Ok(h.clone()),
        None => Ok(
            PathBuf::from(std::env::var("HOME").context("HOME is not set")?).join(".cipherloop"),
        ),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let pass = passphrase();
    let pass = pass.as_ref().map(|p| p.as_bytes());
    if let Cmd::Upload { package, server } = &cli.cmd {
        let pkg: UpdatePackage = serde_json::from_slice(&std::fs::read(package)?)?;
        let v = upload_update(server, &pkg).await?;
        println!("server applied manifest v{v}");
        return Ok(());
    }
    let home = home(&cli)?;
    if let Cmd::Init {
        id,
        server,
        root_pub,
        out,
    } = &cli.cmd
    {
        let root_pk = parse_root_pub(&std::fs::read_to_string(root_pub)?)?;
        let agent = Agent::init(&home, id, server, root_pk, pass)?;
        let req = agent.identity().enroll_request();
        let out = out
            .clone()
            .unwrap_or_else(|| PathBuf::from(format!("enroll-{id}.req")));
        std::fs::write(&out, serde_json::to_vec_pretty(&req)?)?;
        println!("keys written to {}", home.display());
        println!("enrollment request: {}", out.display());
        println!("fingerprint: {}", req.fingerprint());
        return Ok(());
    }
    let agent = Agent::load(&home, pass)?;
    match &cli.cmd {
        Cmd::Init { .. } | Cmd::Upload { .. } => unreachable!(),
        Cmd::EnrollRequest { out } => {
            std::fs::write(
                out,
                serde_json::to_vec_pretty(&agent.identity().enroll_request())?,
            )?;
        }
        Cmd::Fingerprint => {
            println!(
                "{} {}",
                agent.id(),
                agent.identity().enroll_request().fingerprint()
            );
        }
        Cmd::Put { group, file } => {
            let mut data = Zeroizing::new(Vec::new());
            if file.as_os_str() == "-" {
                std::io::stdin().read_to_end(&mut data)?;
            } else {
                *data = std::fs::read(file)?;
            }
            println!("{}", agent.put(group, &data).await?);
        }
        Cmd::Get { blob_id, out } => {
            let opened = agent.get(blob_id).await?;
            match out {
                Some(p) => write_private(p, &opened.data)?,
                None => std::io::stdout().write_all(&opened.data)?,
            }
        }
        Cmd::Ls {
            group,
            after,
            limit,
        } => {
            for b in agent.list(group, *after, *limit).await? {
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    b.seq, b.blob_id, b.sender_id, b.stored_at, b.size
                );
            }
        }
        Cmd::Leave { group } => {
            agent.leave(group).await?;
            println!("left {group}");
        }
        Cmd::Leaves { out } => {
            let leaves = agent.leaves().await?;
            std::fs::write(out, serde_json::to_vec_pretty(&leaves)?)?;
            println!(
                "{} leave request(s) written to {}",
                leaves.len(),
                out.display()
            );
        }
        Cmd::Manifest => {
            let m = agent.manifest().await?;
            println!("version {}", m.version);
            for g in &m.groups {
                println!(
                    "  {} share_history={} members={:?}",
                    g.name, g.share_history, g.members
                );
            }
        }
    }
    Ok(())
}
