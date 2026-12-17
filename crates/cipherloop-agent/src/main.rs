//! `cipherloop-agent`: machine-side CLI.

use std::{
    io::{Read, Write},
    path::PathBuf,
};

use anyhow::{Context, Result};
use cipherloop_agent::{
    AgeWrap, Agent, KeyOptions, disable_core_dumps, parse_root_pub, protect_keys,
    terminal_available, upload_update_with, write_private,
};
use cipherloop_core::manifest::UpdatePackage;
use clap::{Args, Parser, Subcommand};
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
        /// Do not validate the server's TLS certificate at all (for example a self-signed one).
        /// Traffic is still encrypted, but anyone on the network path can impersonate the
        /// server. Stored in the agent's state.
        #[arg(long)]
        insecure_skip_tls_verify: bool,
        #[command(flatten)]
        age: AgeArgs,
    },
    /// Manage how this machine's keys are protected at rest.
    Keys {
        #[command(subcommand)]
        cmd: KeysCmd,
    },
    /// Re-export the enrollment request.
    EnrollRequest {
        #[arg(long)]
        out: PathBuf,
    },
    /// Print this machine's id and key fingerprint.
    Fingerprint,
    /// Encrypt a file (or stdin with `-`) for a group and upload it under the given id.
    Put {
        #[arg(long)]
        group: String,
        /// Blob id, unique within the group: ASCII letters, digits, `. _ - /` (max 200).
        #[arg(long)]
        id: String,
        file: PathBuf,
    },
    /// Download and decrypt a blob.
    Get {
        #[arg(long)]
        group: String,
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
    /// Show this machine's groups (verified root-signed certificates only).
    Groups,
    /// Admin: upload a root-signed update package to a server.
    Upload {
        package: PathBuf,
        #[arg(long)]
        server: String,
        /// Do not validate the server's TLS certificate at all (for example a self-signed one).
        #[arg(long)]
        insecure_skip_tls_verify: bool,
    },
}

#[derive(Subcommand)]
enum KeysCmd {
    /// Encrypt keys.json to age recipients such as YubiKeys, replacing any previous age layer.
    /// The passphrase layer and the machine identity stay the same.
    Protect {
        #[command(flatten)]
        age: AgeArgs,
    },
}

/// age protection for keys.json (for example a YubiKey via age-plugin-yubikey).
#[derive(Args)]
struct AgeArgs {
    /// age identity file whose recipient protects the keys, such as the output of
    /// `age-plugin-yubikey --identity` (repeatable). YubiKey stubs are stored in keys.json;
    /// other identities are used only for this run.
    #[arg(long = "age-identity", value_name = "FILE")]
    identity_files: Vec<PathBuf>,
    /// Additional age recipient, such as a backup YubiKey (repeatable).
    #[arg(long = "age-recipient", value_name = "RECIPIENT")]
    recipients: Vec<String>,
}

impl AgeArgs {
    fn wrap(&self) -> AgeWrap {
        AgeWrap {
            identity_files: self.identity_files.clone(),
            recipients: self.recipients.clone(),
        }
    }
}

fn key_options() -> KeyOptions {
    let secret = |name| std::env::var(name).ok().map(Zeroizing::new);
    KeyOptions {
        passphrase: std::env::var("CIPHERLOOP_AGENT_PASSPHRASE")
            .ok()
            .map(|p| Zeroizing::new(p.into_bytes())),
        age_identity_files: std::env::var_os("CIPHERLOOP_AGENT_AGE_IDENTITY")
            .map(|v| std::env::split_paths(&v).collect())
            .unwrap_or_default(),
        pin: secret("CIPHERLOOP_AGENT_PIN"),
        interactive: terminal_available(),
        ..Default::default()
    }
}

fn warn_insecure(insecure_skip_tls_verify: bool) {
    if insecure_skip_tls_verify {
        eprintln!("warning: the server's TLS certificate is not verified");
    }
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
    if let Err(e) = disable_core_dumps() {
        eprintln!("warning: could not disable core dumps: {e}");
    }
    let cli = Cli::parse();
    let keys = key_options();
    if let Cmd::Upload {
        package,
        server,
        insecure_skip_tls_verify,
    } = &cli.cmd
    {
        let pkg: UpdatePackage = serde_json::from_slice(&std::fs::read(package)?)?;
        warn_insecure(*insecure_skip_tls_verify);
        let v = upload_update_with(server, *insecure_skip_tls_verify, &pkg).await?;
        println!("server applied manifest v{v}");
        return Ok(());
    }
    let home = home(&cli)?;
    if let Cmd::Init {
        id,
        server,
        root_pub,
        out,
        insecure_skip_tls_verify,
        age,
    } = &cli.cmd
    {
        let root_pk = parse_root_pub(&std::fs::read_to_string(root_pub)?)?;
        warn_insecure(*insecure_skip_tls_verify);
        let wrap = age.wrap();
        let agent = Agent::init(
            &home,
            id,
            server,
            root_pk,
            &keys,
            Some(&wrap),
            *insecure_skip_tls_verify,
        )?;
        let req = agent.identity().enroll_request();
        let out = out
            .clone()
            .unwrap_or_else(|| PathBuf::from(format!("enroll-{id}.req")));
        std::fs::write(&out, serde_json::to_vec_pretty(&req)?)?;
        println!("keys written to {}", home.display());
        if !wrap.is_empty() {
            println!("keys are encrypted with age; only ciphertext was written");
        }
        println!("enrollment request: {}", out.display());
        println!("fingerprint: {}", req.fingerprint());
        return Ok(());
    }
    if let Cmd::Keys {
        cmd: KeysCmd::Protect { age },
    } = &cli.cmd
    {
        let p = protect_keys(&home, &keys, &age.wrap())?;
        println!(
            "keys in {} are now encrypted with age{}",
            home.display(),
            if p.passphrase_kept {
                " (passphrase layer kept)"
            } else {
                ""
            }
        );
        if p.was_plaintext {
            eprintln!(
                "warning: the previous keys.json was plaintext and its old disk blocks may \
                 survive; for keys that never touched the disk, run `init` on a fresh home and \
                 re-enroll"
            );
        }
        return Ok(());
    }
    let agent = Agent::load(&home, &keys)?;
    match &cli.cmd {
        Cmd::Init { .. } | Cmd::Keys { .. } | Cmd::Upload { .. } => unreachable!(),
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
        Cmd::Put { group, id, file } => {
            let mut data = Zeroizing::new(Vec::new());
            if file.as_os_str() == "-" {
                std::io::stdin().read_to_end(&mut data)?;
            } else {
                *data = std::fs::read(file)?;
            }
            println!("{}", agent.put(group, id, &data).await?);
        }
        Cmd::Get {
            group,
            blob_id,
            out,
        } => {
            let opened = agent.get(group, blob_id).await?;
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
        Cmd::Groups => {
            for g in agent.groups().await? {
                println!(
                    "{}\tgversion={}\tmember_since={}\tgpk={}",
                    g.group_cert.group,
                    g.group_cert.gversion,
                    g.membership_cert.gversion_from,
                    cipherloop_core::encoding::b64_encode(&g.group_cert.gpk)
                );
            }
        }
    }
    Ok(())
}
