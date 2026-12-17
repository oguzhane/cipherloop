//! `cipherloop-root`: the offline root authority CLI. Run it only on the air-gapped host.

use std::{
    fs,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use cipherloop_core::{
    blob::{Blob, BlobExport},
    enroll::{EnrollRequest, key_fingerprint},
    leave::LeaveRequest,
    manifest::MachineStatus,
    sealed::KdfParams,
};
use cipherloop_root::{BlobFilter, RootState, read_blobs_from_db, recovered_path, write_private};
use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "cipherloop-root",
    version,
    about = "Offline root authority for cipherloop"
)]
struct Cli {
    /// Encrypted root state file.
    #[arg(long, env = "CIPHERLOOP_ROOT_STATE", default_value = "root.clr")]
    state: PathBuf,
    /// Read the passphrase from this file instead of prompting.
    #[arg(long, env = "CIPHERLOOP_ROOT_PASSPHRASE_FILE")]
    passphrase_file: Option<PathBuf>,
    /// Use a cheap key-derivation function. Only for tests and demos.
    #[arg(long, hide = true)]
    insecure_fast_kdf: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new root state and write the root public key.
    Init {
        #[arg(long, default_value = "root.pub")]
        root_pub_out: PathBuf,
    },
    /// Show machines, groups and the current manifest version.
    Show,
    /// Enroll or revoke machines.
    #[command(subcommand)]
    Machine(MachineCmd),
    /// Manage groups and memberships.
    #[command(subcommand)]
    Group(GroupCmd),
    /// Sign the next manifest and write the update package for the server.
    Export {
        #[arg(long)]
        out: PathBuf,
    },
    /// Fresh kfrags for all current members (after the server lost its local kfrag database).
    ReissueKfrags {
        #[arg(long)]
        out: PathBuf,
    },
    /// Disaster recovery: decrypt blobs from a server export or a copy of the server database.
    Recover {
        #[arg(long = "in", conflicts_with = "db", required_unless_present = "db")]
        input: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long, num_args = 1..)]
        ids: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum MachineCmd {
    /// Enroll a machine from its enrollment request file.
    Enroll {
        request: PathBuf,
        /// Skip the interactive fingerprint confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Permanently revoke a machine (removes it from all groups).
    Revoke { id: String },
}

#[derive(Subcommand)]
enum GroupCmd {
    /// Create a group with a fresh group key pair.
    Create {
        name: String,
        /// Let members added later read blobs stored before they joined.
        #[arg(long)]
        share_history: bool,
    },
    /// Add machines to a group.
    Add {
        name: String,
        #[arg(required = true)]
        ids: Vec<String>,
    },
    /// Remove machines from a group.
    Remove {
        name: String,
        #[arg(required = true)]
        ids: Vec<String>,
    },
    /// Turn history sharing for newcomers on or off.
    SetHistory {
        name: String,
        #[arg(value_parser = ["on", "off"])]
        value: String,
    },
    /// Apply member-signed leave requests exported with `cipherloop-server leaves`.
    ApplyLeaves { file: PathBuf },
}

fn passphrase(cli: &Cli, confirm: bool) -> Result<Zeroizing<String>> {
    if let Some(p) = &cli.passphrase_file {
        let s = fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
        return Ok(Zeroizing::new(s.trim_end_matches(['\r', '\n']).to_owned()));
    }
    let p = Zeroizing::new(rpassword::prompt_password("Root passphrase: ")?);
    if confirm {
        let again = Zeroizing::new(rpassword::prompt_password("Repeat passphrase: ")?);
        ensure!(*p == *again, "passphrases do not match");
        ensure!(p.len() >= 12, "use a passphrase of at least 12 characters");
    }
    Ok(p)
}

fn kdf(cli: &Cli) -> KdfParams {
    if cli.insecure_fast_kdf {
        KdfParams::TEST
    } else {
        KdfParams::STRONG
    }
}

fn confirm(prompt: &str) -> Result<bool> {
    print!("{prompt} [y/N] ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Cmd::Init { root_pub_out } = &cli.cmd {
        ensure!(
            !cli.state.exists(),
            "{} already exists",
            cli.state.display()
        );
        let pass = passphrase(&cli, true)?;
        let st = RootState::init();
        st.save(&cli.state, pass.as_bytes(), kdf(&cli))?;
        fs::write(
            root_pub_out,
            format!("{}\n", hex::encode(st.root_public_key())),
        )?;
        println!("root state: {}", cli.state.display());
        println!("root public key: {}", hex::encode(st.root_public_key()));
        println!("next: run `export` to create the genesis manifest (v1)");
        return Ok(());
    }

    let pass = passphrase(&cli, false)?;
    let mut st = RootState::load(&cli.state, pass.as_bytes())?;
    let mut dirty = true;
    match &cli.cmd {
        Cmd::Init { .. } => unreachable!(),
        Cmd::Show => {
            dirty = false;
            show(&st)?;
        }
        Cmd::Machine(MachineCmd::Enroll { request, yes }) => {
            let req: EnrollRequest = serde_json::from_slice(&fs::read(request)?)?;
            req.verify()?;
            println!("machine id:  {}", req.id);
            println!("fingerprint: {}", req.fingerprint());
            if !yes && !confirm("Does this fingerprint match the one shown on the machine?")? {
                bail!("enrollment aborted");
            }
            st.enroll(&req)?;
            println!("enrolled {}", req.id);
        }
        Cmd::Machine(MachineCmd::Revoke { id }) => {
            st.revoke(id)?;
            println!("revoked {id} (removed from all groups)");
        }
        Cmd::Group(g) => match g {
            GroupCmd::Create {
                name,
                share_history,
            } => st.group_create(name, *share_history)?,
            GroupCmd::Add { name, ids } => st.group_add(name, ids)?,
            GroupCmd::Remove { name, ids } => st.group_remove(name, ids)?,
            GroupCmd::SetHistory { name, value } => st.group_set_history(name, value == "on")?,
            GroupCmd::ApplyLeaves { file } => {
                let reqs: Vec<LeaveRequest> = serde_json::from_slice(&fs::read(file)?)?;
                for o in st.apply_leaves(&reqs) {
                    println!("{} {} {}", o.group, o.machine_id, o.status);
                }
            }
        },
        Cmd::Export { out } => {
            let pkg = st.export()?;
            write_private(out, &serde_json::to_vec_pretty(&pkg)?)?;
            println!(
                "manifest v{} with {} new kfrag(s) written to {}",
                pkg.manifest.version,
                pkg.kfrags.len(),
                out.display()
            );
        }
        Cmd::ReissueKfrags { out } => {
            dirty = false;
            let pkg = st.reissue_kfrags()?;
            write_private(out, &serde_json::to_vec_pretty(&pkg)?)?;
            println!(
                "{} kfrag(s) for manifest v{} written to {}",
                pkg.kfrags.len(),
                pkg.manifest_version,
                out.display()
            );
        }
        Cmd::Recover {
            input,
            db,
            group,
            ids,
            out,
        } => {
            dirty = false;
            let filter = BlobFilter {
                group: group.clone(),
                ids: ids.clone(),
            };
            let blobs = match (input, db) {
                (Some(p), _) => {
                    let e: BlobExport = serde_json::from_slice(&fs::read(p)?)?;
                    e.blobs.into_iter().filter(|b| filter.matches(b)).collect()
                }
                (None, Some(p)) => read_blobs_from_db(p, &filter)?,
                (None, None) => bail!("--in or --db is required"),
            };
            recover(&st, &blobs, out)?;
        }
    }
    if dirty {
        st.save(&cli.state, pass.as_bytes(), kdf(&cli))?;
        if st.has_pending_changes()? {
            println!("pending changes: run `export` to publish them");
        }
    }
    Ok(())
}

fn show(st: &RootState) -> Result<()> {
    println!("root public key: {}", hex::encode(st.root_public_key()));
    println!("manifest version: {}", st.version());
    println!("machines:");
    for m in st.machines.values() {
        let status = if m.status == MachineStatus::Active {
            "active"
        } else {
            "revoked"
        };
        println!(
            "  {:<24} {:<8} {}",
            m.id,
            status,
            key_fingerprint(&m.ed25519_pk, &m.umbral_pk)
        );
    }
    println!("groups:");
    for (name, g) in &st.groups {
        let members: Vec<_> = g.members.iter().map(String::as_str).collect();
        println!(
            "  {:<24} share_history={:<5} members=[{}]",
            name,
            g.share_history,
            members.join(", ")
        );
    }
    if st.has_pending_changes()? {
        println!("pending changes: yes");
    }
    Ok(())
}

fn recover(st: &RootState, blobs: &[Blob], out: &Path) -> Result<()> {
    fs::create_dir_all(out)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(out, fs::Permissions::from_mode(0o700))?;
    }
    let results = st.recover(blobs);
    let mut ok = 0;
    for r in &results {
        if let Some(pt) = &r.plaintext {
            let path = recovered_path(out, &r.group, &r.blob_id)?;
            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir)?;
            }
            write_private(&path, pt)?;
            ok += 1;
        }
    }
    write_private(
        &out.join("report.json"),
        &serde_json::to_vec_pretty(&results)?,
    )?;
    println!(
        "recovered {ok}/{} blob(s) into {}",
        results.len(),
        out.display()
    );
    if ok != results.len() {
        println!("see report.json for failures");
    }
    Ok(())
}
