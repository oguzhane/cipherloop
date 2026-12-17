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
    manifest::{MachineStatus, UpdatePackage},
    sealed::KdfParams,
};
use cipherloop_root::{
    BlobFilter, MIN_DICE_ROLLS, MIN_TEXT_CHARS, MasterSeed, RootState, generate_master_seed,
    parse_dice_entropy, parse_master_seed, parse_text_entropy, read_blobs_from_db,
    read_manifests_from_db, recovered_path, write_private,
};
use clap::{Parser, Subcommand, ValueEnum};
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
        /// Write the new master root seed to this file instead of printing it.
        #[arg(long, conflicts_with = "master_seed_file")]
        master_seed_out: Option<PathBuf>,
        /// Use an existing master root seed (from `master-seed generate`) instead of a new one.
        #[arg(long, conflicts_with = "extra_entropy")]
        master_seed_file: Option<PathBuf>,
        /// Mix your own randomness, read from stdin, into the new seed.
        #[arg(long, value_enum)]
        extra_entropy: Option<Entropy>,
    },
    /// Rebuild a lost root state from the master root seed and the signed manifests.
    Restore {
        /// A copy of the server database: every manifest in it is verified as a chain.
        #[arg(long, conflicts_with = "package", required_unless_present = "package")]
        db: Option<PathBuf>,
        /// An update package written by `export` (use the newest one).
        #[arg(long)]
        package: Option<PathBuf>,
        /// Read the master root seed from this file instead of prompting.
        #[arg(long)]
        master_seed_file: Option<PathBuf>,
        /// Also check the derived root public key against this pinned file.
        #[arg(long)]
        root_pub: Option<PathBuf>,
    },
    /// Show or check the master root seed.
    #[command(subcommand)]
    MasterSeed(SeedCmd),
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
enum SeedCmd {
    /// Generate a new master root seed without creating a root state.
    Generate {
        /// Write the seed to this file instead of printing it.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Where to write the root public key that this seed produces.
        #[arg(long, default_value = "root.pub")]
        root_pub_out: PathBuf,
        /// Mix your own randomness, read from stdin, into the seed.
        #[arg(long, value_enum)]
        extra_entropy: Option<Entropy>,
    },
    /// Print the master root seed, to make another backup copy.
    Show,
    /// Check that a backup copy of the master root seed is correct.
    Check {
        /// Read the copy from this file instead of prompting.
        #[arg(long)]
        master_seed_file: Option<PathBuf>,
        /// Check against this root public key instead of the root state (no passphrase needed).
        #[arg(long)]
        root_pub: Option<PathBuf>,
    },
}

/// Extra entropy mixed into the OS randomness when generating a master root seed.
#[derive(Clone, Copy, ValueEnum)]
enum Entropy {
    /// At least 100 rolls of a six-sided die (1-6), separated by spaces or commas.
    Dice,
    /// At least 100 characters of random keyboard typing.
    Text,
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

fn read_master_seed(file: Option<&Path>) -> Result<MasterSeed> {
    let text = Zeroizing::new(match file {
        Some(p) => fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
        None => rpassword::prompt_password("Master root seed: ")?,
    });
    parse_master_seed(&text)
}

/// Reads extra entropy from stdin until an empty line or end of input.
fn read_extra_entropy(kind: Entropy) -> Result<Zeroizing<Vec<u8>>> {
    match kind {
        Entropy::Dice => eprintln!(
            "Roll a six-sided die and enter at least {MIN_DICE_ROLLS} results (1-6). \
             Finish with an empty line:"
        ),
        Entropy::Text => eprintln!(
            "Type at least {MIN_TEXT_CHARS} random characters. Finish with an empty line:"
        ),
    }
    let mut input = Zeroizing::new(String::new());
    let stdin = io::stdin();
    let mut stdin = stdin.lock();
    loop {
        let mut line = Zeroizing::new(String::new());
        if stdin.read_line(&mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        input.push_str(&line);
    }
    match kind {
        Entropy::Dice => {
            let rolls = parse_dice_entropy(&input)?;
            eprintln!(
                "mixed {} dice rolls (about {:.0} bits) into the OS randomness",
                rolls.len(),
                rolls.len() as f64 * 6f64.log2()
            );
            Ok(rolls)
        }
        Entropy::Text => {
            let text = parse_text_entropy(&input)?;
            eprintln!(
                "mixed your typing into the OS randomness (a supplement: its strength can't be \
                 measured)"
            );
            Ok(text)
        }
    }
}

fn new_master_seed(extra: Option<Entropy>) -> Result<MasterSeed> {
    let user = extra.map(read_extra_entropy).transpose()?;
    Ok(generate_master_seed(user.as_deref().map(Vec::as_slice)))
}

fn read_root_pub(path: &Path) -> Result<String> {
    Ok(fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?
        .trim()
        .to_owned())
}

const SEED_WARNING: &str = "This master root seed is the only backup of every root key, including \
the keys of groups created later. Keep at least two offline copies (paper or a safe). Anyone who \
has it can read every blob and act as the root.";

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
    if let Cmd::MasterSeed(SeedCmd::Generate {
        out,
        root_pub_out,
        extra_entropy,
    }) = &cli.cmd
    {
        for p in out.iter().chain([root_pub_out]) {
            ensure!(!p.exists(), "{} already exists", p.display());
        }
        let seed = new_master_seed(*extra_entropy)?;
        let st = RootState::from_master_seed(&seed);
        let root_pk = hex::encode(st.root_public_key());
        fs::write(root_pub_out, format!("{root_pk}\n"))?;
        match out {
            Some(p) => {
                write_private(p, format!("{}\n", *st.master_seed_text()).as_bytes())?;
                println!("master root seed written to {}", p.display());
            }
            None => println!("master root seed: {}", *st.master_seed_text()),
        }
        println!(
            "root public key: {root_pk} (written to {})",
            root_pub_out.display()
        );
        println!("{SEED_WARNING}\n");
        println!(
            "next: `master-seed check --root-pub` a written copy, then `init --master-seed-file`"
        );
        return Ok(());
    }
    if let Cmd::MasterSeed(SeedCmd::Check {
        master_seed_file,
        root_pub: Some(root_pub),
    }) = &cli.cmd
    {
        let seed = read_master_seed(master_seed_file.as_deref())?;
        let root_pk = hex::encode(RootState::from_master_seed(&seed).root_public_key());
        ensure!(
            root_pk == read_root_pub(root_pub)?,
            "this seed does NOT produce the root public key in {}",
            root_pub.display()
        );
        println!("ok: the copy produces root public key {root_pk}");
        return Ok(());
    }
    if let Cmd::Init {
        root_pub_out,
        master_seed_out,
        master_seed_file,
        extra_entropy,
    } = &cli.cmd
    {
        ensure!(
            !cli.state.exists(),
            "{} already exists",
            cli.state.display()
        );
        let seed = match master_seed_file {
            Some(p) => read_master_seed(Some(p))?,
            None => new_master_seed(*extra_entropy)?,
        };
        let pass = passphrase(&cli, true)?;
        let st = RootState::from_master_seed(&seed);
        st.save(&cli.state, pass.as_bytes(), kdf(&cli))?;
        fs::write(
            root_pub_out,
            format!("{}\n", hex::encode(st.root_public_key())),
        )?;
        println!("root state: {}", cli.state.display());
        println!("root public key: {}", hex::encode(st.root_public_key()));
        match (master_seed_file, master_seed_out) {
            (Some(p), _) => println!("master root seed: from {}", p.display()),
            (None, Some(p)) => {
                write_private(p, format!("{}\n", *st.master_seed_text()).as_bytes())?;
                println!("master root seed written to {}", p.display());
                println!("{SEED_WARNING}\n");
            }
            (None, None) => {
                println!("\nmaster root seed: {}", *st.master_seed_text());
                println!("{SEED_WARNING}\n");
            }
        }
        println!("next: run `export` to create the genesis manifest (v1)");
        return Ok(());
    }
    if let Cmd::Restore {
        db,
        package,
        master_seed_file,
        root_pub,
    } = &cli.cmd
    {
        ensure!(
            !cli.state.exists(),
            "{} already exists; restore only writes a new state file",
            cli.state.display()
        );
        let manifests = match (db, package) {
            (Some(p), _) => read_manifests_from_db(p)?,
            (None, Some(p)) => {
                let pkg: UpdatePackage = serde_json::from_slice(
                    &fs::read(p).with_context(|| format!("reading {}", p.display()))?,
                )?;
                vec![pkg.manifest]
            }
            (None, None) => bail!("--db or --package is required"),
        };
        let seed = read_master_seed(master_seed_file.as_deref())?;
        let st = RootState::restore(&seed, &manifests)?;
        if let Some(p) = root_pub {
            ensure!(
                read_root_pub(p)? == hex::encode(st.root_public_key()),
                "the master root seed does not produce the root public key in {}",
                p.display()
            );
        }
        let pass = passphrase(&cli, true)?;
        st.save(&cli.state, pass.as_bytes(), kdf(&cli))?;
        println!(
            "restored {} from manifest v{} ({} machine(s), {} group(s))",
            cli.state.display(),
            st.version(),
            st.machines.len(),
            st.groups.len()
        );
        println!("root public key: {}", hex::encode(st.root_public_key()));
        println!(
            "changes made after v{} that were never exported are lost; re-apply pending leave \
             requests with a fresh `cipherloop-server leaves` export",
            st.version()
        );
        return Ok(());
    }

    let pass = passphrase(&cli, false)?;
    let mut st = RootState::load(&cli.state, pass.as_bytes())?;
    let mut dirty = true;
    match &cli.cmd {
        Cmd::Init { .. } | Cmd::Restore { .. } => unreachable!(),
        Cmd::MasterSeed(SeedCmd::Show) => {
            dirty = false;
            println!("master root seed: {}", *st.master_seed_text());
            println!("{SEED_WARNING}");
        }
        Cmd::MasterSeed(SeedCmd::Generate { .. }) => unreachable!(),
        Cmd::MasterSeed(SeedCmd::Check {
            master_seed_file, ..
        }) => {
            dirty = false;
            let seed = read_master_seed(master_seed_file.as_deref())?;
            ensure!(
                st.has_master_seed(&seed),
                "this is NOT the master root seed of {}",
                cli.state.display()
            );
            println!("ok: the copy matches the master root seed");
        }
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
