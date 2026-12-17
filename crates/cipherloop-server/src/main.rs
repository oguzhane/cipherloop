//! `cipherloop-server`: run the HTTP server, or export blobs for disaster recovery.

use std::{net::SocketAddr, path::PathBuf};

use anyhow::{Context, Result, bail};
use axum_server::Handle;
use cipherloop_core::manifest::KfragReissue;
use cipherloop_server::{
    AppState, Config, Db, DbOptions, Tls, db_info, default_kfrag_path, default_nonce_path,
    export_blobs, export_leaves, import_kfrags, router, serve_tls,
};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "cipherloop-server",
    version,
    about = "cipherloop storage and re-encryption server"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Serve the HTTP API.
    Serve {
        #[arg(long, env = "CIPHERLOOP_BIND", default_value = "127.0.0.1:8443")]
        bind: SocketAddr,
        #[arg(long, env = "CIPHERLOOP_DB", default_value = "cipherloop.db")]
        db: PathBuf,
        /// File containing the hex root public key (`root.pub` from `cipherloop-root init`).
        #[arg(long, env = "CIPHERLOOP_ROOT_PUB")]
        root_pub: PathBuf,
        #[arg(long, default_value_t = 64)]
        max_payload_mib: usize,
        /// Local replay-protection database (never back it up). Default: <db stem>-nonces.db.
        #[arg(long, env = "CIPHERLOOP_NONCE_DB")]
        nonce_db: Option<PathBuf>,
        /// Local re-encryption key database (never back it up). Default: <db stem>-kfrags.db.
        #[arg(long, env = "CIPHERLOOP_KFRAG_DB")]
        kfrag_db: Option<PathBuf>,
        /// Litestream replicates the database: leave WAL checkpointing to Litestream.
        #[arg(long, env = "CIPHERLOOP_LITESTREAM")]
        litestream: bool,
        /// PEM certificate chain to serve HTTPS with (server certificate first).
        /// Reloaded with the key on SIGHUP.
        #[arg(long, env = "CIPHERLOOP_TLS_CERT", requires = "tls_key")]
        tls_cert: Option<PathBuf>,
        /// PEM private key for `--tls-cert`.
        #[arg(long, env = "CIPHERLOOP_TLS_KEY", requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        /// Serve plain HTTP without a certificate. Only behind a TLS-terminating proxy.
        #[arg(long, env = "CIPHERLOOP_ALLOW_PLAIN_HTTP", conflicts_with_all = ["tls_cert", "tls_key"])]
        allow_plain_http: bool,
    },
    /// Show the manifest version and counts (for example after a restore).
    Info {
        #[arg(long, env = "CIPHERLOOP_DB", default_value = "cipherloop.db")]
        db: PathBuf,
        /// Default: <db stem>-kfrags.db. Kfrag counts are shown if it exists.
        #[arg(long, env = "CIPHERLOOP_KFRAG_DB")]
        kfrag_db: Option<PathBuf>,
    },
    /// Import root-reissued kfrags (`cipherloop-root reissue-kfrags`) after the kfrag database
    /// was lost. Run on the server host with the server stopped.
    ImportKfrags {
        /// The reissue file written by the root.
        file: PathBuf,
        #[arg(long, env = "CIPHERLOOP_DB", default_value = "cipherloop.db")]
        db: PathBuf,
        /// Default: <db stem>-kfrags.db.
        #[arg(long, env = "CIPHERLOOP_KFRAG_DB")]
        kfrag_db: Option<PathBuf>,
        /// File containing the hex root public key.
        #[arg(long, env = "CIPHERLOOP_ROOT_PUB")]
        root_pub: PathBuf,
    },
    /// Export blobs (ciphertext only, no keys) for offline recovery by the root.
    Export {
        #[arg(long, env = "CIPHERLOOP_DB", default_value = "cipherloop.db")]
        db: PathBuf,
        #[arg(long)]
        group: Option<String>,
        /// Only blobs stored at or after this unix timestamp.
        #[arg(long, default_value_t = 0)]
        since: u64,
        #[arg(long, num_args = 1..)]
        ids: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Export pending member-signed leave requests for `cipherloop-root group apply-leaves`.
    Leaves {
        #[arg(long, env = "CIPHERLOOP_DB", default_value = "cipherloop.db")]
        db: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

pub fn read_root_pub(path: &PathBuf) -> Result<[u8; 32]> {
    let s = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let bytes = hex::decode(s.trim()).context("root public key must be hex")?;
    match <[u8; 32]>::try_from(bytes) {
        Ok(k) => Ok(k),
        Err(_) => bail!("root public key must be 32 bytes"),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    match Cli::parse().cmd {
        Cmd::Serve {
            bind,
            db,
            root_pub,
            max_payload_mib,
            nonce_db,
            kfrag_db,
            litestream,
            tls_cert,
            tls_key,
            allow_plain_http,
        } => {
            let tls = match (&tls_cert, &tls_key) {
                (Some(cert), Some(key)) => Some(Tls::load(cert, key).await?),
                _ if allow_plain_http => None,
                _ => bail!(
                    "no TLS certificate: pass --tls-cert and --tls-key, or --allow-plain-http \
                     when a TLS-terminating proxy is in front of this server"
                ),
            };
            let cfg = Config {
                root_pk: read_root_pub(&root_pub)?,
                max_payload: max_payload_mib * 1024 * 1024,
            };
            let nonce_db = nonce_db.unwrap_or_else(|| default_nonce_path(&db));
            let kfrag_db = kfrag_db.unwrap_or_else(|| default_kfrag_path(&db));
            let opts = DbOptions {
                nonce_db: Some(nonce_db.clone()),
                kfrag_db: Some(kfrag_db.clone()),
                litestream,
            };
            let state = AppState::new(Db::open_for_serving(&db, &opts)?, cfg);
            tracing::info!(
                db = %db.display(),
                kfrag_db = %kfrag_db.display(),
                nonce_db = %nonce_db.display(),
                litestream,
                "storage opened"
            );
            let listener = tokio::net::TcpListener::bind(bind).await?;
            match tls {
                Some(tls) => {
                    #[cfg(unix)]
                    tls.reload_on_sighup()?;
                    tracing::info!("listening on https://{bind}");
                    serve_tls(listener.into_std()?, router(state), &tls, Handle::new()).await?;
                }
                None => {
                    tracing::info!(
                        "listening on http://{bind} (plain HTTP: terminate TLS in front of this server)"
                    );
                    axum::serve(listener, router(state)).await?;
                }
            }
        }
        Cmd::Export {
            db,
            group,
            since,
            ids,
            out,
        } => {
            let export = export_blobs(&db, group.as_deref(), since, &ids)?;
            std::fs::write(&out, serde_json::to_vec(&export)?)?;
            println!(
                "exported {} blob(s) to {}",
                export.blobs.len(),
                out.display()
            );
        }
        Cmd::Info { db, kfrag_db } => {
            let kfrag_db = kfrag_db.unwrap_or_else(|| default_kfrag_path(&db));
            let i = db_info(&db, &kfrag_db)?;
            let version = i
                .manifest_version
                .map_or("none".to_owned(), |v| v.to_string());
            println!("manifest_version\t{version}");
            println!("groups\t{}", i.groups);
            println!("active_memberships\t{}", i.active_memberships);
            println!("blobs\t{}", i.blobs);
            match (i.kfrags, i.missing_kfrags) {
                (Some(k), Some(m)) => {
                    println!("kfrags\t{k}");
                    println!("missing_kfrags\t{m}");
                }
                _ => println!(
                    "kfrags\tunknown (no kfrag database at {})",
                    kfrag_db.display()
                ),
            }
        }
        Cmd::ImportKfrags {
            file,
            db,
            kfrag_db,
            root_pub,
        } => {
            let kfrag_db = kfrag_db.unwrap_or_else(|| default_kfrag_path(&db));
            let reissue: KfragReissue = serde_json::from_slice(
                &std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?,
            )
            .context("parsing the kfrag reissue")?;
            let r = import_kfrags(&db, &kfrag_db, &read_root_pub(&root_pub)?, &reissue)?;
            println!(
                "manifest version {}: stored {} kfrag(s), skipped {} (not active on this server)",
                r.version, r.stored, r.skipped
            );
        }
        Cmd::Leaves { db, out } => {
            let leaves = export_leaves(&db)?;
            std::fs::write(&out, serde_json::to_vec_pretty(&leaves)?)?;
            println!(
                "exported {} leave request(s) to {}",
                leaves.len(),
                out.display()
            );
        }
    }
    Ok(())
}
