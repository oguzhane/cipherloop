//! SQLite storage. The server stores only public material: manifests, kfrags and ciphertexts.
//!
//! Three files:
//! - the main database (`server.db`): blobs and all non-secret state; safe to back up;
//! - the kfrag database (`<stem>-kfrags.db`): re-encryption keys; local only, never backed up;
//! - the nonce database (`<stem>-nonces.db`): replay protection; local only, never backed up.
//!
//! SQLite cannot commit atomically across WAL databases, so kfrag writes are ordered to fail
//! safe: on removal or leave the kfrag is deleted before the membership changes; on a new
//! membership the membership is committed before the kfrag is stored. A crash in between can
//! only leave an active member without a kfrag (no access), never a removed member with one.
//!
//! A serving instance holds an exclusive lock on `<stem>.lock`, so offline writers such as
//! `import-kfrags` can't interleave with membership changes.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions, TryLockError},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use cipherloop_core::{
    blob::{Blob, BlobMeta},
    cert::MyGroup,
    leave::LeaveRequest,
    manifest::{KfragEntry, MachineEntry, MachineStatus, Manifest, UpdatePackage},
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS manifests (
    version    INTEGER PRIMARY KEY,
    hash       BLOB NOT NULL,
    body       TEXT NOT NULL,
    applied_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS machines (
    id         TEXT PRIMARY KEY,
    ed25519_pk BLOB NOT NULL,
    umbral_pk  BLOB NOT NULL,
    status     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS groups (
    name          TEXT PRIMARY KEY,
    gpk           BLOB NOT NULL,
    share_history INTEGER NOT NULL
);
-- state: active | left | removed. access_from_seq: first blob seq visible without history.
CREATE TABLE IF NOT EXISTS memberships (
    grp             TEXT NOT NULL,
    machine         TEXT NOT NULL,
    state           TEXT NOT NULL,
    access_from_seq INTEGER NOT NULL,
    PRIMARY KEY (grp, machine)
);
CREATE TABLE IF NOT EXISTS blobs (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    blob_id        TEXT NOT NULL,
    grp            TEXT NOT NULL,
    sender_id      TEXT NOT NULL,
    stored_at      INTEGER NOT NULL,
    capsule        BLOB NOT NULL,
    enc_dek        BLOB NOT NULL,
    nonce          BLOB NOT NULL,
    payload        BLOB NOT NULL,
    payload_sha256 BLOB NOT NULL,
    sender_sig     BLOB NOT NULL,
    sender_cert    TEXT NOT NULL,
    UNIQUE (grp, blob_id)
);
CREATE INDEX IF NOT EXISTS blobs_by_group ON blobs (grp, seq);
-- Root-signed certificates handed to members (latest per group; one per membership).
CREATE TABLE IF NOT EXISTS group_certs (
    grp      TEXT PRIMARY KEY,
    gversion INTEGER NOT NULL,
    body     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS membership_certs (
    grp     TEXT NOT NULL,
    machine TEXT NOT NULL,
    body    TEXT NOT NULL,
    PRIMARY KEY (grp, machine)
);
CREATE TABLE IF NOT EXISTS leaves (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    grp        TEXT NOT NULL,
    machine    TEXT NOT NULL,
    request    TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
";

/// Re-encryption keys live in their own, local-only database so that backups of the main
/// database never contain them (a removed member's kfrag in a backup would decrypt the group).
const KFRAG_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS kfrags (
    grp     TEXT NOT NULL,
    machine TEXT NOT NULL,
    kfrag   BLOB NOT NULL,
    PRIMARY KEY (grp, machine)
);
";

/// Replay-protection state lives in its own, local-only database: it is ephemeral, written on
/// every request, and must not be part of backups (see docs/backup.md).
const NONCE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS nonces (
    machine TEXT NOT NULL,
    nonce   TEXT NOT NULL,
    ts      INTEGER NOT NULL,
    PRIMARY KEY (machine, nonce)
);
";

/// How long a write waits for a lock (for example Litestream's checkpoint) before failing.
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Storage options for a serving instance.
#[derive(Clone, Debug, Default)]
pub struct DbOptions {
    /// Path of the local nonce database. Defaults to [`default_nonce_path`].
    pub nonce_db: Option<PathBuf>,
    /// Path of the local kfrag database. Defaults to [`default_kfrag_path`].
    pub kfrag_db: Option<PathBuf>,
    /// Litestream owns WAL checkpointing of the main database: the server never checkpoints it.
    pub litestream: bool,
}

fn sibling(db: &Path, suffix: &str) -> PathBuf {
    let stem = db
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("cipherloop");
    db.with_file_name(format!("{stem}-{suffix}.db"))
}

/// `<dir>/<stem>-nonces.db` next to the main database.
pub fn default_nonce_path(db: &Path) -> PathBuf {
    sibling(db, "nonces")
}

/// `<dir>/<stem>-kfrags.db` next to the main database.
pub fn default_kfrag_path(db: &Path) -> PathBuf {
    sibling(db, "kfrags")
}

/// `<dir>/<stem>.lock` next to the main database: held exclusively while serving or importing.
pub fn lock_path(db: &Path) -> PathBuf {
    db.with_extension("lock")
}

/// Takes the exclusive lock for writers of the kfrag database (released when dropped).
fn acquire_lock(db: &Path) -> Result<File> {
    let path = lock_path(db);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => bail!(
            "{} is in use by another cipherloop-server process (lock {} is held); stop the \
             server first",
            db.display(),
            path.display()
        ),
        Err(TryLockError::Error(e)) => {
            Err(e).with_context(|| format!("locking {}", path.display()))
        }
    }
}

/// Summary used by operators, for example to find which update packages to re-upload after a
/// restore.
#[derive(Debug, PartialEq, Eq)]
pub struct DbInfo {
    pub manifest_version: Option<u64>,
    pub groups: u64,
    pub active_memberships: u64,
    pub blobs: u64,
    /// Stored kfrags, when the kfrag database was opened.
    pub kfrags: Option<u64>,
    /// Active memberships without a kfrag (those members can't read until a reissue).
    pub missing_kfrags: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MembershipState {
    Active,
    Left,
    Removed,
}

impl MembershipState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Left => "left",
            Self::Removed => "removed",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "active" => Self::Active,
            "left" => Self::Left,
            "removed" => Self::Removed,
            _ => bail!("bad membership state {s}"),
        })
    }
}

pub struct Membership {
    pub state: MembershipState,
    pub access_from_seq: u64,
}

pub struct GroupRow {
    pub gpk: Vec<u8>,
    pub share_history: bool,
}

pub struct StoredBlob {
    pub blob: Blob,
    pub seq: u64,
    pub stored_at: u64,
}

pub struct Db {
    conn: Connection,
    /// Local kfrag database; serving instances (and `info`, read-only) open it.
    kfrags: Option<Connection>,
    /// Local nonce database; only serving instances open it.
    nonces: Option<Connection>,
    litestream: bool,
    /// Exclusive lock while serving or importing kfrags.
    _lock: Option<File>,
}

fn open_conn(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    // secure_delete overwrites deleted rows (e.g. kfrags of removed members) with zeros.
    conn.execute_batch(
        "PRAGMA secure_delete = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;",
    )?;
    Ok(conn)
}

impl Db {
    /// Opens the main database for offline tools (export, leaves, info): no nonce database.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = open_conn(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Db {
            conn,
            kfrags: None,
            nonces: None,
            litestream: false,
            _lock: None,
        })
    }

    /// Opens the main database and, if it exists, the kfrag database (for `info`).
    pub fn open_with_kfrags(path: &Path, kfrag_db: &Path) -> Result<Self> {
        let mut db = Self::open(path)?;
        if kfrag_db.exists() {
            let k = open_conn(kfrag_db)?;
            k.execute_batch(KFRAG_SCHEMA)?;
            db.kfrags = Some(k);
        }
        Ok(db)
    }

    /// Opens all three databases for a serving instance. Fails if another process serves or
    /// imports on the same database.
    pub fn open_for_serving(path: &Path, opts: &DbOptions) -> Result<Self> {
        let lock = acquire_lock(path)?;
        let mut db = Self::open(path)?;
        db._lock = Some(lock);
        let nonce_path = opts
            .nonce_db
            .clone()
            .unwrap_or_else(|| default_nonce_path(path));
        let kfrag_path = opts
            .kfrag_db
            .clone()
            .unwrap_or_else(|| default_kfrag_path(path));
        if nonce_path == path || kfrag_path == path || nonce_path == kfrag_path {
            bail!("the main, kfrag and nonce databases must be three separate files");
        }
        let nonces = open_conn(&nonce_path)?;
        nonces.execute_batch(NONCE_SCHEMA)?;
        let kfrags = open_conn(&kfrag_path)?;
        kfrags.execute_batch(KFRAG_SCHEMA)?;
        db.nonces = Some(nonces);
        db.kfrags = Some(kfrags);
        db.litestream = opts.litestream;
        db.migrate_legacy_kfrags()?;
        db.reconcile_kfrags()?;
        Ok(db)
    }

    /// Opens the main and kfrag databases to import root-reissued kfrags. Takes the serving
    /// lock, so it fails while the server is running. Never checkpoints the main database
    /// (Litestream may be replicating it).
    pub fn open_for_import(path: &Path, kfrag_db: &Path) -> Result<Self> {
        if kfrag_db == path {
            bail!("the main and kfrag databases must be separate files");
        }
        let lock = acquire_lock(path)?;
        let mut db = Self::open(path)?;
        db._lock = Some(lock);
        let kfrags = open_conn(kfrag_db)?;
        kfrags.execute_batch(KFRAG_SCHEMA)?;
        db.kfrags = Some(kfrags);
        db.litestream = true;
        db.migrate_legacy_kfrags()?;
        db.reconcile_kfrags()?;
        Ok(db)
    }

    fn kfrag_conn(&self) -> Result<&Connection> {
        self.kfrags
            .as_ref()
            .ok_or_else(|| anyhow!("kfrag database not open (use Db::open_for_serving)"))
    }

    /// Earlier versions kept kfrags in the main database: move them out and erase them there.
    fn migrate_legacy_kfrags(&mut self) -> Result<()> {
        let legacy: i64 = self.conn.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'kfrags'",
            [],
            |r| r.get(0),
        )?;
        if legacy == 0 {
            return Ok(());
        }
        let rows: Vec<(String, String, Vec<u8>)> = {
            let mut stmt = self
                .conn
                .prepare("SELECT grp, machine, kfrag FROM kfrags")?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<_, _>>()?
        };
        let k = self.kfrags.as_mut().expect("opened");
        let tx = k.transaction()?;
        for (g, m, kf) in &rows {
            tx.execute(
                "INSERT OR REPLACE INTO kfrags (grp, machine, kfrag) VALUES (?1, ?2, ?3)",
                params![g, m, kf],
            )?;
        }
        tx.commit()?;
        self.checkpoint_kfrags()?;
        // secure_delete zeroes the freed pages locally. Backups taken before this migration
        // still contain them and should be expired.
        self.conn
            .execute_batch("DELETE FROM kfrags; DROP TABLE kfrags;")?;
        self.checkpoint()?;
        tracing::warn!(moved = rows.len(), "moved kfrags out of the main database");
        Ok(())
    }

    /// Deletes kfrags whose membership isn't active (for example after a crash between the
    /// two databases, or after restoring an older main database).
    fn reconcile_kfrags(&mut self) -> Result<()> {
        let active = self.active_memberships()?;
        let stored = self.kfrag_keys()?;
        let stale: Vec<_> = stored.difference(&active).collect();
        if stale.is_empty() {
            return Ok(());
        }
        let k = self.kfrags.as_mut().expect("opened");
        let tx = k.transaction()?;
        for (g, m) in &stale {
            tx.execute(
                "DELETE FROM kfrags WHERE grp = ?1 AND machine = ?2",
                params![g, m],
            )?;
        }
        tx.commit()?;
        self.checkpoint_kfrags()?;
        tracing::warn!(
            deleted = stale.len(),
            "deleted kfrags without an active membership"
        );
        Ok(())
    }

    fn active_memberships(&self) -> Result<BTreeSet<(String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT grp, machine FROM memberships WHERE state = 'active'")?;
        Ok(stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?)
    }

    fn kfrag_keys(&self) -> Result<BTreeSet<(String, String)>> {
        let mut stmt = self
            .kfrag_conn()?
            .prepare("SELECT grp, machine FROM kfrags")?;
        Ok(stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?)
    }

    /// The kfrag database is never replicated, so it is always checkpointed: deleted kfrags
    /// leave the local disk immediately (with secure_delete).
    fn checkpoint_kfrags(&self) -> Result<()> {
        self.kfrag_conn()?
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(())
    }

    fn delete_kfrags(&mut self, keys: &[(String, String)]) -> Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        self.kfrag_conn()?;
        let tx = self.kfrags.as_mut().expect("checked").transaction()?;
        for (g, m) in keys {
            tx.execute(
                "DELETE FROM kfrags WHERE grp = ?1 AND machine = ?2",
                params![g, m],
            )?;
        }
        tx.commit()?;
        self.checkpoint_kfrags()
    }

    /// Stores kfrags, but only for memberships that are active right now. Returns how many were
    /// stored. Used after an update, for a same-version re-upload, and for a root reissue.
    pub fn store_kfrags(&mut self, entries: &[KfragEntry]) -> Result<usize> {
        let active = self.active_memberships()?;
        self.kfrag_conn()?;
        let tx = self.kfrags.as_mut().expect("checked").transaction()?;
        let mut stored = 0;
        for k in entries {
            if active.contains(&(k.group.clone(), k.machine_id.clone())) {
                tx.execute(
                    "INSERT OR REPLACE INTO kfrags (grp, machine, kfrag) VALUES (?1, ?2, ?3)",
                    params![k.group, k.machine_id, k.kfrag],
                )?;
                stored += 1;
            }
        }
        tx.commit()?;
        self.checkpoint_kfrags()?;
        Ok(stored)
    }

    /// Flushes the WAL into the main file and truncates it, so deleted key material does not
    /// linger in the local log. Skipped when Litestream owns checkpointing: an application
    /// checkpoint would race Litestream (blocked by its read lock, or forcing a new snapshot).
    fn checkpoint(&self) -> Result<()> {
        if self.litestream {
            return Ok(());
        }
        self.conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(())
    }

    pub fn info(&self) -> Result<DbInfo> {
        let count = |sql: &str| -> Result<u64> { Ok(self.conn.query_row(sql, [], |r| r.get(0))?) };
        let (kfrags, missing_kfrags) = match &self.kfrags {
            Some(_) => {
                let stored = self.kfrag_keys()?;
                let missing = self.active_memberships()?.difference(&stored).count() as u64;
                (Some(stored.len() as u64), Some(missing))
            }
            None => (None, None),
        };
        Ok(DbInfo {
            kfrags,
            missing_kfrags,
            manifest_version: self.conn.query_row(
                "SELECT max(version) FROM manifests",
                [],
                |r| r.get(0),
            )?,
            groups: count("SELECT count(*) FROM groups")?,
            active_memberships: count("SELECT count(*) FROM memberships WHERE state = 'active'")?,
            blobs: count("SELECT count(*) FROM blobs")?,
        })
    }

    // ---------- manifests ----------

    pub fn current_manifest(&self) -> Result<Option<Manifest>> {
        let body: Option<String> = self
            .conn
            .query_row(
                "SELECT body FROM manifests ORDER BY version DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        body.map(|b| serde_json::from_str(&b).map_err(Into::into))
            .transpose()
    }

    pub fn manifest(&self, version: u64) -> Result<Option<Manifest>> {
        let body: Option<String> = self
            .conn
            .query_row(
                "SELECT body FROM manifests WHERE version = ?1",
                [version],
                |r| r.get(0),
            )
            .optional()?;
        body.map(|b| serde_json::from_str(&b).map_err(Into::into))
            .transpose()
    }

    /// Applies an already verified update package.
    ///
    /// New memberships get their kfrag and become active. Memberships missing from the
    /// manifest are removed and lose their kfrag. A membership the member left stays `left`
    /// until a later manifest re-adds it with a fresh kfrag. Order (fail safe across files):
    /// 1. delete kfrags of memberships being removed (kfrag database);
    /// 2. commit the manifest and membership state (main database);
    /// 3. store kfrags of new memberships (kfrag database).
    pub fn apply_update(&mut self, pkg: &UpdatePackage, now: u64) -> Result<()> {
        let m = &pkg.manifest;
        let wanted = m.memberships();
        let bundle: BTreeMap<_, _> = pkg
            .kfrags
            .iter()
            .map(|k| ((k.group.clone(), k.machine_id.clone()), &k.kfrag))
            .collect();
        let mut removed = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT grp, machine, state FROM memberships WHERE state != 'removed'")?;
            let rows: Vec<(String, String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<_, _>>()?;
            for (g, mach, _) in rows {
                if !wanted.contains(&(g.clone(), mach.clone())) {
                    removed.push((g, mach));
                }
            }
        }
        for key @ (grp, machine) in &wanted {
            if !bundle.contains_key(key) {
                match membership_q(&self.conn, grp, machine)?.map(|e| e.state) {
                    Some(MembershipState::Active) | Some(MembershipState::Left) => {}
                    _ => bail!("no kfrag for new membership {grp}/{machine}"),
                }
            }
        }

        // 1. Revoke first.
        self.delete_kfrags(&removed)?;

        // 2. Membership state.
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO manifests (version, hash, body, applied_at) VALUES (?1, ?2, ?3, ?4)",
            params![m.version, m.hash().to_vec(), serde_json::to_string(m)?, now],
        )?;
        for mach in &m.machines {
            let status = if mach.status == MachineStatus::Active {
                "active"
            } else {
                "revoked"
            };
            tx.execute(
                "INSERT INTO machines (id, ed25519_pk, umbral_pk, status) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET status = excluded.status",
                params![mach.id, mach.ed25519_pk.to_vec(), mach.umbral_pk, status],
            )?;
        }
        for g in &m.groups {
            tx.execute(
                "INSERT INTO groups (name, gpk, share_history) VALUES (?1, ?2, ?3)
                 ON CONFLICT(name) DO UPDATE SET share_history = excluded.share_history",
                params![g.name, g.gpk, g.share_history],
            )?;
        }

        for c in &pkg.group_certs {
            tx.execute(
                "INSERT OR REPLACE INTO group_certs (grp, gversion, body) VALUES (?1, ?2, ?3)",
                params![c.group, c.gversion, serde_json::to_string(c)?],
            )?;
        }
        for c in &pkg.membership_certs {
            tx.execute(
                "INSERT OR REPLACE INTO membership_certs (grp, machine, body) VALUES (?1, ?2, ?3)",
                params![c.group, c.machine_id, serde_json::to_string(c)?],
            )?;
        }

        let next_seq = next_blob_seq(&tx)?;
        for key @ (grp, machine) in &wanted {
            if bundle.contains_key(key) {
                let access_from = match membership_q(&tx, grp, machine)? {
                    Some(e) if e.state == MembershipState::Active => e.access_from_seq,
                    _ => next_seq,
                };
                upsert_membership(&tx, grp, machine, MembershipState::Active, access_from)?;
            }
        }
        for (grp, machine) in &removed {
            tx.execute(
                "UPDATE memberships SET state = 'removed' WHERE grp = ?1 AND machine = ?2",
                params![grp, machine],
            )?;
        }
        tx.commit()?;
        self.checkpoint()?;

        // 3. Grant last.
        self.store_kfrags(&pkg.kfrags)?;
        Ok(())
    }

    // ---------- lookups ----------

    pub fn machine(&self, id: &str) -> Result<Option<MachineEntry>> {
        self.conn
            .query_row(
                "SELECT id, ed25519_pk, umbral_pk, status FROM machines WHERE id = ?1",
                [id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?
            .map(|(id, ed, um, st)| {
                Ok(MachineEntry {
                    id,
                    ed25519_pk: ed.try_into().map_err(|_| anyhow!("bad key"))?,
                    umbral_pk: um,
                    status: if st == "active" {
                        MachineStatus::Active
                    } else {
                        MachineStatus::Revoked
                    },
                })
            })
            .transpose()
    }

    pub fn group(&self, name: &str) -> Result<Option<GroupRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT gpk, share_history FROM groups WHERE name = ?1",
                [name],
                |r| {
                    Ok(GroupRow {
                        gpk: r.get(0)?,
                        share_history: r.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn membership(&self, grp: &str, machine: &str) -> Result<Option<Membership>> {
        membership_q(&self.conn, grp, machine)
    }

    pub fn kfrag(&self, grp: &str, machine: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .kfrag_conn()?
            .query_row(
                "SELECT kfrag FROM kfrags WHERE grp = ?1 AND machine = ?2",
                [grp, machine],
                |r| r.get(0),
            )
            .optional()?)
    }

    // ---------- blobs ----------

    /// Inserts a blob; returns `None` if the group already has a blob with this id.
    pub fn insert_blob(&self, b: &Blob, now: u64) -> Result<Option<u64>> {
        let res = self.conn.execute(
            "INSERT INTO blobs (blob_id, grp, sender_id, stored_at, capsule, enc_dek, nonce,
                                payload, payload_sha256, sender_sig, sender_cert)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                b.blob_id,
                b.group,
                b.sender_id,
                now,
                b.capsule,
                b.enc_dek,
                b.nonce.to_vec(),
                b.payload,
                b.payload_sha256.to_vec(),
                b.sender_sig.to_vec(),
                serde_json::to_string(&b.sender_cert)?
            ],
        );
        match res {
            Ok(_) => Ok(Some(self.conn.last_insert_rowid() as u64)),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Blob ids are unique per group, so a lookup needs both.
    pub fn blob(&self, grp: &str, blob_id: &str) -> Result<Option<StoredBlob>> {
        let mut stmt = self
            .conn
            .prepare(&format!("{BLOB_SELECT} WHERE grp = ?1 AND blob_id = ?2"))?;
        stmt.query_row([grp, blob_id], row_to_blob)
            .optional()?
            .transpose()
    }

    /// Blobs matching an optional group, `stored_at >= since`, and optional id list.
    pub fn export_blobs(
        &self,
        group: Option<&str>,
        since: u64,
        ids: &[String],
    ) -> Result<Vec<Blob>> {
        let mut stmt = self.conn.prepare(&format!(
            "{BLOB_SELECT} WHERE (?1 IS NULL OR grp = ?1) AND stored_at >= ?2 ORDER BY seq"
        ))?;
        let rows = stmt.query_map(params![group, since], row_to_blob)?;
        let mut out = Vec::new();
        for r in rows {
            let b = r??.blob;
            if ids.is_empty() || ids.contains(&b.blob_id) {
                out.push(b);
            }
        }
        Ok(out)
    }

    pub fn list_blobs(
        &self,
        grp: &str,
        after_seq: u64,
        min_seq: u64,
        limit: u64,
    ) -> Result<Vec<BlobMeta>> {
        let mut stmt = self.conn.prepare(
            "SELECT blob_id, grp, sender_id, seq, stored_at, length(payload) FROM blobs
             WHERE grp = ?1 AND seq > ?2 AND seq >= ?3 ORDER BY seq LIMIT ?4",
        )?;
        let rows = stmt.query_map(params![grp, after_seq, min_seq, limit], |r| {
            Ok(BlobMeta {
                blob_id: r.get(0)?,
                group: r.get(1)?,
                sender_id: r.get(2)?,
                seq: r.get(3)?,
                stored_at: r.get(4)?,
                size: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The caller's active memberships with their group and membership certificates.
    pub fn my_groups(&self, machine: &str) -> Result<Vec<MyGroup>> {
        let mut stmt = self.conn.prepare(
            "SELECT g.body, c.body FROM memberships m
             JOIN group_certs g ON g.grp = m.grp
             JOIN membership_certs c ON c.grp = m.grp AND c.machine = m.machine
             WHERE m.machine = ?1 AND m.state = 'active'
             ORDER BY m.grp",
        )?;
        let rows = stmt.query_map([machine], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        rows.map(|r| {
            let (g, c) = r?;
            Ok(MyGroup {
                group_cert: serde_json::from_str(&g)?,
                membership_cert: serde_json::from_str(&c)?,
            })
        })
        .collect()
    }

    // ---------- leave ----------

    /// Immediately deletes the member's kfrag, then marks the membership `left`.
    pub fn leave(&mut self, req: &LeaveRequest, now: u64) -> Result<()> {
        self.delete_kfrags(&[(req.group.clone(), req.machine_id.clone())])?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE memberships SET state = 'left' WHERE grp = ?1 AND machine = ?2",
            params![req.group, req.machine_id],
        )?;
        tx.execute(
            "INSERT INTO leaves (grp, machine, request, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![req.group, req.machine_id, serde_json::to_string(req)?, now],
        )?;
        tx.commit()?;
        self.checkpoint()
    }

    pub fn leaves(&self) -> Result<Vec<LeaveRequest>> {
        let mut stmt = self
            .conn
            .prepare("SELECT request FROM leaves ORDER BY id")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
    }

    // ---------- replay protection ----------

    /// Records a request nonce; returns false if it was already used.
    pub fn use_nonce(
        &self,
        machine: &str,
        nonce: &str,
        ts: u64,
        expire_before: u64,
    ) -> Result<bool> {
        let conn = self
            .nonces
            .as_ref()
            .ok_or_else(|| anyhow!("nonce database not open (use Db::open_for_serving)"))?;
        conn.execute("DELETE FROM nonces WHERE ts < ?1", [expire_before])?;
        let n = conn.execute(
            "INSERT OR IGNORE INTO nonces (machine, nonce, ts) VALUES (?1, ?2, ?3)",
            params![machine, nonce, ts],
        )?;
        Ok(n == 1)
    }
}

const BLOB_SELECT: &str = "SELECT blob_id, grp, sender_id, capsule, enc_dek, nonce, payload,
    payload_sha256, sender_sig, seq, stored_at, sender_cert FROM blobs";

fn row_to_blob(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<StoredBlob>> {
    let nonce: Vec<u8> = r.get(5)?;
    let hash: Vec<u8> = r.get(7)?;
    let sig: Vec<u8> = r.get(8)?;
    let cert: String = r.get(11)?;
    let (blob_id, group, sender_id, capsule, enc_dek, payload, seq, stored_at) = (
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(6)?,
        r.get(9)?,
        r.get(10)?,
    );
    Ok((|| {
        Ok(StoredBlob {
            blob: Blob {
                blob_id,
                group,
                sender_id,
                capsule,
                enc_dek,
                nonce: nonce.try_into().map_err(|_| anyhow!("bad nonce"))?,
                payload,
                payload_sha256: hash.try_into().map_err(|_| anyhow!("bad hash"))?,
                sender_cert: serde_json::from_str(&cert)?,
                sender_sig: sig.try_into().map_err(|_| anyhow!("bad sig"))?,
            },
            seq,
            stored_at,
        })
    })())
}

fn next_blob_seq(tx: &Transaction<'_>) -> Result<u64> {
    let last: Option<u64> = tx
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'blobs'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(last.unwrap_or(0) + 1)
}

fn membership_q(conn: &Connection, grp: &str, machine: &str) -> Result<Option<Membership>> {
    conn.query_row(
        "SELECT state, access_from_seq FROM memberships WHERE grp = ?1 AND machine = ?2",
        [grp, machine],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, u64>(1)?)),
    )
    .optional()?
    .map(|(s, a)| {
        Ok(Membership {
            state: MembershipState::parse(&s)?,
            access_from_seq: a,
        })
    })
    .transpose()
}

fn upsert_membership(
    tx: &Transaction<'_>,
    grp: &str,
    machine: &str,
    state: MembershipState,
    access_from_seq: u64,
) -> Result<()> {
    tx.execute(
        "INSERT INTO memberships (grp, machine, state, access_from_seq) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(grp, machine) DO UPDATE SET state = excluded.state,
             access_from_seq = excluded.access_from_seq",
        params![grp, machine, state.as_str(), access_from_seq],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn busy_timeout(c: &Connection) -> i64 {
        c.query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap()
    }

    fn has_table(c: &Connection, name: &str) -> bool {
        c.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [name],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
            == 1
    }

    #[test]
    fn nonce_database_path_is_a_sibling_file() {
        assert_eq!(
            default_nonce_path(Path::new("/var/lib/cl/server.db")),
            Path::new("/var/lib/cl/server-nonces.db")
        );
        assert_eq!(
            default_nonce_path(Path::new("cipherloop.db")),
            Path::new("cipherloop-nonces.db")
        );
    }

    #[test]
    fn nonces_live_only_in_the_local_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.db");
        let db = Db::open_for_serving(&path, &DbOptions::default()).unwrap();
        let nonces = db.nonces.as_ref().unwrap();
        assert!(
            !has_table(&db.conn, "nonces"),
            "the replicated database holds no nonces"
        );
        assert!(has_table(nonces, "nonces"));
        assert!(dir.path().join("server-nonces.db").exists());
        assert!(db.use_nonce("m1", "n", 10, 0).unwrap());
        assert!(!db.use_nonce("m1", "n", 10, 0).unwrap(), "replay rejected");
    }

    #[test]
    fn both_connections_wait_for_locks() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open_for_serving(&dir.path().join("s.db"), &DbOptions::default()).unwrap();
        let ms = BUSY_TIMEOUT.as_millis() as i64;
        assert_eq!(busy_timeout(&db.conn), ms);
        assert_eq!(busy_timeout(db.nonces.as_ref().unwrap()), ms);
        assert_eq!(busy_timeout(db.kfrags.as_ref().unwrap()), ms);
    }

    #[test]
    fn offline_tools_do_not_open_the_nonce_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.db");
        let db = Db::open(&path).unwrap();
        assert!(db.use_nonce("m1", "n", 1, 0).is_err());
        assert!(!dir.path().join("server-nonces.db").exists());
        assert_eq!(
            db.info().unwrap(),
            DbInfo {
                manifest_version: None,
                groups: 0,
                active_memberships: 0,
                blobs: 0,
                kfrags: None,
                missing_kfrags: None
            }
        );
    }

    #[test]
    fn kfrags_live_only_in_the_local_kfrag_database() {
        let dir = tempfile::tempdir().unwrap();
        let db =
            Db::open_for_serving(&dir.path().join("server.db"), &DbOptions::default()).unwrap();
        assert!(
            !has_table(&db.conn, "kfrags"),
            "the replicated database holds no kfrags"
        );
        assert!(has_table(db.kfrags.as_ref().unwrap(), "kfrags"));
        assert!(dir.path().join("server-kfrags.db").exists());
        assert_eq!(
            default_kfrag_path(Path::new("/x/server.db")),
            Path::new("/x/server-kfrags.db")
        );
    }

    fn insert_membership(db: &Db, grp: &str, machine: &str, state: &str) {
        db.conn
            .execute(
                "INSERT OR REPLACE INTO memberships (grp, machine, state, access_from_seq) VALUES (?1, ?2, ?3, 1)",
                params![grp, machine, state],
            )
            .unwrap();
    }

    fn entry(grp: &str, machine: &str) -> KfragEntry {
        KfragEntry {
            group: grp.into(),
            machine_id: machine.into(),
            kfrag: vec![7; 8],
        }
    }

    #[test]
    fn kfrags_are_stored_only_for_active_memberships() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = Db::open_for_serving(&dir.path().join("s.db"), &DbOptions::default()).unwrap();
        insert_membership(&db, "ops", "m1", "active");
        insert_membership(&db, "ops", "m2", "left");
        let stored = db
            .store_kfrags(&[entry("ops", "m1"), entry("ops", "m2"), entry("ops", "m9")])
            .unwrap();
        assert_eq!(stored, 1);
        assert!(db.kfrag("ops", "m1").unwrap().is_some());
        assert!(
            db.kfrag("ops", "m2").unwrap().is_none(),
            "a member who left gets none"
        );
        let info = db.info().unwrap();
        assert_eq!((info.kfrags, info.missing_kfrags), (Some(1), Some(0)));
    }

    #[test]
    fn startup_deletes_kfrags_without_an_active_membership() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        {
            let mut db = Db::open_for_serving(&path, &DbOptions::default()).unwrap();
            insert_membership(&db, "ops", "m1", "active");
            insert_membership(&db, "ops", "m2", "active");
            db.store_kfrags(&[entry("ops", "m1"), entry("ops", "m2")])
                .unwrap();
            // A crash after the membership change but before the kfrag delete would leave this.
            insert_membership(&db, "ops", "m2", "removed");
        }
        let db = Db::open_for_serving(&path, &DbOptions::default()).unwrap();
        assert!(db.kfrag("ops", "m1").unwrap().is_some());
        assert!(db.kfrag("ops", "m2").unwrap().is_none());
    }

    #[test]
    fn legacy_kfrags_are_moved_out_of_the_main_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        {
            let db = Db::open(&path).unwrap();
            insert_membership(&db, "ops", "m1", "active");
            db.conn
                .execute_batch(
                    "CREATE TABLE kfrags (grp TEXT, machine TEXT, kfrag BLOB, PRIMARY KEY (grp, machine));
                     INSERT INTO kfrags VALUES ('ops', 'm1', x'0102');",
                )
                .unwrap();
        }
        let db = Db::open_for_serving(&path, &DbOptions::default()).unwrap();
        assert!(!has_table(&db.conn, "kfrags"));
        assert_eq!(db.kfrag("ops", "m1").unwrap(), Some(vec![1, 2]));
    }

    #[test]
    fn serving_and_importing_exclude_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        let kfrags = default_kfrag_path(&path);
        let serving = Db::open_for_serving(&path, &DbOptions::default()).unwrap();
        let e = Db::open_for_import(&path, &kfrags).err().expect("locked");
        assert!(e.to_string().contains("stop the server first"), "{e}");
        assert!(Db::open_for_serving(&path, &DbOptions::default()).is_err());
        drop(serving);
        let importing = Db::open_for_import(&path, &kfrags).unwrap();
        assert!(Db::open_for_serving(&path, &DbOptions::default()).is_err());
        drop(importing);
        Db::open_for_serving(&path, &DbOptions::default()).unwrap();
    }

    #[test]
    fn nonce_database_must_be_a_separate_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.db");
        let opts = DbOptions {
            nonce_db: Some(path.clone()),
            ..Default::default()
        };
        assert!(Db::open_for_serving(&path, &opts).is_err());
    }
}
