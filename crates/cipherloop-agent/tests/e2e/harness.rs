//! Test harness: an in-process server on a random port with a temporary SQLite database, the
//! root library acting as the air-gapped authority, and agents with persistent home directories.
//!
//! Every test builds its own [`World`], so tests are independent and run in parallel.

#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Weak},
};

use cipherloop_agent::{
    Agent, Identity, LocalState, http_status, upload_update_with, write_private,
};
use cipherloop_core::{
    blob::Blob,
    cert::MembershipCert,
    crypto::{self, UmbralPublicKey},
    manifest::{KfragReissue, UpdatePackage},
    now_unix, request,
};
use cipherloop_root::RootState;
use cipherloop_server::{AppState, Config, Db, DbOptions, ImportResult, Tls, router, serve_tls};
use reqwest::{Method, StatusCode};
use tokio::{sync::oneshot, task::JoinHandle};

pub const DEFAULT_MAX_PAYLOAD: usize = 1024 * 1024;

/// Asserts that an agent call failed with a specific HTTP status.
#[macro_export]
macro_rules! assert_http {
    ($call:expr, $status:expr $(, $($msg:tt)+)?) => {
        assert_eq!($crate::harness::status($call), $status $(, $($msg)+)?)
    };
}

/// Maps an agent result to its HTTP status (`200` for success).
pub fn status<T>(r: anyhow::Result<T>) -> StatusCode {
    match r {
        Ok(_) => StatusCode::OK,
        Err(e) => http_status(&e).unwrap_or_else(|| panic!("expected an HTTP error, got: {e:#}")),
    }
}

/// Asserts the server answered successfully but the agent refused the data (a client-side
/// verification failure, not an HTTP error). Returns the error text.
pub fn client_rejected<T>(r: anyhow::Result<T>) -> String {
    match r {
        Ok(_) => panic!("tampered data was accepted"),
        Err(e) => {
            assert!(
                http_status(&e).is_none(),
                "expected a client-side rejection, got {e:#}"
            );
            format!("{e:#}")
        }
    }
}

struct Running {
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
    state: Weak<AppState>,
}

pub struct Server {
    pub url: String,
    pub db_path: PathBuf,
    /// Kept open across restarts so no other test can take the port meanwhile.
    socket: std::net::TcpListener,
    cfg: Config,
    opts: DbOptions,
    /// Serve HTTPS with this certificate instead of plain HTTP.
    pub tls: Option<Tls>,
    /// Agents and the admin upload skip TLS certificate verification (a TLS server's
    /// certificate is self-signed or from a test CA).
    pub insecure_skip_tls_verify: bool,
    running: Option<Running>,
    _dir: tempfile::TempDir,
}

impl Server {
    pub async fn start(root_pk: [u8; 32], max_payload: usize) -> Server {
        Self::start_with(root_pk, max_payload, DbOptions::default()).await
    }

    pub async fn start_with(root_pk: [u8; 32], max_payload: usize, opts: DbOptions) -> Server {
        Self::start_inner(root_pk, max_payload, opts, None)
    }

    /// HTTPS server on 127.0.0.1 with `tls`; agents skip certificate verification.
    pub async fn start_tls(root_pk: [u8; 32], tls: Tls) -> Server {
        Self::start_inner(
            root_pk,
            DEFAULT_MAX_PAYLOAD,
            DbOptions::default(),
            Some(tls),
        )
    }

    fn start_inner(
        root_pk: [u8; 32],
        max_payload: usize,
        opts: DbOptions,
        tls: Option<Tls>,
    ) -> Server {
        let dir = tempfile::tempdir().unwrap();
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let addr = socket.local_addr().unwrap();
        let scheme = if tls.is_some() { "https" } else { "http" };
        let mut server = Server {
            url: format!("{scheme}://{addr}"),
            db_path: dir.path().join("server.db"),
            socket,
            cfg: Config {
                root_pk,
                max_payload,
            },
            opts,
            insecure_skip_tls_verify: tls.is_some(),
            tls,
            running: None,
            _dir: dir,
        };
        server.serve();
        server
    }

    fn serve(&mut self) {
        let listener = tokio::net::TcpListener::from_std(self.socket.try_clone().unwrap()).unwrap();
        let db = Db::open_for_serving(&self.db_path, &self.opts).unwrap();
        let state = AppState::new(db, self.cfg.clone());
        let weak = Arc::downgrade(&state);
        let app = router(state);
        let (tx, rx) = oneshot::channel::<()>();
        let task = match self.tls.clone() {
            None => tokio::spawn(async move {
                axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await
                    .unwrap()
            }),
            Some(tls) => tokio::spawn(async move {
                let handle = axum_server::Handle::new();
                let stopper = handle.clone();
                tokio::spawn(async move {
                    let _ = rx.await;
                    stopper.graceful_shutdown(None);
                });
                serve_tls(listener.into_std().unwrap(), app, &tls, handle)
                    .await
                    .unwrap()
            }),
        };
        self.running = Some(Running {
            shutdown: tx,
            task,
            state: weak,
        });
    }

    /// Stops serving and releases the databases (and the serving lock).
    pub async fn stop(&mut self) {
        if let Some(r) = self.running.take() {
            let _ = r.shutdown.send(());
            r.task.await.unwrap();
            // Connection tasks may still hold the state briefly, and the database is closed
            // (releasing the serving lock last) after the final reference is dropped.
            let lock = cipherloop_server::lock_path(&self.db_path);
            for _ in 0..500 {
                let free = r.state.strong_count() == 0
                    && std::fs::File::open(&lock).is_ok_and(|f| f.try_lock().is_ok());
                if free {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            panic!("server still holds its lock 5s after shutdown");
        }
    }

    /// Serves the same database files again, on the same address (agents keep their URL).
    pub async fn restart(&mut self) {
        self.stop().await;
        self.serve();
    }
}

/// A group to create: name, `share_history`, initial members.
pub type GroupSpec<'a> = (&'a str, bool, &'a [&'a str]);

pub struct World {
    pub root: RootState,
    pub server: Server,
    pub ids: BTreeMap<String, Identity>,
    pub packages: Vec<UpdatePackage>,
    homes: tempfile::TempDir,
}

impl World {
    /// Root with a published genesis manifest and a fresh server.
    pub async fn new() -> Self {
        Self::with_max_payload(DEFAULT_MAX_PAYLOAD).await
    }

    pub async fn with_max_payload(max_payload: usize) -> Self {
        Self::with_options(max_payload, DbOptions::default()).await
    }

    /// Server in Litestream mode (no application WAL checkpoints on the main database).
    pub async fn litestream() -> Self {
        let opts = DbOptions {
            litestream: true,
            ..Default::default()
        };
        Self::with_options(DEFAULT_MAX_PAYLOAD, opts).await
    }

    pub async fn with_options(max_payload: usize, opts: DbOptions) -> Self {
        let root = RootState::init();
        let server = Server::start_with(root.root_public_key(), max_payload, opts).await;
        Self::from_parts(root, server).await
    }

    /// HTTPS server with `tls`; agents and uploads skip certificate verification.
    pub async fn tls(tls: Tls) -> Self {
        let root = RootState::init();
        let server = Server::start_tls(root.root_public_key(), tls).await;
        Self::from_parts(root, server).await
    }

    async fn from_parts(root: RootState, server: Server) -> Self {
        let mut w = World {
            root,
            server,
            ids: BTreeMap::new(),
            packages: vec![],
            homes: tempfile::tempdir().unwrap(),
        };
        w.publish().await;
        w
    }

    /// Enrolls every machine mentioned, creates the groups and publishes one update.
    pub async fn with_groups(groups: &[GroupSpec<'_>]) -> Self {
        let mut w = Self::new().await;
        for (name, share_history, members) in groups {
            for m in *members {
                if !w.ids.contains_key(*m) {
                    w.enroll(m);
                }
            }
            w.root.group_create(name, *share_history).unwrap();
            w.root.group_add(name, &owned(members)).unwrap();
        }
        w.publish().await;
        w
    }

    pub fn enroll(&mut self, id: &str) {
        let ident = Identity::generate(id).unwrap();
        self.root.enroll(&ident.enroll_request()).unwrap();
        self.ids.insert(id.to_owned(), ident);
    }

    /// Root exports the next package and the admin uploads it.
    pub async fn publish(&mut self) -> UpdatePackage {
        let pkg = self.root.export().unwrap();
        let v = upload_update_with(&self.server.url, self.server.insecure_skip_tls_verify, &pkg)
            .await
            .unwrap();
        assert_eq!(v, pkg.manifest.version);
        self.packages.push(pkg.clone());
        pkg
    }

    pub async fn add(&mut self, group: &str, members: &[&str]) -> UpdatePackage {
        for m in members {
            if !self.ids.contains_key(*m) {
                self.enroll(m);
            }
        }
        self.root.group_add(group, &owned(members)).unwrap();
        self.publish().await
    }

    pub async fn remove(&mut self, group: &str, members: &[&str]) -> UpdatePackage {
        self.root.group_remove(group, &owned(members)).unwrap();
        self.publish().await
    }

    pub async fn revoke(&mut self, id: &str) -> UpdatePackage {
        self.root.revoke(id).unwrap();
        self.publish().await
    }

    /// Agent with a persistent home directory per machine, so rollback state survives reloads.
    pub fn agent(&self, id: &str) -> Agent {
        let home = self.home(id);
        if !home.join("keys.json").exists() {
            std::fs::create_dir_all(&home).unwrap();
            write_private(
                &home.join("keys.json"),
                &serde_json::to_vec(&self.ids[id]).unwrap(),
            )
            .unwrap();
            self.set_agent_server(id, &self.server.url);
        }
        Agent::load(&home, &Default::default()).unwrap()
    }

    pub fn home(&self, id: &str) -> PathBuf {
        self.homes.path().join(id)
    }

    /// Points a machine's persisted state at another server, keeping its rollback anchors.
    pub fn set_agent_server(&self, id: &str, url: &str) {
        let path = self.home(id).join("state.json");
        let mut st = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice::<LocalState>(&b).unwrap(),
            Err(_) => LocalState {
                server: String::new(),
                root_pk: self.root_pk(),
                groups: Default::default(),
                insecure_skip_tls_verify: self.server.insecure_skip_tls_verify,
            },
        };
        st.server = url.to_owned();
        write_private(&path, &serde_json::to_vec(&st).unwrap()).unwrap();
    }

    pub fn root_pk(&self) -> [u8; 32] {
        self.root.root_public_key()
    }

    pub fn gpk(&self, group: &str) -> UmbralPublicKey {
        let m = self.root.current.as_ref().unwrap();
        crypto::umbral_pk_from(&m.group(group).unwrap().gpk).unwrap()
    }

    /// The most recently issued membership certificate for `(group, machine)`.
    pub fn membership_cert(&self, group: &str, id: &str) -> MembershipCert {
        self.packages
            .iter()
            .rev()
            .flat_map(|p| &p.membership_certs)
            .find(|c| c.group == group && c.machine_id == id)
            .unwrap_or_else(|| panic!("no membership certificate for {id} in {group}"))
            .clone()
    }

    /// Seals a blob as `id` for `group` without going through the agent (for forged requests).
    pub fn seal_as(&self, id: &str, cert_group: &str, blob_id: &str, data: &[u8]) -> Blob {
        let cert = self.membership_cert(cert_group, id);
        Blob::seal(
            blob_id,
            &cert,
            &self.ids[id].ed_sk(),
            &self.gpk(cert_group),
            data,
        )
        .unwrap()
    }

    /// Re-signs a blob after a test modified its fields.
    pub fn resign(&self, id: &str, blob: &mut Blob) {
        blob.sender_sig = crypto::ed25519_sign(&self.ids[id].ed_sk(), &blob.signing_bytes());
    }

    /// Opens a second connection to the live server database (WAL allows concurrent access).
    pub fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.server.db_path).unwrap()
    }

    pub fn nonce_db_path(&self) -> PathBuf {
        cipherloop_server::default_nonce_path(&self.server.db_path)
    }

    pub fn kfrag_db_path(&self) -> PathBuf {
        cipherloop_server::default_kfrag_path(&self.server.db_path)
    }

    /// Second connection to the live kfrag database.
    pub fn kfrag_db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.kfrag_db_path()).unwrap()
    }

    /// Raw bytes of the main (backed-up) database file and its write-ahead log.
    pub fn db_bytes(&self) -> Vec<u8> {
        file_and_wal(&self.server.db_path)
    }

    /// Raw bytes of the local kfrag database file and its write-ahead log.
    pub fn kfrag_db_bytes(&self) -> Vec<u8> {
        file_and_wal(&self.kfrag_db_path())
    }

    /// Consistent copy of the main database, as a backup (or a thief of one) would take it.
    pub fn snapshot_db(&self, dst: &Path) {
        snapshot(&self.db(), dst);
    }

    /// Consistent copy of the local kfrag database (only a thief of the server itself has it).
    pub fn snapshot_kfrag_db(&self, dst: &Path) {
        snapshot(&self.kfrag_db(), dst);
    }

    /// The server's kfrag database is lost (for example a new host after a restore).
    pub fn lose_kfrags(&self) {
        self.kfrag_db().execute("DELETE FROM kfrags", []).unwrap();
    }

    /// The operator's restore step: stop the server, run `import-kfrags`, start it again.
    pub async fn import_kfrags(&mut self, reissue: &KfragReissue) -> anyhow::Result<ImportResult> {
        self.server.stop().await;
        let r = self.import_kfrags_offline(reissue);
        self.server.restart().await;
        r
    }

    /// `import-kfrags` against the current server state, without stopping it first.
    pub fn import_kfrags_offline(&self, reissue: &KfragReissue) -> anyhow::Result<ImportResult> {
        cipherloop_server::import_kfrags(
            &self.server.db_path,
            &self.kfrag_db_path(),
            &self.root_pk(),
            reissue,
        )
    }

    /// Sends a request signed as `id`, bypassing the agent. Returns status and body text.
    pub async fn raw(
        &self,
        id: &str,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> (StatusCode, String) {
        let headers = request::sign(
            id,
            &self.ids[id].ed_sk(),
            method.as_str(),
            path,
            &body,
            now_unix(),
        );
        let mut rb = reqwest::Client::new().request(method, format!("{}{}", self.server.url, path));
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        let resp = rb
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        (resp.status(), resp.text().await.unwrap())
    }

    pub async fn raw_get(&self, id: &str, path: &str) -> StatusCode {
        self.raw(id, Method::GET, path, vec![]).await.0
    }

    pub async fn raw_put_blob(&self, id: &str, blob: &Blob) -> StatusCode {
        self.raw(
            id,
            Method::POST,
            "/v1/blobs",
            serde_json::to_vec(blob).unwrap(),
        )
        .await
        .0
    }
}

fn file_and_wal(path: &Path) -> Vec<u8> {
    let mut raw = std::fs::read(path).unwrap();
    raw.extend(std::fs::read(path.with_extension("db-wal")).unwrap_or_default());
    raw
}

fn snapshot(conn: &rusqlite::Connection, dst: &Path) {
    conn.execute("VACUUM INTO ?1", [dst.to_str().unwrap()])
        .unwrap();
}

pub fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}
