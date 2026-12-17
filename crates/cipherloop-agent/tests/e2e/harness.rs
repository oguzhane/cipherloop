//! Test harness: an in-process server on a random port with a temporary SQLite database, the
//! root library acting as the air-gapped authority, and agents with persistent home directories.
//!
//! Every test builds its own [`World`], so tests are independent and run in parallel.

#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use cipherloop_agent::{Agent, Identity, LocalState, http_status, upload_update, write_private};
use cipherloop_core::{
    blob::Blob,
    cert::MembershipCert,
    crypto::{self, UmbralPublicKey},
    manifest::UpdatePackage,
    now_unix, request,
};
use cipherloop_root::RootState;
use cipherloop_server::{AppState, Config, Db, DbOptions, router};
use reqwest::{Method, StatusCode};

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

pub struct Server {
    pub url: String,
    pub db_path: PathBuf,
    _dir: tempfile::TempDir,
}

impl Server {
    pub async fn start(root_pk: [u8; 32], max_payload: usize) -> Server {
        Self::start_with(root_pk, max_payload, DbOptions::default()).await
    }

    pub async fn start_with(root_pk: [u8; 32], max_payload: usize, opts: DbOptions) -> Server {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("server.db");
        let db = Db::open_for_serving(&db_path, &opts).unwrap();
        let state = AppState::new(
            db,
            Config {
                root_pk,
                max_payload,
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router(state)).await.unwrap() });
        Server {
            url,
            db_path,
            _dir: dir,
        }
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
            nonce_db: None,
            litestream: true,
        };
        Self::with_options(DEFAULT_MAX_PAYLOAD, opts).await
    }

    pub async fn with_options(max_payload: usize, opts: DbOptions) -> Self {
        let root = RootState::init();
        let server = Server::start_with(root.root_public_key(), max_payload, opts).await;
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
        let v = upload_update(&self.server.url, &pkg).await.unwrap();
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
        Agent::load(&home, None).unwrap()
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

    /// Raw bytes of the database file and its write-ahead log.
    pub fn db_bytes(&self) -> Vec<u8> {
        let mut raw = std::fs::read(&self.server.db_path).unwrap();
        raw.extend(std::fs::read(self.server.db_path.with_extension("db-wal")).unwrap_or_default());
        raw
    }

    /// Consistent copy of the server database, as an attacker or a backup would take it.
    pub fn snapshot_db(&self, dst: &Path) {
        self.db()
            .execute("VACUUM INTO ?1", [dst.to_str().unwrap()])
            .unwrap();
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

pub fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}
