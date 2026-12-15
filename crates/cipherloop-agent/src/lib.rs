//! Machine agent: holds the machine's static keys, verifies manifests, encrypts and decrypts.

use std::{
    fmt, fs,
    path::{Path, PathBuf},
    sync::Mutex,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use cipherloop_core::{
    Error as CoreError,
    blob::{Blob, BlobMeta, GetBlobResponse},
    crypto::{
        self, Ed25519SigningKey, UMBRAL_SEED_LEN, UmbralSecretKey, umbral_pk_bytes,
        umbral_sk_from_seed,
    },
    encoding::b64,
    enroll::EnrollRequest,
    leave::LeaveRequest,
    manifest::{Manifest, UpdatePackage, verify_chain},
    now_unix, request,
    sealed::{self, KdfParams, SealedFile},
    valid_name,
};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MACHINE_LABEL: &str = "cipherloop/v1/machine";
const KEYS_FILE: &str = "keys.json";
const STATE_FILE: &str = "state.json";

/// The machine's static secret keys. Generated on the machine and never exported.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    pub id: String,
    #[serde(with = "b64")]
    ed_seed: [u8; 32],
    #[serde(with = "b64")]
    umbral_seed: [u8; UMBRAL_SEED_LEN],
}

impl Identity {
    pub fn generate(id: &str) -> Result<Self> {
        ensure!(valid_name(id), "invalid machine id {id:?}");
        Ok(Identity {
            id: id.to_owned(),
            ed_seed: crypto::random_bytes(),
            umbral_seed: crypto::random_bytes(),
        })
    }

    pub fn ed_sk(&self) -> Ed25519SigningKey {
        Ed25519SigningKey::from_bytes(&self.ed_seed)
    }

    pub fn umbral_sk(&self) -> UmbralSecretKey {
        umbral_sk_from_seed(&self.umbral_seed, MACHINE_LABEL).expect("valid seed")
    }

    pub fn enroll_request(&self) -> EnrollRequest {
        EnrollRequest::new(
            &self.id,
            &self.ed_sk(),
            umbral_pk_bytes(&self.umbral_sk().public_key()),
        )
    }
}

/// Non-secret local state: server, pinned root key and the last verified manifest.
#[derive(Clone, Serialize, Deserialize)]
pub struct LocalState {
    pub server: String,
    #[serde(with = "b64")]
    pub root_pk: [u8; 32],
    pub last_manifest: Option<Manifest>,
}

/// Non-2xx response from the server.
#[derive(Debug)]
pub struct HttpError {
    pub status: StatusCode,
    pub message: String,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "server returned {}: {}", self.status, self.message)
    }
}

impl std::error::Error for HttpError {}

/// Returns the HTTP status if `e` was caused by a server error response.
pub fn http_status(e: &anyhow::Error) -> Option<StatusCode> {
    e.downcast_ref::<HttpError>().map(|h| h.status)
}

/// A decrypted blob with its server metadata.
pub struct Opened {
    pub blob_id: String,
    pub group: String,
    pub sender_id: String,
    pub seq: u64,
    pub stored_at: u64,
    pub data: Zeroizing<Vec<u8>>,
}

pub struct Agent {
    identity: Identity,
    server: String,
    root_pk: [u8; 32],
    home: Option<PathBuf>,
    last: Mutex<Option<Manifest>>,
    http: reqwest::Client,
}

impl Agent {
    /// In-memory agent (state is not persisted).
    pub fn new(identity: Identity, server: &str, root_pk: [u8; 32]) -> Self {
        Self::build(identity, server, root_pk, None, None)
    }

    fn build(
        identity: Identity,
        server: &str,
        root_pk: [u8; 32],
        home: Option<PathBuf>,
        last: Option<Manifest>,
    ) -> Self {
        Agent {
            identity,
            server: server.trim_end_matches('/').to_owned(),
            root_pk,
            home,
            last: Mutex::new(last),
            http: reqwest::Client::new(),
        }
    }

    /// Creates a new home directory with fresh keys.
    pub fn init(
        home: &Path,
        id: &str,
        server: &str,
        root_pk: [u8; 32],
        pass: Option<&[u8]>,
    ) -> Result<Self> {
        ensure!(
            !home.join(KEYS_FILE).exists(),
            "{} already holds keys",
            home.display()
        );
        fs::create_dir_all(home)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(home, fs::Permissions::from_mode(0o700))?;
        }
        let identity = Identity::generate(id)?;
        let keys = Zeroizing::new(serde_json::to_vec(&identity)?);
        let keys_file = match pass {
            Some(p) => serde_json::to_vec_pretty(&sealed::seal(p, &keys, KdfParams::STRONG)?)?,
            None => keys.to_vec(),
        };
        write_private(&home.join(KEYS_FILE), &keys_file)?;
        let agent = Self::build(identity, server, root_pk, Some(home.to_owned()), None);
        agent.save_state()?;
        Ok(agent)
    }

    /// Loads an agent from its home directory.
    pub fn load(home: &Path, pass: Option<&[u8]>) -> Result<Self> {
        let raw = fs::read(home.join(KEYS_FILE))
            .with_context(|| format!("no keys in {} (run `init` first)", home.display()))?;
        let identity: Identity = match serde_json::from_slice::<SealedFile>(&raw) {
            Ok(sealed) => {
                let p = pass.ok_or_else(|| {
                    anyhow!("keys are encrypted: set CIPHERLOOP_AGENT_PASSPHRASE")
                })?;
                serde_json::from_slice(&sealed::open(p, &sealed)?)?
            }
            Err(_) => serde_json::from_slice(&raw)?,
        };
        let st: LocalState = serde_json::from_slice(&fs::read(home.join(STATE_FILE))?)?;
        Ok(Self::build(
            identity,
            &st.server,
            st.root_pk,
            Some(home.to_owned()),
            st.last_manifest,
        ))
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    pub fn id(&self) -> &str {
        &self.identity.id
    }

    fn save_state(&self) -> Result<()> {
        let Some(home) = &self.home else {
            return Ok(());
        };
        let st = LocalState {
            server: self.server.clone(),
            root_pk: self.root_pk,
            last_manifest: self.last.lock().unwrap().clone(),
        };
        write_private(&home.join(STATE_FILE), &serde_json::to_vec_pretty(&st)?)
    }

    // ---------- HTTP ----------

    async fn send(
        &self,
        method: Method,
        path_and_query: &str,
        body: Vec<u8>,
    ) -> Result<reqwest::Response> {
        let headers = request::sign(
            &self.identity.id,
            &self.identity.ed_sk(),
            method.as_str(),
            path_and_query,
            &body,
            now_unix(),
        );
        let mut rb = self
            .http
            .request(method, format!("{}{}", self.server, path_and_query));
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        if !body.is_empty() {
            rb = rb.header("content-type", "application/json").body(body);
        }
        check(
            rb.send()
                .await
                .with_context(|| format!("connecting to {}", self.server))?,
        )
        .await
    }

    async fn get_json<T: DeserializeOwned>(&self, path_and_query: &str) -> Result<T> {
        Ok(self
            .send(Method::GET, path_and_query, vec![])
            .await?
            .json()
            .await?)
    }

    // ---------- manifest ----------

    /// Fetches the latest manifest and verifies the chain from the last one this machine has
    /// seen. Rejects rollbacks and forks, and persists the new head.
    pub async fn manifest(&self) -> Result<Manifest> {
        let latest: Manifest = self.get_json("/v1/manifest").await?;
        let last = self.last.lock().unwrap().clone();
        let start = match &last {
            Some(l) if latest.version < l.version => {
                return Err(CoreError::Rollback {
                    seen: l.version,
                    got: latest.version,
                }
                .into());
            }
            Some(l) if latest.version == l.version => {
                ensure!(
                    latest.hash() == l.hash(),
                    "manifest fork detected at v{}",
                    l.version
                );
                return Ok(latest);
            }
            Some(l) => l.version + 1,
            None => 1,
        };
        let mut chain = Vec::new();
        for v in start..latest.version {
            chain.push(
                self.get_json::<Manifest>(&format!("/v1/manifest?version={v}"))
                    .await?,
            );
        }
        chain.push(latest.clone());
        verify_chain(&self.root_pk, last.as_ref(), &chain)
            .context("manifest verification failed")?;
        *self.last.lock().unwrap() = Some(latest.clone());
        self.save_state()?;
        Ok(latest)
    }

    // ---------- blobs ----------

    /// Encrypts `data` for `group` and uploads it. Returns the blob id.
    pub async fn put(&self, group: &str, data: &[u8]) -> Result<String> {
        let m = self.manifest().await?;
        let g = m
            .group(group)
            .ok_or_else(|| anyhow!("unknown group {group}"))?;
        ensure!(
            m.is_member(group, self.id()),
            "{} is not a member of {group}",
            self.id()
        );
        let gpk = crypto::umbral_pk_from(&g.gpk)?;
        let blob = Blob::seal(self.id(), &self.identity.ed_sk(), group, &gpk, data)?;
        self.send(Method::POST, "/v1/blobs", serde_json::to_vec(&blob)?)
            .await?;
        Ok(blob.blob_id)
    }

    /// Downloads a blob with a cfrag for this machine, verifies everything and decrypts it.
    pub async fn get(&self, blob_id: &str) -> Result<Opened> {
        let m = self.manifest().await?;
        let resp: GetBlobResponse = self.get_json(&format!("/v1/blobs/{blob_id}")).await?;
        let blob = &resp.blob;
        ensure!(blob.blob_id == blob_id, "server returned a different blob");
        let sender = m
            .machine(&blob.sender_id)
            .ok_or_else(|| anyhow!("blob sender {} is unknown", blob.sender_id))?;
        blob.verify_sender(&sender.ed25519_pk)?;
        let g = m
            .group(&blob.group)
            .ok_or_else(|| anyhow!("unknown group {}", blob.group))?;
        let data = blob.open_reencrypted(
            &self.identity.umbral_sk(),
            &crypto::umbral_pk_from(&g.gpk)?,
            &m.root_verifying_key()?,
            &resp.cfrag,
        )?;
        Ok(Opened {
            blob_id: blob.blob_id.clone(),
            group: blob.group.clone(),
            sender_id: blob.sender_id.clone(),
            seq: resp.seq,
            stored_at: resp.stored_at,
            data: Zeroizing::new(data),
        })
    }

    pub async fn list(&self, group: &str, after: u64, limit: u64) -> Result<Vec<BlobMeta>> {
        self.get_json(&format!(
            "/v1/groups/{group}/blobs?after={after}&limit={limit}"
        ))
        .await
    }

    /// Leaves a group. The server deletes this machine's kfrag immediately.
    pub async fn leave(&self, group: &str) -> Result<()> {
        let req = LeaveRequest::new(group, self.id(), now_unix(), &self.identity.ed_sk());
        self.send(
            Method::POST,
            &format!("/v1/groups/{group}/leave"),
            serde_json::to_vec(&req)?,
        )
        .await?;
        Ok(())
    }

    /// Pending leave requests, to be carried to the root (`group apply-leaves`).
    pub async fn leaves(&self) -> Result<Vec<LeaveRequest>> {
        self.get_json("/v1/leaves").await
    }
}

/// Uploads a root-signed update package (authenticated by the root signature itself).
pub async fn upload_update(server: &str, pkg: &UpdatePackage) -> Result<u64> {
    #[derive(Deserialize)]
    struct Resp {
        version: u64,
    }
    let resp = reqwest::Client::new()
        .post(format!("{}/v1/admin/update", server.trim_end_matches('/')))
        .json(pkg)
        .send()
        .await?;
    Ok(check(resp).await?.json::<Resp>().await?.version)
}

async fn check(resp: reqwest::Response) -> Result<reqwest::Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    #[derive(Deserialize)]
    struct Body {
        error: String,
    }
    let status = resp.status();
    let message = resp
        .json::<Body>()
        .await
        .map(|b| b.error)
        .unwrap_or_default();
    bail!(HttpError { status, message })
}

pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn parse_root_pub(s: &str) -> Result<[u8; 32]> {
    let b = hex::decode(s.trim()).context("root public key must be hex")?;
    b.try_into()
        .map_err(|_| anyhow!("root public key must be 32 bytes"))
}
