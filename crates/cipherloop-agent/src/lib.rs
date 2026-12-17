//! Machine agent: holds the machine's static keys, verifies root-signed group certificates,
//! encrypts and decrypts.

use std::{
    collections::BTreeMap,
    fmt, fs,
    path::{Path, PathBuf},
    sync::Mutex,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use cipherloop_core::{
    Error as CoreError,
    blob::{Blob, BlobMeta, GetBlobResponse, valid_blob_id},
    cert::{MeResponse, MyGroup},
    crypto::{
        self, Ed25519SigningKey, UMBRAL_SEED_LEN, UmbralSecretKey, umbral_pk_bytes,
        umbral_sk_from_seed,
    },
    encoding::b64,
    enroll::EnrollRequest,
    leave::LeaveRequest,
    manifest::UpdatePackage,
    now_unix, request, valid_name,
};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod keyfile;

pub use keyfile::{AGE_FORMAT, AgeWrap, KeyOptions, terminal_available};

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

/// Highest verified version of one group, used to detect rollback and forks.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeenGroup {
    pub gversion: u64,
    #[serde(with = "b64")]
    pub cert_hash: [u8; 32],
}

/// Non-secret local state: server, pinned root public key and the highest group versions seen.
#[derive(Clone, Serialize, Deserialize)]
pub struct LocalState {
    pub server: String,
    #[serde(with = "b64")]
    pub root_pk: [u8; 32],
    #[serde(default)]
    pub groups: BTreeMap<String, SeenGroup>,
    /// Accept any server TLS certificate (self-signed, expired, another host). Traffic is still
    /// encrypted, but anyone on the network path can impersonate the server.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub insecure_skip_tls_verify: bool,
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
    seen: Mutex<BTreeMap<String, SeenGroup>>,
    insecure_skip_tls_verify: bool,
    http: reqwest::Client,
}

impl Agent {
    /// In-memory agent (state is not persisted) using the platform trust store.
    pub fn new(identity: Identity, server: &str, root_pk: [u8; 32]) -> Self {
        Self::build(identity, server, root_pk, None, BTreeMap::new(), false)
            .expect("an HTTP client with the platform trust store")
    }

    fn build(
        identity: Identity,
        server: &str,
        root_pk: [u8; 32],
        home: Option<PathBuf>,
        seen: BTreeMap<String, SeenGroup>,
        insecure_skip_tls_verify: bool,
    ) -> Result<Self> {
        Ok(Agent {
            identity,
            server: server.trim_end_matches('/').to_owned(),
            root_pk,
            home,
            seen: Mutex::new(seen),
            http: http_client(insecure_skip_tls_verify)?,
            insecure_skip_tls_verify,
        })
    }

    /// Creates a new home directory with fresh keys.
    ///
    /// With `wrap`, the keys are encrypted in memory to the age recipients (for example a
    /// YubiKey) and only ciphertext reaches the disk. A passphrase in `keys` adds a second layer.
    ///
    /// `insecure_skip_tls_verify` accepts any server TLS certificate (see
    /// [`LocalState::insecure_skip_tls_verify`]); it is kept in the agent's state.
    pub fn init(
        home: &Path,
        id: &str,
        server: &str,
        root_pk: [u8; 32],
        keys: &KeyOptions,
        wrap: Option<&AgeWrap>,
        insecure_skip_tls_verify: bool,
    ) -> Result<Self> {
        ensure!(
            !home.join(KEYS_FILE).exists(),
            "{} already holds keys",
            home.display()
        );
        // Encrypt first, so a failure (for example an unplugged YubiKey) leaves nothing behind.
        let identity = Identity::generate(id)?;
        let pass = keys.passphrase.as_deref().map(|p| (p.as_slice(), keys.kdf));
        let keys_file = keyfile::encode(&identity, pass, wrap, keys)?;
        fs::create_dir_all(home)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(home, fs::Permissions::from_mode(0o700))?;
        }
        write_private(&home.join(KEYS_FILE), &keys_file)?;
        let agent = Self::build(
            identity,
            server,
            root_pk,
            Some(home.to_owned()),
            BTreeMap::new(),
            insecure_skip_tls_verify,
        )?;
        agent.save_state()?;
        Ok(agent)
    }

    /// Loads an agent from its home directory, unlocking `keys.json` with `keys`.
    pub fn load(home: &Path, keys: &KeyOptions) -> Result<Self> {
        let identity = load_identity(home, keys)?.identity;
        let st: LocalState = serde_json::from_slice(&fs::read(home.join(STATE_FILE))?)?;
        Self::build(
            identity,
            &st.server,
            st.root_pk,
            Some(home.to_owned()),
            st.groups,
            st.insecure_skip_tls_verify,
        )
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
            groups: self.seen.lock().unwrap().clone(),
            insecure_skip_tls_verify: self.insecure_skip_tls_verify,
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

    // ---------- groups ----------

    /// Fetches this machine's groups and verifies every certificate against the pinned root public key.
    ///
    /// Only the caller's own groups are returned; the machine never sees other groups or member
    /// lists. A group version lower than one already seen (rollback), or the same version with
    /// different content (fork), is rejected. New highs are persisted.
    pub async fn groups(&self) -> Result<Vec<MyGroup>> {
        let me: MeResponse = self.get_json("/v1/me").await?;
        ensure!(
            me.machine_id == self.id(),
            "server answered for another machine"
        );
        let my_pk = self.identity.ed_sk().verifying_key().to_bytes();
        let mut seen = self.seen.lock().unwrap().clone();
        let mut names = std::collections::BTreeSet::new();
        for g in &me.groups {
            let (gc, mc) = (&g.group_cert, &g.membership_cert);
            ensure!(
                names.insert(gc.group.clone()),
                "duplicate group {}",
                gc.group
            );
            gc.verify(&self.root_pk).context("group certificate")?;
            mc.verify(&self.root_pk).context("membership certificate")?;
            ensure!(
                mc.group == gc.group && mc.machine_id == self.id() && mc.ed25519_pk == my_pk,
                "membership certificate for {} is not this machine's",
                gc.group
            );
            ensure!(
                mc.gversion_from <= gc.gversion,
                "membership newer than group {}",
                gc.group
            );
            let hash = gc.hash();
            match seen.get(&gc.group) {
                Some(s) if gc.gversion < s.gversion => {
                    return Err(CoreError::Rollback {
                        seen: s.gversion,
                        got: gc.gversion,
                    })
                    .with_context(|| format!("group {}", gc.group));
                }
                Some(s) if gc.gversion == s.gversion && hash != s.cert_hash => {
                    bail!(
                        "group {} fork detected at version {}",
                        gc.group,
                        gc.gversion
                    );
                }
                _ => {}
            }
            seen.insert(
                gc.group.clone(),
                SeenGroup {
                    gversion: gc.gversion,
                    cert_hash: hash,
                },
            );
        }
        if *self.seen.lock().unwrap() != seen {
            *self.seen.lock().unwrap() = seen;
            self.save_state()?;
        }
        Ok(me.groups)
    }

    async fn my_group(&self, group: &str) -> Result<MyGroup> {
        self.groups()
            .await?
            .into_iter()
            .find(|g| g.group_cert.group == group)
            .ok_or_else(|| anyhow!("{} is not a member of {group}", self.id()))
    }

    // ---------- blobs ----------

    /// Encrypts `data` for `group` under the sender-chosen `blob_id` and uploads it. The id must
    /// not already exist in the group (the server answers 409 otherwise).
    pub async fn put(&self, group: &str, blob_id: &str, data: &[u8]) -> Result<String> {
        ensure!(valid_blob_id(blob_id), "invalid blob id {blob_id:?}");
        let g = self.my_group(group).await?;
        let gpk = crypto::umbral_pk_from(&g.group_cert.gpk)?;
        let blob = Blob::seal(
            blob_id,
            &g.membership_cert,
            &self.identity.ed_sk(),
            &gpk,
            data,
        )?;
        self.send(Method::POST, "/v1/blobs", serde_json::to_vec(&blob)?)
            .await?;
        Ok(blob.blob_id)
    }

    /// Downloads a blob of `group` with a cfrag for this machine, verifies everything and
    /// decrypts it.
    pub async fn get(&self, group: &str, blob_id: &str) -> Result<Opened> {
        ensure!(valid_blob_id(blob_id), "invalid blob id {blob_id:?}");
        let resp: GetBlobResponse = self
            .get_json(&format!("/v1/groups/{group}/blobs/{blob_id}"))
            .await?;
        let blob = &resp.blob;
        ensure!(
            blob.blob_id == blob_id && blob.group == group,
            "server returned a different blob"
        );
        let g = self.my_group(&blob.group).await?;
        blob.verify_sender_cert(&self.root_pk, &g.group_cert)?;
        let data = blob.open_reencrypted(
            &self.identity.umbral_sk(),
            &crypto::umbral_pk_from(&g.group_cert.gpk)?,
            &crypto::umbral_pk_from(&g.group_cert.kfrag_signing_pk)?,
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
}

/// Uploads a root-signed update package (authenticated by the root signature itself).
pub async fn upload_update(server: &str, pkg: &UpdatePackage) -> Result<u64> {
    upload_update_with(server, false, pkg).await
}

/// [`upload_update`], optionally accepting any server TLS certificate.
pub async fn upload_update_with(
    server: &str,
    insecure_skip_tls_verify: bool,
    pkg: &UpdatePackage,
) -> Result<u64> {
    #[derive(Deserialize)]
    struct Resp {
        version: u64,
    }
    let resp = http_client(insecure_skip_tls_verify)?
        .post(format!("{}/v1/admin/update", server.trim_end_matches('/')))
        .json(pkg)
        .send()
        .await?;
    Ok(check(resp).await?.json::<Resp>().await?.version)
}

/// HTTP client for the server: the platform trust store, or with `insecure_skip_tls_verify` any
/// server certificate.
pub fn http_client(insecure_skip_tls_verify: bool) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(insecure_skip_tls_verify)
        .build()
        .context("building the HTTP client")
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

fn load_identity(home: &Path, keys: &KeyOptions) -> Result<keyfile::Decoded> {
    let raw = Zeroizing::new(
        fs::read(home.join(KEYS_FILE))
            .with_context(|| format!("no keys in {} (run `init` first)", home.display()))?,
    );
    keyfile::decode(&raw, keys)
}

/// Result of [`protect_keys`].
pub struct Protected {
    /// The passphrase layer was kept (re-sealed with the same passphrase and cost).
    pub passphrase_kept: bool,
    /// The previous file held the keys in plaintext. Its old disk blocks may survive.
    pub was_plaintext: bool,
}

/// Encrypts an existing `keys.json` to age recipients (for example YubiKeys), replacing any
/// previous age layer and keeping the passphrase layer. The machine identity is unchanged.
pub fn protect_keys(home: &Path, keys: &KeyOptions, wrap: &AgeWrap) -> Result<Protected> {
    ensure!(
        !wrap.is_empty(),
        "give at least one --age-identity or --age-recipient"
    );
    let decoded = load_identity(home, keys)?;
    let pass = match decoded.passphrase_kdf {
        Some(kdf) => Some((
            keys.passphrase
                .as_deref()
                .map(Vec::as_slice)
                .ok_or_else(|| anyhow!("keys are encrypted: set CIPHERLOOP_AGENT_PASSPHRASE"))?,
            kdf,
        )),
        None => None,
    };
    let file = keyfile::encode(&decoded.identity, pass, Some(wrap), keys)?;
    write_private(&home.join(KEYS_FILE), &file)?;
    Ok(Protected {
        passphrase_kept: pass.is_some(),
        was_plaintext: !decoded.age && decoded.passphrase_kdf.is_none(),
    })
}

/// Keeps decrypted keys out of crash dumps: no core files and, on Linux, no ptrace or
/// `/proc/<pid>/mem` access by other processes of the same user.
pub fn disable_core_dumps() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: plain system calls with a valid, fully initialised argument.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        #[cfg(target_os = "linux")]
        {
            // SAFETY: as above; PR_SET_DUMPABLE takes one integer argument.
            if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    // A unique temp name per write, so concurrent writers never share (and clobber) a temp file.
    let tmp = path.with_extension(format!("tmp-{}", hex::encode(crypto::random_bytes::<8>())));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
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

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn core_dumps_are_disabled() {
        super::disable_core_dumps().unwrap();
        let mut lim = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: valid pointer to an initialised rlimit.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) }, 0);
        assert_eq!((lim.rlim_cur, lim.rlim_max), (0, 0));
        #[cfg(target_os = "linux")]
        {
            // SAFETY: PR_GET_DUMPABLE takes no further arguments.
            assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 0);
        }
    }
}
