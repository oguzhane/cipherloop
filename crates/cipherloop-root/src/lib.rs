//! Offline root authority: machine registry, groups, manifests, kfrags and disaster recovery.
//!
//! This crate contains no networking code. Its state lives in a single passphrase-encrypted
//! file and leaves the air-gapped host only as signed update packages.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use cipherloop_core::{
    blob::{Blob, valid_blob_id},
    cert::{GroupCert, MembershipCert},
    crypto::{
        self, Ed25519SigningKey, UMBRAL_SEED_LEN, UmbralSecretKey, UmbralSigner, umbral_pk_bytes,
        umbral_sk_from_seed,
    },
    encoding::b64,
    enroll::EnrollRequest,
    leave::LeaveRequest,
    manifest::{
        GroupEntry, KfragEntry, KfragReissue, MachineEntry, MachineStatus, Manifest, UpdatePackage,
        cert_bundle_hash, kfrag_bundle_hash,
    },
    sealed::{self, KdfParams, SealedFile},
    valid_name,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const SIGNER_LABEL: &str = "cipherloop/v1/root-signer";
const GROUP_LABEL: &str = "cipherloop/v1/group";

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Secrets {
    #[serde(with = "b64")]
    root_ed_seed: [u8; 32],
    #[serde(with = "b64")]
    signer_seed: [u8; UMBRAL_SEED_LEN],
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RootGroup {
    /// Seed of the group secret key `gsk`. Never deleted: needed for disaster recovery.
    #[serde(with = "b64")]
    seed: [u8; UMBRAL_SEED_LEN],
    pub share_history: bool,
    pub members: BTreeSet<String>,
}

impl Drop for RootGroup {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// Complete root state, persisted encrypted at rest.
#[derive(Clone, Serialize, Deserialize)]
pub struct RootState {
    secrets: Secrets,
    pub machines: BTreeMap<String, MachineEntry>,
    pub groups: BTreeMap<String, RootGroup>,
    /// Last exported (signed) manifest.
    pub current: Option<Manifest>,
}

/// Result of decrypting one blob during disaster recovery.
#[derive(Debug, Serialize)]
pub struct RecoveredBlob {
    pub blob_id: String,
    pub group: String,
    pub sender_id: String,
    pub status: &'static str,
    #[serde(skip)]
    pub plaintext: Option<Zeroizing<Vec<u8>>>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LeaveOutcome {
    pub group: String,
    pub machine_id: String,
    pub status: &'static str,
}

impl RootState {
    pub fn init() -> Self {
        RootState {
            secrets: Secrets {
                root_ed_seed: crypto::random_bytes(),
                signer_seed: crypto::random_bytes(),
            },
            machines: BTreeMap::new(),
            groups: BTreeMap::new(),
            current: None,
        }
    }

    fn root_signing_key(&self) -> Ed25519SigningKey {
        Ed25519SigningKey::from_bytes(&self.secrets.root_ed_seed)
    }

    fn signer(&self) -> UmbralSigner {
        UmbralSigner::new(
            umbral_sk_from_seed(&self.secrets.signer_seed, SIGNER_LABEL).expect("valid seed"),
        )
    }

    /// The Ed25519 root public key that machines and the server pin.
    pub fn root_public_key(&self) -> [u8; 32] {
        self.root_signing_key().verifying_key().to_bytes()
    }

    /// Group secret key. Only ever used offline (kfrag generation and recovery).
    pub fn group_secret(&self, name: &str) -> Result<UmbralSecretKey> {
        let g = self
            .groups
            .get(name)
            .ok_or_else(|| anyhow!("unknown group {name}"))?;
        Ok(umbral_sk_from_seed(&g.seed, GROUP_LABEL)?)
    }

    pub fn enroll(&mut self, req: &EnrollRequest) -> Result<()> {
        req.verify()?;
        ensure!(
            !self.machines.contains_key(&req.id),
            "machine id {} already exists",
            req.id
        );
        for m in self.machines.values() {
            ensure!(
                m.ed25519_pk != req.ed25519_pk && m.umbral_pk != req.umbral_pk,
                "keys already belong to machine {} ({:?}); keys are never reused",
                m.id,
                m.status
            );
        }
        self.machines.insert(
            req.id.clone(),
            MachineEntry {
                id: req.id.clone(),
                ed25519_pk: req.ed25519_pk,
                umbral_pk: req.umbral_pk.clone(),
                status: MachineStatus::Active,
            },
        );
        Ok(())
    }

    /// Permanently revokes a machine and removes it from every group.
    pub fn revoke(&mut self, id: &str) -> Result<()> {
        let m = self
            .machines
            .get_mut(id)
            .ok_or_else(|| anyhow!("unknown machine {id}"))?;
        ensure!(
            m.status == MachineStatus::Active,
            "machine {id} is already revoked"
        );
        m.status = MachineStatus::Revoked;
        for g in self.groups.values_mut() {
            g.members.remove(id);
        }
        Ok(())
    }

    pub fn group_create(&mut self, name: &str, share_history: bool) -> Result<()> {
        ensure!(valid_name(name), "invalid group name {name:?}");
        ensure!(
            !self.groups.contains_key(name),
            "group {name} already exists"
        );
        self.groups.insert(
            name.to_owned(),
            RootGroup {
                seed: crypto::random_bytes(),
                share_history,
                members: BTreeSet::new(),
            },
        );
        Ok(())
    }

    pub fn group_add(&mut self, name: &str, ids: &[String]) -> Result<()> {
        for id in ids {
            match self.machines.get(id) {
                Some(m) if m.status == MachineStatus::Active => {}
                Some(_) => bail!("machine {id} is revoked"),
                None => bail!("unknown machine {id}"),
            }
        }
        let g = self
            .groups
            .get_mut(name)
            .ok_or_else(|| anyhow!("unknown group {name}"))?;
        g.members.extend(ids.iter().cloned());
        Ok(())
    }

    pub fn group_remove(&mut self, name: &str, ids: &[String]) -> Result<()> {
        let g = self
            .groups
            .get_mut(name)
            .ok_or_else(|| anyhow!("unknown group {name}"))?;
        for id in ids {
            ensure!(
                g.members.remove(id),
                "machine {id} is not a member of {name}"
            );
        }
        Ok(())
    }

    pub fn group_set_history(&mut self, name: &str, on: bool) -> Result<()> {
        let g = self
            .groups
            .get_mut(name)
            .ok_or_else(|| anyhow!("unknown group {name}"))?;
        g.share_history = on;
        Ok(())
    }

    /// Applies member-signed leave requests exported from the server.
    pub fn apply_leaves(&mut self, reqs: &[LeaveRequest]) -> Vec<LeaveOutcome> {
        reqs.iter()
            .map(|r| {
                let status = match self.machines.get(&r.machine_id) {
                    None => "unknown_machine",
                    Some(m) if r.verify(&m.ed25519_pk).is_err() => "bad_signature",
                    Some(_) => match self.groups.get_mut(&r.group) {
                        None => "unknown_group",
                        Some(g) => {
                            if g.members.remove(&r.machine_id) {
                                "removed"
                            } else {
                                "not_a_member"
                            }
                        }
                    },
                };
                LeaveOutcome {
                    group: r.group.clone(),
                    machine_id: r.machine_id.clone(),
                    status,
                }
            })
            .collect()
    }

    fn build_manifest(&self) -> Result<Manifest> {
        let groups = self
            .groups
            .iter()
            .map(|(name, g)| {
                let members: Vec<String> = g.members.iter().cloned().collect();
                // The group version is derived from the last exported manifest: it increases
                // by one whenever members or settings differ from what was published.
                let gversion = match self.current.as_ref().and_then(|c| c.group(name)) {
                    None => 1,
                    Some(p) if p.members != members || p.share_history != g.share_history => {
                        p.gversion + 1
                    }
                    Some(p) => p.gversion,
                };
                Ok(GroupEntry {
                    name: name.clone(),
                    gversion,
                    gpk: umbral_pk_bytes(&self.group_secret(name)?.public_key()),
                    share_history: g.share_history,
                    members,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let (version, prev_hash) = match &self.current {
            Some(c) => (c.version + 1, c.hash()),
            None => (1, [0; 32]),
        };
        Ok(Manifest {
            version,
            prev_hash,
            created_at: cipherloop_core::now_unix(),
            root_umbral_verifying_pk: umbral_pk_bytes(&self.signer().verifying_key()),
            machines: self.machines.values().cloned().collect(),
            groups,
            kfrag_bundle_hash: [0; 32],
            cert_bundle_hash: [0; 32],
            root_sig: [0; 64],
        })
    }

    /// True when the state differs from the last exported manifest.
    pub fn has_pending_changes(&self) -> Result<bool> {
        let Some(cur) = &self.current else {
            return Ok(true);
        };
        let next = self.build_manifest()?;
        Ok(next.machines != cur.machines || next.groups != cur.groups)
    }

    /// Fresh kfrags for every membership of the last exported manifest, for a server whose
    /// local kfrag database was lost. Does not change the root state or the manifest version.
    pub fn reissue_kfrags(&self) -> Result<KfragReissue> {
        let manifest = self
            .current
            .as_ref()
            .ok_or_else(|| anyhow!("nothing exported yet"))?;
        let signer = self.signer();
        let mut kfrags = Vec::new();
        for (group, machine_id) in manifest.memberships() {
            let receiver = crypto::umbral_pk_from(&self.machines[&machine_id].umbral_pk)?;
            kfrags.push(KfragEntry {
                kfrag: crypto::generate_kfrag(&self.group_secret(&group)?, &receiver, &signer),
                group,
                machine_id,
            });
        }
        let mut pkg = KfragReissue {
            manifest_version: manifest.version,
            manifest_hash: manifest.hash(),
            kfrags,
            root_sig: [0; 64],
        };
        pkg.sign(&self.root_signing_key());
        pkg.verify(&self.root_public_key(), manifest)
            .context("self-check of the kfrag reissue failed")?;
        Ok(pkg)
    }

    /// Builds, signs and records the next manifest, plus kfrags for every new membership.
    pub fn export(&mut self) -> Result<UpdatePackage> {
        ensure!(
            self.has_pending_changes()?,
            "no changes since manifest v{}",
            self.version()
        );
        let mut manifest = self.build_manifest()?;
        let prev_members = self
            .current
            .as_ref()
            .map(Manifest::memberships)
            .unwrap_or_default();
        let signer = self.signer();
        let mut kfrags = Vec::new();
        for (group, machine_id) in manifest.memberships().difference(&prev_members) {
            let receiver = crypto::umbral_pk_from(&self.machines[machine_id].umbral_pk)?;
            kfrags.push(KfragEntry {
                group: group.clone(),
                machine_id: machine_id.clone(),
                kfrag: crypto::generate_kfrag(&self.group_secret(group)?, &receiver, &signer),
            });
        }
        let root_sk = self.root_signing_key();
        let now = manifest.created_at;
        let mut group_certs = Vec::new();
        for g in &manifest.groups {
            let prev = self
                .current
                .as_ref()
                .and_then(|c| c.group(&g.name))
                .map(|p| p.gversion);
            if prev != Some(g.gversion) {
                let mut c = GroupCert {
                    group: g.name.clone(),
                    gversion: g.gversion,
                    gpk: g.gpk.clone(),
                    root_umbral_verifying_pk: manifest.root_umbral_verifying_pk.clone(),
                    issued_at: now,
                    root_sig: [0; 64],
                };
                c.sign(&root_sk);
                group_certs.push(c);
            }
        }
        let mut membership_certs = Vec::new();
        for k in &kfrags {
            let mut c = MembershipCert {
                group: k.group.clone(),
                gversion_from: manifest.group(&k.group).expect("group exists").gversion,
                machine_id: k.machine_id.clone(),
                ed25519_pk: self.machines[&k.machine_id].ed25519_pk,
                issued_at: now,
                root_sig: [0; 64],
            };
            c.sign(&root_sk);
            membership_certs.push(c);
        }
        manifest.kfrag_bundle_hash = kfrag_bundle_hash(&kfrags);
        manifest.cert_bundle_hash = cert_bundle_hash(&group_certs, &membership_certs);
        manifest.sign(&root_sk);
        let pkg = UpdatePackage {
            manifest,
            kfrags,
            group_certs,
            membership_certs,
        };
        pkg.verify(&self.root_public_key(), self.current.as_ref())
            .context("self-check of the exported package failed")?;
        self.current = Some(pkg.manifest.clone());
        Ok(pkg)
    }

    pub fn version(&self) -> u64 {
        self.current.as_ref().map_or(0, |m| m.version)
    }

    /// Disaster recovery: decrypts blobs with the group secret keys, no server or member needed.
    pub fn recover(&self, blobs: &[Blob]) -> Vec<RecoveredBlob> {
        blobs
            .iter()
            .map(|b| {
                let mut r = RecoveredBlob {
                    blob_id: b.blob_id.clone(),
                    group: b.group.clone(),
                    sender_id: b.sender_id.clone(),
                    status: "ok",
                    plaintext: None,
                    error: None,
                };
                let Some(sender) = self.machines.get(&b.sender_id) else {
                    r.status = "unknown_sender";
                    return r;
                };
                if let Err(e) = b.verify_sender(&sender.ed25519_pk) {
                    r.status = "bad_signature";
                    r.error = Some(e.to_string());
                    return r;
                }
                let c = &b.sender_cert;
                if c.verify(&self.root_public_key()).is_err()
                    || c.group != b.group
                    || c.machine_id != b.sender_id
                    || c.ed25519_pk != sender.ed25519_pk
                {
                    r.status = "bad_certificate";
                    return r;
                }
                let gsk = match self.group_secret(&b.group) {
                    Ok(k) => k,
                    Err(_) => {
                        r.status = "unknown_group";
                        return r;
                    }
                };
                match b.open_with_group_secret(&gsk) {
                    Ok(pt) => r.plaintext = Some(Zeroizing::new(pt)),
                    Err(e) => {
                        r.status = "decrypt_failed";
                        r.error = Some(e.to_string());
                    }
                }
                r
            })
            .collect()
    }

    // ---------- persistence ----------

    pub fn save(&self, path: &Path, pass: &[u8], kdf: KdfParams) -> Result<()> {
        let json = Zeroizing::new(serde_json::to_vec(self)?);
        let sealed = sealed::seal(pass, &json, kdf)?;
        write_private(path, &serde_json::to_vec_pretty(&sealed)?)
    }

    pub fn load(path: &Path, pass: &[u8]) -> Result<Self> {
        let sealed: SealedFile = serde_json::from_slice(
            &fs::read(path).with_context(|| format!("reading {}", path.display()))?,
        )?;
        let json = sealed::open(pass, &sealed)?;
        Ok(serde_json::from_slice(&json)?)
    }
}

/// Writes a file readable only by the owner, atomically (temp file + rename).
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    // A unique temp name per write, so concurrent writers never share (and clobber) a temp file.
    let tmp = path.with_extension(format!("tmp-{}", hex::encode(crypto::random_bytes::<8>())));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Where `recover` writes a blob: `<out>/<group>/<blob_id>.bin`. Blob ids may contain `/`, which
/// become subdirectories; both parts are re-validated so nothing can escape `out`.
pub fn recovered_path(out: &Path, group: &str, blob_id: &str) -> Result<PathBuf> {
    ensure!(valid_name(group), "invalid group name {group:?}");
    ensure!(valid_blob_id(blob_id), "invalid blob id {blob_id:?}");
    Ok(out.join(group).join(format!("{blob_id}.bin")))
}

/// Filter for disaster-recovery reads.
#[derive(Default)]
pub struct BlobFilter {
    pub group: Option<String>,
    pub ids: Vec<String>,
}

impl BlobFilter {
    pub fn matches(&self, b: &Blob) -> bool {
        self.group.as_ref().is_none_or(|g| g == &b.group)
            && (self.ids.is_empty() || self.ids.contains(&b.blob_id))
    }
}

/// Reads blobs straight from a copy of the server database (columns of the server's `blobs`
/// table, see `cipherloop-server/src/db.rs`).
pub fn read_blobs_from_db(path: &Path, filter: &BlobFilter) -> Result<Vec<Blob>> {
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt = conn.prepare(
        "SELECT blob_id, grp, sender_id, capsule, enc_dek, nonce, payload, payload_sha256,
                sender_sig, sender_cert
         FROM blobs ORDER BY seq",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(RawBlob {
            blob_id: r.get(0)?,
            group: r.get(1)?,
            sender_id: r.get(2)?,
            capsule: r.get(3)?,
            enc_dek: r.get(4)?,
            nonce: r.get(5)?,
            payload: r.get(6)?,
            payload_sha256: r.get(7)?,
            sender_sig: r.get(8)?,
            sender_cert: r.get(9)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        let blob = row?.into_blob()?;
        if filter.matches(&blob) {
            out.push(blob);
        }
    }
    Ok(out)
}

struct RawBlob {
    blob_id: String,
    group: String,
    sender_id: String,
    capsule: Vec<u8>,
    enc_dek: Vec<u8>,
    nonce: Vec<u8>,
    payload: Vec<u8>,
    payload_sha256: Vec<u8>,
    sender_sig: Vec<u8>,
    sender_cert: String,
}

impl RawBlob {
    fn into_blob(self) -> Result<Blob> {
        Ok(Blob {
            blob_id: self.blob_id,
            group: self.group,
            sender_id: self.sender_id,
            capsule: self.capsule,
            enc_dek: self.enc_dek,
            nonce: self
                .nonce
                .try_into()
                .map_err(|_| anyhow!("bad nonce length"))?,
            payload: self.payload,
            payload_sha256: self
                .payload_sha256
                .try_into()
                .map_err(|_| anyhow!("bad hash"))?,
            sender_cert: serde_json::from_str(&self.sender_cert)?,
            sender_sig: self
                .sender_sig
                .try_into()
                .map_err(|_| anyhow!("bad signature"))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipherloop_core::crypto::{UmbralSecretKey, ed25519_generate};

    fn enroll(st: &mut RootState, id: &str) -> (Ed25519SigningKey, UmbralSecretKey) {
        let ed = ed25519_generate();
        let um = UmbralSecretKey::random();
        st.enroll(&EnrollRequest::new(
            id,
            &ed,
            umbral_pk_bytes(&um.public_key()),
        ))
        .unwrap();
        (ed, um)
    }

    #[test]
    fn export_issues_kfrags_only_for_new_memberships() {
        let mut st = RootState::init();
        let p1 = st.export().unwrap();
        assert_eq!(p1.manifest.version, 1);
        assert!(st.export().is_err(), "no changes");

        enroll(&mut st, "m1");
        enroll(&mut st, "m2");
        st.group_create("ops", true).unwrap();
        st.group_add("ops", &["m1".into(), "m2".into()]).unwrap();
        let p2 = st.export().unwrap();
        assert_eq!(p2.kfrags.len(), 2);
        assert_eq!(p2.membership_certs.len(), 2);
        assert_eq!(p2.group_certs.len(), 1);
        assert_eq!(p2.group_certs[0].gversion, 1);
        p2.verify(&st.root_public_key(), Some(&p1.manifest))
            .unwrap();

        st.group_remove("ops", &["m2".into()]).unwrap();
        let p3 = st.export().unwrap();
        assert!(p3.kfrags.is_empty());
        assert!(p3.membership_certs.is_empty());
        assert!(!p3.manifest.is_member("ops", "m2"));
        assert_eq!(p3.manifest.group("ops").unwrap().gversion, 2);
        assert_eq!(p3.group_certs.len(), 1);

        // An unrelated change leaves ops' version and certificate untouched.
        st.group_create("misc", false).unwrap();
        let p4 = st.export().unwrap();
        assert_eq!(p4.manifest.group("ops").unwrap().gversion, 2);
        let certified: Vec<_> = p4.group_certs.iter().map(|c| c.group.as_str()).collect();
        assert_eq!(certified, ["misc"]);

        // Dropping or forging a certificate breaks the package.
        let mut missing = p3.clone();
        missing.group_certs.clear();
        assert!(
            missing
                .verify(&st.root_public_key(), Some(&p2.manifest))
                .is_err()
        );
        let mut forged = p2.clone();
        forged.membership_certs[0].ed25519_pk = ed25519_generate().verifying_key().to_bytes();
        assert!(
            forged
                .verify(&st.root_public_key(), Some(&p1.manifest))
                .is_err()
        );
    }

    #[test]
    fn reissue_covers_current_members_only() {
        let mut st = RootState::init();
        assert!(st.reissue_kfrags().is_err(), "nothing exported yet");
        enroll(&mut st, "m1");
        enroll(&mut st, "m2");
        st.group_create("ops", false).unwrap();
        st.group_add("ops", &["m1".into(), "m2".into()]).unwrap();
        st.export().unwrap();
        st.group_remove("ops", &["m2".into()]).unwrap();
        st.export().unwrap();
        let manifest = st.current.clone().unwrap();
        let r = st.reissue_kfrags().unwrap();
        let who: Vec<_> = r.kfrags.iter().map(|k| k.machine_id.as_str()).collect();
        assert_eq!(who, ["m1"]);
        r.verify(&st.root_public_key(), &manifest).unwrap();
        assert_eq!(
            st.version(),
            manifest.version,
            "reissue doesn't bump the version"
        );

        let mut dropped = r.clone();
        dropped.kfrags.clear();
        assert!(dropped.verify(&st.root_public_key(), &manifest).is_err());
        st.group_add("ops", &["m2".into()]).unwrap();
        st.export().unwrap();
        assert!(
            r.verify(&st.root_public_key(), st.current.as_ref().unwrap())
                .is_err(),
            "bound to a version"
        );
    }

    #[test]
    fn revoked_keys_and_ids_never_reused() {
        let mut st = RootState::init();
        let ed = ed25519_generate();
        let um = UmbralSecretKey::random();
        let req = EnrollRequest::new("m1", &ed, umbral_pk_bytes(&um.public_key()));
        st.enroll(&req).unwrap();
        st.group_create("ops", false).unwrap();
        st.group_add("ops", &["m1".into()]).unwrap();
        st.revoke("m1").unwrap();
        assert!(st.groups["ops"].members.is_empty());
        assert!(st.enroll(&req).is_err());
        let req2 = EnrollRequest::new("m1b", &ed, umbral_pk_bytes(&um.public_key()));
        assert!(st.enroll(&req2).is_err());
        assert!(st.group_add("ops", &["m1".into()]).is_err());
    }

    #[test]
    fn leave_requests_verified() {
        let mut st = RootState::init();
        let (ed1, _) = enroll(&mut st, "m1");
        let (ed2, _) = enroll(&mut st, "m2");
        st.group_create("ops", false).unwrap();
        st.group_add("ops", &["m1".into(), "m2".into()]).unwrap();
        let good = LeaveRequest::new("ops", "m1", 1, &ed1);
        let forged = LeaveRequest::new("ops", "m2", 1, &ed1);
        let out = st.apply_leaves(&[good, forged, LeaveRequest::new("ops", "m2", 1, &ed2)]);
        let statuses: Vec<_> = out.iter().map(|o| o.status).collect();
        assert_eq!(statuses, ["removed", "bad_signature", "removed"]);
    }

    #[test]
    fn recovered_paths_stay_inside_out_dir() {
        let out = Path::new("/r");
        assert_eq!(
            recovered_path(out, "ops", "reports/2026/q4.pdf").unwrap(),
            Path::new("/r/ops/reports/2026/q4.pdf.bin")
        );
        assert!(recovered_path(out, "ops", "../etc/passwd").is_err());
        assert!(recovered_path(out, "ops", "/abs").is_err());
        assert!(recovered_path(out, "../x", "a").is_err());
    }

    #[test]
    fn state_roundtrip_and_recover() {
        let mut st = RootState::init();
        let (ed, _) = enroll(&mut st, "m1");
        st.group_create("ops", false).unwrap();
        st.group_add("ops", &["m1".into()]).unwrap();
        let pkg = st.export().unwrap();
        let gpk = st.group_secret("ops").unwrap().public_key();
        let blob = Blob::seal("dr/1", &pkg.membership_certs[0], &ed, &gpk, b"dr").unwrap();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("root.clr");
        st.save(&path, b"pw", KdfParams::TEST).unwrap();
        assert!(RootState::load(&path, b"bad").is_err());
        let st2 = RootState::load(&path, b"pw").unwrap();
        assert_eq!(st2.root_public_key(), st.root_public_key());

        let mut tampered = blob.clone();
        tampered.payload[0] ^= 1;
        let out = st2.recover(&[blob, tampered]);
        assert_eq!(
            out[0].plaintext.as_deref().map(|v| v.as_slice()),
            Some(&b"dr"[..])
        );
        assert_eq!(out[1].status, "bad_signature");
    }
}
