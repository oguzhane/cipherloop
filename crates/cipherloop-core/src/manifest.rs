//! Root-signed, hash-chained membership manifest and the update package that carries it.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    cert::{GroupCert, MembershipCert},
    crypto::{self, UmbralPublicKey},
    encoding::{Enc, b64},
    error::invalid,
    valid_name,
};

const D_MANIFEST: &str = "cipherloop/v1/manifest";
const D_BUNDLE: &str = "cipherloop/v1/kfrag-bundle";
const D_CERT_BUNDLE: &str = "cipherloop/v1/cert-bundle";
const D_KFRAG_REISSUE: &str = "cipherloop/v1/kfrag-reissue";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MachineStatus {
    Active,
    Revoked,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachineEntry {
    pub id: String,
    #[serde(with = "b64")]
    pub ed25519_pk: [u8; 32],
    #[serde(with = "b64")]
    pub umbral_pk: Vec<u8>,
    pub status: MachineStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupEntry {
    pub name: String,
    /// Starts at 1 and increases whenever `members` or `share_history` change.
    pub gversion: u64,
    #[serde(with = "b64")]
    pub gpk: Vec<u8>,
    pub share_history: bool,
    /// Sorted, unique machine ids.
    pub members: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub version: u64,
    #[serde(with = "b64")]
    pub prev_hash: [u8; 32],
    pub created_at: u64,
    #[serde(with = "b64")]
    pub kfrag_signing_pk: Vec<u8>,
    /// Sorted by id. Revoked machines stay as tombstones forever.
    pub machines: Vec<MachineEntry>,
    /// Sorted by name. Groups are never deleted and their `gpk` never changes.
    pub groups: Vec<GroupEntry>,
    #[serde(with = "b64")]
    pub kfrag_bundle_hash: [u8; 32],
    /// Binds the group and membership certificates issued with this version.
    #[serde(with = "b64")]
    pub cert_bundle_hash: [u8; 32],
    #[serde(with = "b64")]
    pub root_sig: [u8; 64],
}

impl Manifest {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new(D_MANIFEST);
        e.u64(self.version)
            .bytes(&self.prev_hash)
            .u64(self.created_at)
            .bytes(&self.kfrag_signing_pk)
            .u64(self.machines.len() as u64);
        for m in &self.machines {
            e.str(&m.id)
                .bytes(&m.ed25519_pk)
                .bytes(&m.umbral_pk)
                .bool(m.status == MachineStatus::Active);
        }
        e.u64(self.groups.len() as u64);
        for g in &self.groups {
            e.str(&g.name)
                .u64(g.gversion)
                .bytes(&g.gpk)
                .bool(g.share_history)
                .u64(g.members.len() as u64);
            for m in &g.members {
                e.str(m);
            }
        }
        e.bytes(&self.kfrag_bundle_hash)
            .bytes(&self.cert_bundle_hash);
        e.finish()
    }

    /// Chain hash of this manifest (covers every signed field).
    pub fn hash(&self) -> [u8; 32] {
        crypto::sha256(&self.signing_bytes())
    }

    pub fn sign(&mut self, root_sk: &crypto::Ed25519SigningKey) {
        self.root_sig = crypto::ed25519_sign(root_sk, &self.signing_bytes());
    }

    pub fn verify_signature(&self, root_pk: &[u8; 32]) -> Result<()> {
        crypto::ed25519_verify(root_pk, &self.signing_bytes(), &self.root_sig, "manifest")
    }

    pub fn machine(&self, id: &str) -> Option<&MachineEntry> {
        self.machines
            .binary_search_by(|m| m.id.as_str().cmp(id))
            .ok()
            .map(|i| &self.machines[i])
    }

    pub fn group(&self, name: &str) -> Option<&GroupEntry> {
        self.groups
            .binary_search_by(|g| g.name.as_str().cmp(name))
            .ok()
            .map(|i| &self.groups[i])
    }

    pub fn is_member(&self, group: &str, machine: &str) -> bool {
        self.group(group).is_some_and(|g| {
            g.members
                .binary_search_by(|m| m.as_str().cmp(machine))
                .is_ok()
        })
    }

    pub fn kfrag_verifying_key(&self) -> Result<UmbralPublicKey> {
        crypto::umbral_pk_from(&self.kfrag_signing_pk)
    }

    /// Set of `(group, machine)` memberships.
    pub fn memberships(&self) -> BTreeSet<(String, String)> {
        self.groups
            .iter()
            .flat_map(|g| g.members.iter().map(|m| (g.name.clone(), m.clone())))
            .collect()
    }

    /// Structural checks that do not depend on the previous manifest.
    pub fn validate(&self) -> Result<()> {
        if self.version == 0 {
            return Err(invalid("manifest version must start at 1"));
        }
        if self.version == 1 && self.prev_hash != [0u8; 32] {
            return Err(invalid("genesis manifest must have a zero prev_hash"));
        }
        self.kfrag_verifying_key()?;
        let mut ed_keys = BTreeSet::new();
        let mut umbral_keys = BTreeSet::new();
        for w in self.machines.windows(2) {
            if w[0].id >= w[1].id {
                return Err(invalid("machines must be sorted and unique"));
            }
        }
        for m in &self.machines {
            if !valid_name(&m.id) {
                return Err(invalid(format!("invalid machine id {:?}", m.id)));
            }
            crypto::umbral_pk_from(&m.umbral_pk)?;
            if !ed_keys.insert(m.ed25519_pk) || !umbral_keys.insert(m.umbral_pk.clone()) {
                return Err(invalid(format!("machine {} reuses a key", m.id)));
            }
        }
        for w in self.groups.windows(2) {
            if w[0].name >= w[1].name {
                return Err(invalid("groups must be sorted and unique"));
            }
        }
        for g in &self.groups {
            if !valid_name(&g.name) {
                return Err(invalid(format!("invalid group name {:?}", g.name)));
            }
            if g.gversion == 0 {
                return Err(invalid(format!("group {} must have gversion >= 1", g.name)));
            }
            crypto::umbral_pk_from(&g.gpk)?;
            for w in g.members.windows(2) {
                if w[0] >= w[1] {
                    return Err(invalid(format!(
                        "members of {} must be sorted and unique",
                        g.name
                    )));
                }
            }
            for id in &g.members {
                match self.machine(id) {
                    Some(m) if m.status == MachineStatus::Active => {}
                    _ => {
                        return Err(invalid(format!(
                            "group {} lists non-active machine {id}",
                            g.name
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Checks that `self` is a valid successor of `prev`.
    pub fn verify_successor(&self, prev: &Manifest) -> Result<()> {
        if self.version != prev.version + 1 {
            return Err(invalid(format!(
                "expected manifest version {}, got {}",
                prev.version + 1,
                self.version
            )));
        }
        if self.prev_hash != prev.hash() {
            return Err(invalid(
                "manifest prev_hash does not match the previous manifest",
            ));
        }
        if self.kfrag_signing_pk != prev.kfrag_signing_pk {
            return Err(invalid("kfrag signing key changed"));
        }
        for pm in &prev.machines {
            let m = self
                .machine(&pm.id)
                .ok_or_else(|| invalid(format!("machine {} disappeared", pm.id)))?;
            if m.ed25519_pk != pm.ed25519_pk || m.umbral_pk != pm.umbral_pk {
                return Err(invalid(format!("machine {} keys changed", pm.id)));
            }
            if pm.status == MachineStatus::Revoked && m.status != MachineStatus::Revoked {
                return Err(invalid(format!("machine {} cannot be un-revoked", pm.id)));
            }
        }
        for pg in &prev.groups {
            let g = self
                .group(&pg.name)
                .ok_or_else(|| invalid(format!("group {} disappeared", pg.name)))?;
            if g.gpk != pg.gpk {
                return Err(invalid(format!("group {} key changed", pg.name)));
            }
            let changed = g.members != pg.members || g.share_history != pg.share_history;
            let want = if changed {
                pg.gversion + 1
            } else {
                pg.gversion
            };
            if g.gversion != want {
                return Err(invalid(format!(
                    "group {} must have gversion {want}, got {}",
                    g.name, g.gversion
                )));
            }
        }
        for g in &self.groups {
            if prev.group(&g.name).is_none() && g.gversion != 1 {
                return Err(invalid(format!(
                    "new group {} must start at gversion 1",
                    g.name
                )));
            }
        }
        Ok(())
    }

    /// Full verification of one link in the chain: signature, structure and succession.
    pub fn verify_link(&self, root_pk: &[u8; 32], prev: Option<&Manifest>) -> Result<()> {
        self.verify_signature(root_pk)?;
        self.validate()?;
        match prev {
            Some(p) => self.verify_successor(p),
            None if self.version == 1 => Ok(()),
            None => Err(invalid("missing previous manifest")),
        }
    }
}

/// A re-encryption key fragment for one `(group, machine)` membership.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KfragEntry {
    pub group: String,
    pub machine_id: String,
    #[serde(with = "b64")]
    pub kfrag: Vec<u8>,
}

pub fn kfrag_bundle_hash(entries: &[KfragEntry]) -> [u8; 32] {
    let mut e = Enc::new(D_BUNDLE);
    e.u64(entries.len() as u64);
    for k in entries {
        e.str(&k.group).str(&k.machine_id).bytes(&k.kfrag);
    }
    crypto::sha256(&e.finish())
}

pub fn cert_bundle_hash(
    group_certs: &[GroupCert],
    membership_certs: &[MembershipCert],
) -> [u8; 32] {
    let mut e = Enc::new(D_CERT_BUNDLE);
    e.u64(group_certs.len() as u64);
    for c in group_certs {
        e.bytes(&c.hash()).bytes(&c.root_sig);
    }
    e.u64(membership_certs.len() as u64);
    for c in membership_certs {
        e.bytes(&c.hash()).bytes(&c.root_sig);
    }
    crypto::sha256(&e.finish())
}

/// What the root exports and the server applies: the full manifest (for the server only),
/// kfrags and membership certificates for new memberships, and group certificates for groups
/// that are new or changed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdatePackage {
    pub manifest: Manifest,
    /// Sorted by `(group, machine_id)`; exactly the memberships that are new in this version.
    pub kfrags: Vec<KfragEntry>,
    /// Sorted by group; exactly the groups that are new or whose `gversion` changed.
    pub group_certs: Vec<GroupCert>,
    /// Sorted by `(group, machine_id)`; exactly the memberships that are new in this version.
    pub membership_certs: Vec<MembershipCert>,
}

impl UpdatePackage {
    /// Verifies the manifest link and that the kfrag bundle is bound, complete and valid.
    pub fn verify(&self, root_pk: &[u8; 32], prev: Option<&Manifest>) -> Result<()> {
        let m = &self.manifest;
        m.verify_link(root_pk, prev)?;
        if kfrag_bundle_hash(&self.kfrags) != m.kfrag_bundle_hash {
            return Err(invalid("kfrag bundle hash mismatch"));
        }
        for w in self.kfrags.windows(2) {
            if (&w[0].group, &w[0].machine_id) >= (&w[1].group, &w[1].machine_id) {
                return Err(invalid("kfrag bundle must be sorted and unique"));
            }
        }
        let prev_members = prev.map(Manifest::memberships).unwrap_or_default();
        let new_members: BTreeSet<_> = m.memberships().difference(&prev_members).cloned().collect();
        let bundle: BTreeSet<_> = self
            .kfrags
            .iter()
            .map(|k| (k.group.clone(), k.machine_id.clone()))
            .collect();
        if bundle != new_members {
            return Err(invalid(
                "kfrag bundle must cover exactly the new memberships",
            ));
        }
        self.verify_certs(root_pk, prev, &new_members)?;
        let kfrag_signing_pk = m.kfrag_verifying_key()?;
        for k in &self.kfrags {
            let g = m
                .group(&k.group)
                .ok_or_else(|| invalid("kfrag for unknown group"))?;
            let mach = m
                .machine(&k.machine_id)
                .ok_or_else(|| invalid("kfrag for unknown machine"))?;
            crypto::verify_kfrag(
                &k.kfrag,
                &kfrag_signing_pk,
                &crypto::umbral_pk_from(&g.gpk)?,
                &crypto::umbral_pk_from(&mach.umbral_pk)?,
            )?;
        }
        Ok(())
    }

    fn verify_certs(
        &self,
        root_pk: &[u8; 32],
        prev: Option<&Manifest>,
        new_members: &BTreeSet<(String, String)>,
    ) -> Result<()> {
        let m = &self.manifest;
        if cert_bundle_hash(&self.group_certs, &self.membership_certs) != m.cert_bundle_hash {
            return Err(invalid("certificate bundle hash mismatch"));
        }
        for w in self.group_certs.windows(2) {
            if w[0].group >= w[1].group {
                return Err(invalid("group certificates must be sorted and unique"));
            }
        }
        let changed: BTreeSet<&str> = m
            .groups
            .iter()
            .filter(|g| {
                prev.and_then(|p| p.group(&g.name)).map(|pg| pg.gversion) != Some(g.gversion)
            })
            .map(|g| g.name.as_str())
            .collect();
        let certified: BTreeSet<&str> = self.group_certs.iter().map(|c| c.group.as_str()).collect();
        if certified != changed {
            return Err(invalid(
                "group certificates must cover exactly the new or changed groups",
            ));
        }
        for c in &self.group_certs {
            c.verify(root_pk)?;
            let g = m
                .group(&c.group)
                .ok_or_else(|| invalid("group cert for unknown group"))?;
            if c.gversion != g.gversion
                || c.gpk != g.gpk
                || c.kfrag_signing_pk != m.kfrag_signing_pk
            {
                return Err(invalid(format!(
                    "group certificate for {} does not match",
                    c.group
                )));
            }
        }
        for w in self.membership_certs.windows(2) {
            if (&w[0].group, &w[0].machine_id) >= (&w[1].group, &w[1].machine_id) {
                return Err(invalid("membership certificates must be sorted and unique"));
            }
        }
        let certified: BTreeSet<_> = self
            .membership_certs
            .iter()
            .map(|c| (c.group.clone(), c.machine_id.clone()))
            .collect();
        if &certified != new_members {
            return Err(invalid(
                "membership certificates must cover exactly the new memberships",
            ));
        }
        for c in &self.membership_certs {
            c.verify(root_pk)?;
            let g = m
                .group(&c.group)
                .ok_or_else(|| invalid("membership cert for unknown group"))?;
            let mach = m
                .machine(&c.machine_id)
                .ok_or_else(|| invalid("membership cert for unknown machine"))?;
            if c.gversion_from != g.gversion || c.ed25519_pk != mach.ed25519_pk {
                return Err(invalid(format!(
                    "membership certificate for {}/{} does not match",
                    c.group, c.machine_id
                )));
            }
        }
        Ok(())
    }
}

/// Fresh kfrags for every current membership of one manifest version, signed by the root.
///
/// Used when the server's local kfrag database was lost (kfrags are never backed up). It is
/// bound to an exact manifest version and hash, so it can't be replayed after a membership
/// change; the server still stores kfrags only for memberships it considers active, so a
/// member who left (server-side state) does not regain access.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KfragReissue {
    pub manifest_version: u64,
    #[serde(with = "b64")]
    pub manifest_hash: [u8; 32],
    /// Sorted by `(group, machine_id)`; exactly the memberships of that manifest.
    pub kfrags: Vec<KfragEntry>,
    #[serde(with = "b64")]
    pub root_sig: [u8; 64],
}

impl KfragReissue {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new(D_KFRAG_REISSUE);
        e.u64(self.manifest_version)
            .bytes(&self.manifest_hash)
            .bytes(&kfrag_bundle_hash(&self.kfrags));
        e.finish()
    }

    pub fn sign(&mut self, root_sk: &crypto::Ed25519SigningKey) {
        self.root_sig = crypto::ed25519_sign(root_sk, &self.signing_bytes());
    }

    /// Checks the root signature, the binding to `manifest`, exact coverage of its memberships
    /// and every kfrag.
    pub fn verify(&self, root_pk: &[u8; 32], manifest: &Manifest) -> Result<()> {
        crypto::ed25519_verify(
            root_pk,
            &self.signing_bytes(),
            &self.root_sig,
            "kfrag reissue",
        )?;
        if self.manifest_version != manifest.version || self.manifest_hash != manifest.hash() {
            return Err(invalid(format!(
                "kfrag reissue is for manifest v{}, current is v{}",
                self.manifest_version, manifest.version
            )));
        }
        for w in self.kfrags.windows(2) {
            if (&w[0].group, &w[0].machine_id) >= (&w[1].group, &w[1].machine_id) {
                return Err(invalid("reissued kfrags must be sorted and unique"));
            }
        }
        let covered: BTreeSet<_> = self
            .kfrags
            .iter()
            .map(|k| (k.group.clone(), k.machine_id.clone()))
            .collect();
        if covered != manifest.memberships() {
            return Err(invalid(
                "reissued kfrags must cover exactly the manifest's memberships",
            ));
        }
        let kfrag_signing_pk = manifest.kfrag_verifying_key()?;
        for k in &self.kfrags {
            let g = manifest
                .group(&k.group)
                .ok_or_else(|| invalid("kfrag for unknown group"))?;
            let m = manifest
                .machine(&k.machine_id)
                .ok_or_else(|| invalid("kfrag for unknown machine"))?;
            crypto::verify_kfrag(
                &k.kfrag,
                &kfrag_signing_pk,
                &crypto::umbral_pk_from(&g.gpk)?,
                &crypto::umbral_pk_from(&m.umbral_pk)?,
            )?;
        }
        Ok(())
    }
}

/// Verifies `chain[0..]` as consecutive manifests starting after `prev` (or at genesis).
pub fn verify_chain(root_pk: &[u8; 32], prev: Option<&Manifest>, chain: &[Manifest]) -> Result<()> {
    let mut p = prev;
    for m in chain {
        m.verify_link(root_pk, p)?;
        p = Some(m);
    }
    Ok(())
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Decode(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{UmbralSecretKey, UmbralSigner, ed25519_generate, umbral_pk_bytes};

    fn genesis(root: &crypto::Ed25519SigningKey, kfrag_signing_key: &UmbralSigner) -> Manifest {
        let mut m = Manifest {
            version: 1,
            prev_hash: [0; 32],
            created_at: 1,
            kfrag_signing_pk: umbral_pk_bytes(&kfrag_signing_key.verifying_key()),
            machines: vec![],
            groups: vec![],
            kfrag_bundle_hash: kfrag_bundle_hash(&[]),
            cert_bundle_hash: cert_bundle_hash(&[], &[]),
            root_sig: [0; 64],
        };
        m.sign(root);
        m
    }

    #[test]
    fn chain_verification() {
        let root = ed25519_generate();
        let rpk = root.verifying_key().to_bytes();
        let kfrag_signing_key = UmbralSigner::new(UmbralSecretKey::random());
        let g = genesis(&root, &kfrag_signing_key);
        g.verify_link(&rpk, None).unwrap();

        let mut m2 = g.clone();
        m2.version = 2;
        m2.prev_hash = g.hash();
        m2.sign(&root);
        m2.verify_link(&rpk, Some(&g)).unwrap();

        let other = ed25519_generate();
        assert!(
            m2.verify_link(&other.verifying_key().to_bytes(), Some(&g))
                .is_err()
        );

        let mut bad = m2.clone();
        bad.prev_hash = [9; 32];
        bad.sign(&root);
        assert!(bad.verify_link(&rpk, Some(&g)).is_err());

        let mut tampered = m2.clone();
        tampered.created_at = 99;
        assert!(tampered.verify_link(&rpk, Some(&g)).is_err());

        // skipping a version is rejected
        let mut m3 = m2.clone();
        m3.version = 3;
        m3.prev_hash = m2.hash();
        m3.sign(&root);
        assert!(m3.verify_link(&rpk, Some(&g)).is_err());
        verify_chain(&rpk, None, &[g, m2, m3]).unwrap();
    }

    #[test]
    fn non_active_member_rejected() {
        let root = ed25519_generate();
        let kfrag_signing_key = UmbralSigner::new(UmbralSecretKey::random());
        let mut m = genesis(&root, &kfrag_signing_key);
        m.machines.push(MachineEntry {
            id: "m1".into(),
            ed25519_pk: ed25519_generate().verifying_key().to_bytes(),
            umbral_pk: umbral_pk_bytes(&UmbralSecretKey::random().public_key()),
            status: MachineStatus::Revoked,
        });
        m.groups.push(GroupEntry {
            name: "ops".into(),
            gversion: 1,
            gpk: umbral_pk_bytes(&UmbralSecretKey::random().public_key()),
            share_history: false,
            members: vec!["m1".into()],
        });
        assert!(m.validate().is_err());
        m.machines[0].status = MachineStatus::Active;
        m.validate().unwrap();
    }
}
