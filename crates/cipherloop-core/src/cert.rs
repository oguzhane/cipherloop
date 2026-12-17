//! Root-signed certificates handed to members instead of the full manifest.
//!
//! A machine only ever receives the [`GroupCert`]s of groups it belongs to, plus its own
//! [`MembershipCert`]s. A sender attaches its `MembershipCert` to every blob so that readers can
//! verify, without any directory, that the blob was signed by a member of the blob's group.

use serde::{Deserialize, Serialize};

use crate::{
    Result,
    crypto::{self, Ed25519SigningKey},
    encoding::{Enc, b64},
    error::invalid,
    valid_name,
};

const D_GROUP_CERT: &str = "cipherloop/v1/group-cert";
const D_MEMBERSHIP_CERT: &str = "cipherloop/v1/membership-cert";

/// Public parameters of one version of a group.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupCert {
    pub group: String,
    /// Per-group version; increases whenever the group's membership or settings change.
    pub gversion: u64,
    #[serde(with = "b64")]
    pub gpk: Vec<u8>,
    /// Root signer key used to verify cfrags for this group.
    #[serde(with = "b64")]
    pub root_umbral_verifying_pk: Vec<u8>,
    pub issued_at: u64,
    #[serde(with = "b64")]
    pub root_sig: [u8; 64],
}

impl GroupCert {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new(D_GROUP_CERT);
        e.str(&self.group)
            .u64(self.gversion)
            .bytes(&self.gpk)
            .bytes(&self.root_umbral_verifying_pk)
            .u64(self.issued_at);
        e.finish()
    }

    pub fn hash(&self) -> [u8; 32] {
        crypto::sha256(&self.signing_bytes())
    }

    pub fn sign(&mut self, root_sk: &Ed25519SigningKey) {
        self.root_sig = crypto::ed25519_sign(root_sk, &self.signing_bytes());
    }

    pub fn verify(&self, root_pk: &[u8; 32]) -> Result<()> {
        if !valid_name(&self.group) || self.gversion == 0 {
            return Err(invalid("malformed group certificate"));
        }
        crypto::umbral_pk_from(&self.gpk)?;
        crypto::umbral_pk_from(&self.root_umbral_verifying_pk)?;
        crypto::ed25519_verify(root_pk, &self.signing_bytes(), &self.root_sig, "group cert")
    }
}

/// Proof that `machine_id` (with signing key `ed25519_pk`) joined `group` at `gversion_from`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MembershipCert {
    pub group: String,
    pub gversion_from: u64,
    pub machine_id: String,
    #[serde(with = "b64")]
    pub ed25519_pk: [u8; 32],
    pub issued_at: u64,
    #[serde(with = "b64")]
    pub root_sig: [u8; 64],
}

impl MembershipCert {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new(D_MEMBERSHIP_CERT);
        e.str(&self.group)
            .u64(self.gversion_from)
            .str(&self.machine_id)
            .bytes(&self.ed25519_pk)
            .u64(self.issued_at);
        e.finish()
    }

    pub fn hash(&self) -> [u8; 32] {
        crypto::sha256(&self.signing_bytes())
    }

    pub fn sign(&mut self, root_sk: &Ed25519SigningKey) {
        self.root_sig = crypto::ed25519_sign(root_sk, &self.signing_bytes());
    }

    pub fn verify(&self, root_pk: &[u8; 32]) -> Result<()> {
        if !valid_name(&self.group) || !valid_name(&self.machine_id) || self.gversion_from == 0 {
            return Err(invalid("malformed membership certificate"));
        }
        crypto::ed25519_verify(
            root_pk,
            &self.signing_bytes(),
            &self.root_sig,
            "membership cert",
        )
    }
}

/// One of the caller's groups as returned by `GET /v1/me`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MyGroup {
    pub group_cert: GroupCert,
    pub membership_cert: MembershipCert,
}

/// Response of `GET /v1/me`: only the caller's active memberships.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeResponse {
    pub machine_id: String,
    pub groups: Vec<MyGroup>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{UmbralSecretKey, ed25519_generate, umbral_pk_bytes};

    fn group_cert(root: &Ed25519SigningKey) -> GroupCert {
        let mut c = GroupCert {
            group: "ops".into(),
            gversion: 3,
            gpk: umbral_pk_bytes(&UmbralSecretKey::random().public_key()),
            root_umbral_verifying_pk: umbral_pk_bytes(&UmbralSecretKey::random().public_key()),
            issued_at: 10,
            root_sig: [0; 64],
        };
        c.sign(root);
        c
    }

    #[test]
    fn group_cert_signature() {
        let root = ed25519_generate();
        let rpk = root.verifying_key().to_bytes();
        let c = group_cert(&root);
        c.verify(&rpk).unwrap();
        assert!(
            c.verify(&ed25519_generate().verifying_key().to_bytes())
                .is_err()
        );
        let mut t = c.clone();
        t.gversion = 4;
        assert!(t.verify(&rpk).is_err());
        let mut t = c.clone();
        t.gpk = umbral_pk_bytes(&UmbralSecretKey::random().public_key());
        assert!(t.verify(&rpk).is_err());
    }

    #[test]
    fn membership_cert_signature() {
        let root = ed25519_generate();
        let rpk = root.verifying_key().to_bytes();
        let mut c = MembershipCert {
            group: "ops".into(),
            gversion_from: 1,
            machine_id: "m1".into(),
            ed25519_pk: ed25519_generate().verifying_key().to_bytes(),
            issued_at: 10,
            root_sig: [0; 64],
        };
        c.sign(&root);
        c.verify(&rpk).unwrap();
        let mut t = c.clone();
        t.group = "billing".into();
        assert!(t.verify(&rpk).is_err());
        let mut t = c.clone();
        t.ed25519_pk = ed25519_generate().verifying_key().to_bytes();
        assert!(t.verify(&rpk).is_err());
        let mut t = c;
        t.gversion_from = 0;
        assert!(t.verify(&rpk).is_err());
    }
}
