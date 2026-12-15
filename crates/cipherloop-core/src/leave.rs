//! Member-initiated, portable leave request (verifiable by the server and the offline root).

use serde::{Deserialize, Serialize};

use crate::{
    Result,
    crypto::{self, Ed25519SigningKey},
    encoding::{Enc, b64},
};

const D_LEAVE: &str = "cipherloop/v1/leave";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeaveRequest {
    pub group: String,
    pub machine_id: String,
    pub ts: u64,
    #[serde(with = "b64")]
    pub sig: [u8; 64],
}

impl LeaveRequest {
    fn signing_bytes(group: &str, machine_id: &str, ts: u64) -> Vec<u8> {
        let mut e = Enc::new(D_LEAVE);
        e.str(group).str(machine_id).u64(ts);
        e.finish()
    }

    pub fn new(group: &str, machine_id: &str, ts: u64, sk: &Ed25519SigningKey) -> Self {
        let sig = crypto::ed25519_sign(sk, &Self::signing_bytes(group, machine_id, ts));
        LeaveRequest {
            group: group.into(),
            machine_id: machine_id.into(),
            ts,
            sig,
        }
    }

    pub fn verify(&self, machine_pk: &[u8; 32]) -> Result<()> {
        crypto::ed25519_verify(
            machine_pk,
            &Self::signing_bytes(&self.group, &self.machine_id, self.ts),
            &self.sig,
            "leave request",
        )
    }
}
