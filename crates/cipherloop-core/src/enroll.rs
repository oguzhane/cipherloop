//! Machine enrollment request carried from the machine to the air-gapped root.

use serde::{Deserialize, Serialize};

use crate::{
    Result,
    crypto::{self, Ed25519SigningKey},
    encoding::{Enc, b64},
    error::invalid,
    valid_name,
};

const D_ENROLL: &str = "cipherloop/v1/enroll";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollRequest {
    pub id: String,
    #[serde(with = "b64")]
    pub ed25519_pk: [u8; 32],
    #[serde(with = "b64")]
    pub umbral_pk: Vec<u8>,
    /// Self-signature proving possession of the Ed25519 key.
    #[serde(with = "b64")]
    pub sig: [u8; 64],
}

fn signing_bytes(id: &str, ed: &[u8; 32], umbral: &[u8]) -> Vec<u8> {
    let mut e = Enc::new(D_ENROLL);
    e.str(id).bytes(ed).bytes(umbral);
    e.finish()
}

impl EnrollRequest {
    pub fn new(id: &str, ed_sk: &Ed25519SigningKey, umbral_pk: Vec<u8>) -> Self {
        let ed25519_pk = ed_sk.verifying_key().to_bytes();
        let sig = crypto::ed25519_sign(ed_sk, &signing_bytes(id, &ed25519_pk, &umbral_pk));
        EnrollRequest {
            id: id.to_owned(),
            ed25519_pk,
            umbral_pk,
            sig,
        }
    }

    pub fn verify(&self) -> Result<()> {
        if !valid_name(&self.id) {
            return Err(invalid(format!("invalid machine id {:?}", self.id)));
        }
        crypto::umbral_pk_from(&self.umbral_pk)?;
        crypto::ed25519_verify(
            &self.ed25519_pk,
            &signing_bytes(&self.id, &self.ed25519_pk, &self.umbral_pk),
            &self.sig,
            "enroll request",
        )
    }

    /// Short fingerprint operators compare between the machine and the root.
    pub fn fingerprint(&self) -> String {
        key_fingerprint(&self.ed25519_pk, &self.umbral_pk)
    }
}

pub fn key_fingerprint(ed25519_pk: &[u8; 32], umbral_pk: &[u8]) -> String {
    let mut e = Enc::new("cipherloop/v1/fingerprint");
    e.bytes(ed25519_pk).bytes(umbral_pk);
    let h = hex::encode(&crypto::sha256(&e.finish())[..10]);
    h.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{UmbralSecretKey, ed25519_generate, umbral_pk_bytes};

    #[test]
    fn enroll_self_signature() {
        let sk = ed25519_generate();
        let mut r = EnrollRequest::new(
            "m1",
            &sk,
            umbral_pk_bytes(&UmbralSecretKey::random().public_key()),
        );
        r.verify().unwrap();
        r.umbral_pk = umbral_pk_bytes(&UmbralSecretKey::random().public_key());
        assert!(r.verify().is_err(), "swapped key detected");
    }
}
