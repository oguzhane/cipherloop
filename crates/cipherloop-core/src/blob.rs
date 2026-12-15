//! Encrypted blobs: per-blob DEK, payload under AES-256-GCM, DEK under Umbral to the group key.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    Error, Result,
    crypto::{self, Capsule, CapsuleFrag, Ed25519SigningKey, UmbralPublicKey, UmbralSecretKey},
    encoding::{Enc, b64},
    error::invalid,
};

const D_BLOB: &str = "cipherloop/v1/blob";
const D_PAYLOAD: &str = "cipherloop/v1/payload";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Blob {
    /// 32 lowercase hex chars (16 random bytes), chosen by the sender.
    pub blob_id: String,
    pub group: String,
    pub sender_id: String,
    #[serde(with = "b64")]
    pub capsule: Vec<u8>,
    /// The 32-byte DEK encrypted by Umbral under the group public key.
    #[serde(with = "b64")]
    pub enc_dek: Vec<u8>,
    #[serde(with = "b64")]
    pub nonce: [u8; 12],
    #[serde(with = "b64")]
    pub payload: Vec<u8>,
    #[serde(with = "b64")]
    pub payload_sha256: [u8; 32],
    #[serde(with = "b64")]
    pub sender_sig: [u8; 64],
}

/// Server response to a blob read: the blob plus a capsule fragment re-encrypted for the caller.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GetBlobResponse {
    pub blob: Blob,
    pub seq: u64,
    pub stored_at: u64,
    #[serde(with = "b64")]
    pub cfrag: Vec<u8>,
}

/// Blob listing entry (no ciphertext).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlobMeta {
    pub blob_id: String,
    pub group: String,
    pub sender_id: String,
    pub seq: u64,
    pub stored_at: u64,
    pub size: u64,
}

/// Blob export used for disaster recovery by the root.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct BlobExport {
    pub exported_at: u64,
    pub blobs: Vec<Blob>,
}

pub fn valid_blob_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn payload_aad(blob_id: &str, group: &str, sender: &str) -> Vec<u8> {
    let mut e = Enc::new(D_PAYLOAD);
    e.str(blob_id).str(group).str(sender);
    e.finish()
}

impl Blob {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new(D_BLOB);
        e.str(&self.blob_id)
            .str(&self.group)
            .str(&self.sender_id)
            .bytes(&self.capsule)
            .bytes(&self.enc_dek)
            .bytes(&self.nonce)
            .bytes(&self.payload_sha256);
        e.finish()
    }

    /// Encrypts `data` for `group` with a fresh DEK and signs it as `sender_id`.
    pub fn seal(
        sender_id: &str,
        sender_sk: &Ed25519SigningKey,
        group: &str,
        gpk: &UmbralPublicKey,
        data: &[u8],
    ) -> Result<Blob> {
        let blob_id = hex::encode(crypto::random_bytes::<16>());
        let dek = Zeroizing::new(crypto::random_bytes::<32>());
        let (capsule, enc_dek) = umbral_pre::encrypt(gpk, dek.as_slice())
            .map_err(|e| Error::Crypto(format!("umbral encrypt: {e}")))?;
        let nonce = crypto::random_bytes::<12>();
        let payload =
            crypto::aead_seal(&dek, &nonce, &payload_aad(&blob_id, group, sender_id), data)?;
        let mut blob = Blob {
            blob_id,
            group: group.to_owned(),
            sender_id: sender_id.to_owned(),
            capsule: crypto::to_umbral_bytes(&capsule),
            enc_dek: enc_dek.into_vec(),
            nonce,
            payload_sha256: crypto::sha256(&payload),
            payload,
            sender_sig: [0; 64],
        };
        blob.sender_sig = crypto::ed25519_sign(sender_sk, &blob.signing_bytes());
        Ok(blob)
    }

    /// Checks id format, payload hash and the sender's signature.
    pub fn verify_sender(&self, sender_pk: &[u8; 32]) -> Result<()> {
        if !valid_blob_id(&self.blob_id) {
            return Err(invalid("malformed blob id"));
        }
        if crypto::sha256(&self.payload) != self.payload_sha256 {
            return Err(invalid("payload hash mismatch"));
        }
        crypto::ed25519_verify(sender_pk, &self.signing_bytes(), &self.sender_sig, "blob")
    }

    /// Member path: decrypts using a cfrag produced by the server with this member's kfrag.
    pub fn open_reencrypted(
        &self,
        my_sk: &UmbralSecretKey,
        gpk: &UmbralPublicKey,
        root_signer_vk: &UmbralPublicKey,
        cfrag: &[u8],
    ) -> Result<Vec<u8>> {
        let capsule: Capsule = crypto::from_umbral_bytes(&self.capsule, "capsule")?;
        let cfrag: CapsuleFrag = crypto::from_umbral_bytes(cfrag, "cfrag")?;
        let cfrag = cfrag
            .verify(&capsule, root_signer_vk, gpk, &my_sk.public_key())
            .map_err(|_| Error::BadSignature("cfrag"))?;
        let dek = umbral_pre::decrypt_reencrypted(my_sk, gpk, &capsule, [cfrag], &self.enc_dek)
            .map_err(|e| Error::Crypto(format!("umbral decrypt: {e}")))?;
        self.open_payload(&dek)
    }

    /// Disaster-recovery path: decrypts directly with the group secret key (root only).
    pub fn open_with_group_secret(&self, gsk: &UmbralSecretKey) -> Result<Vec<u8>> {
        let capsule: Capsule = crypto::from_umbral_bytes(&self.capsule, "capsule")?;
        let dek = umbral_pre::decrypt_original(gsk, &capsule, &self.enc_dek)
            .map_err(|e| Error::Crypto(format!("umbral decrypt: {e}")))?;
        self.open_payload(&dek)
    }

    fn open_payload(&self, dek: &[u8]) -> Result<Vec<u8>> {
        let dek: Zeroizing<[u8; 32]> = Zeroizing::new(
            dek.try_into()
                .map_err(|_| Error::Crypto("DEK has the wrong length".into()))?,
        );
        if crypto::sha256(&self.payload) != self.payload_sha256 {
            return Err(invalid("payload hash mismatch"));
        }
        crypto::aead_open(
            &dek,
            &self.nonce,
            &payload_aad(&self.blob_id, &self.group, &self.sender_id),
            &self.payload,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{UmbralSigner, ed25519_generate, generate_kfrag, reencrypt, verify_kfrag};

    struct Fixture {
        gsk: UmbralSecretKey,
        gpk: UmbralPublicKey,
        signer: UmbralSigner,
        sender: Ed25519SigningKey,
        reader: UmbralSecretKey,
    }

    fn fixture() -> Fixture {
        let gsk = UmbralSecretKey::random();
        Fixture {
            gpk: gsk.public_key(),
            gsk,
            signer: UmbralSigner::new(UmbralSecretKey::random()),
            sender: ed25519_generate(),
            reader: UmbralSecretKey::random(),
        }
    }

    fn cfrag_for(f: &Fixture, blob: &Blob, reader: &UmbralSecretKey) -> Vec<u8> {
        let kf = generate_kfrag(&f.gsk, &reader.public_key(), &f.signer);
        let vkf =
            verify_kfrag(&kf, &f.signer.verifying_key(), &f.gpk, &reader.public_key()).unwrap();
        reencrypt(&blob.capsule, vkf).unwrap()
    }

    #[test]
    fn roundtrip_member_and_recovery() {
        let f = fixture();
        let blob = Blob::seal("m2", &f.sender, "ops", &f.gpk, b"secret data").unwrap();
        blob.verify_sender(&f.sender.verifying_key().to_bytes())
            .unwrap();
        let cf = cfrag_for(&f, &blob, &f.reader);
        let pt = blob
            .open_reencrypted(&f.reader, &f.gpk, &f.signer.verifying_key(), &cf)
            .unwrap();
        assert_eq!(pt, b"secret data");
        assert_eq!(blob.open_with_group_secret(&f.gsk).unwrap(), b"secret data");
    }

    #[test]
    fn unique_dek_per_blob() {
        let f = fixture();
        let a = Blob::seal("m2", &f.sender, "ops", &f.gpk, b"same").unwrap();
        let b = Blob::seal("m2", &f.sender, "ops", &f.gpk, b"same").unwrap();
        assert_ne!(a.capsule, b.capsule);
        assert_ne!(a.payload, b.payload);
    }

    #[test]
    fn cfrag_for_other_member_is_useless() {
        let f = fixture();
        let blob = Blob::seal("m2", &f.sender, "ops", &f.gpk, b"x").unwrap();
        let other = UmbralSecretKey::random();
        let cf = cfrag_for(&f, &blob, &other);
        assert!(
            blob.open_reencrypted(&f.reader, &f.gpk, &f.signer.verifying_key(), &cf)
                .is_err()
        );
    }

    #[test]
    fn cfrag_for_other_capsule_rejected() {
        let f = fixture();
        let a = Blob::seal("m2", &f.sender, "ops", &f.gpk, b"a").unwrap();
        let b = Blob::seal("m2", &f.sender, "ops", &f.gpk, b"b").unwrap();
        let cf_b = cfrag_for(&f, &b, &f.reader);
        assert!(
            a.open_reencrypted(&f.reader, &f.gpk, &f.signer.verifying_key(), &cf_b)
                .is_err()
        );
    }

    #[test]
    fn tampering_detected() {
        let f = fixture();
        let pk = f.sender.verifying_key().to_bytes();
        let blob = Blob::seal("m2", &f.sender, "ops", &f.gpk, b"payload").unwrap();

        let mut t = blob.clone();
        t.payload[0] ^= 1;
        assert!(t.verify_sender(&pk).is_err());
        assert!(t.open_with_group_secret(&f.gsk).is_err());

        let mut t = blob.clone();
        t.group = "billing".into();
        assert!(t.verify_sender(&pk).is_err());
        assert!(
            t.open_with_group_secret(&f.gsk).is_err(),
            "AAD binds the group"
        );

        let mut t = blob.clone();
        t.enc_dek[0] ^= 1;
        assert!(t.verify_sender(&pk).is_err());
        assert!(t.open_with_group_secret(&f.gsk).is_err());

        let other = ed25519_generate().verifying_key().to_bytes();
        assert!(blob.verify_sender(&other).is_err());

        let wrong_gsk = UmbralSecretKey::random();
        assert!(blob.open_with_group_secret(&wrong_gsk).is_err());
    }
}
