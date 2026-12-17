//! Encrypted blobs: per-blob DEK, payload under AES-256-GCM, DEK under Umbral to the group key.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    Error, Result,
    cert::{GroupCert, MembershipCert},
    crypto::{self, Capsule, CapsuleFrag, Ed25519SigningKey, UmbralPublicKey, UmbralSecretKey},
    encoding::{Enc, b64},
    error::invalid,
};

const D_BLOB: &str = "cipherloop/v1/blob";
const D_PAYLOAD: &str = "cipherloop/v1/payload";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Blob {
    /// Chosen by the sender; unique within `group` (see [`valid_blob_id`]).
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
    /// Root-signed proof that the sender is a member of `group`.
    pub sender_cert: MembershipCert,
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

/// Maximum length of a blob id in bytes.
pub const MAX_BLOB_ID_LEN: usize = 200;

/// Sender-chosen blob ids are path-like ASCII: 1-200 bytes of `[A-Za-z0-9._/-]`, case-sensitive,
/// without a leading or trailing `/`, empty segments (`//`), or `.`/`..` segments. These rules make
/// ids safe in URL paths without escaping and safe as relative file paths during recovery.
pub fn valid_blob_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_BLOB_ID_LEN
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'/'))
        && id
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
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
            .bytes(&self.payload_sha256)
            .bytes(&self.sender_cert.hash());
        e.finish()
    }

    /// Encrypts `data` for the certificate's group with a fresh DEK and signs it as the
    /// certificate's machine.
    pub fn seal(
        blob_id: &str,
        sender_cert: &MembershipCert,
        sender_sk: &Ed25519SigningKey,
        gpk: &UmbralPublicKey,
        data: &[u8],
    ) -> Result<Blob> {
        if sender_sk.verifying_key().to_bytes() != sender_cert.ed25519_pk {
            return Err(invalid(
                "signing key does not match the membership certificate",
            ));
        }
        let (sender_id, group) = (sender_cert.machine_id.as_str(), sender_cert.group.as_str());
        if !valid_blob_id(blob_id) {
            return Err(invalid(format!("invalid blob id {blob_id:?}")));
        }
        let blob_id = blob_id.to_owned();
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
            sender_cert: sender_cert.clone(),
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

    /// Reader check without a directory: the sender's membership certificate must be signed by
    /// the root, name this blob's group and sender, and not be newer than the reader's view of
    /// the group; the blob must be signed with the certified key.
    pub fn verify_sender_cert(&self, root_pk: &[u8; 32], group_cert: &GroupCert) -> Result<()> {
        let c = &self.sender_cert;
        c.verify(root_pk)?;
        if c.group != self.group || c.machine_id != self.sender_id {
            return Err(invalid("sender certificate does not match the blob"));
        }
        if group_cert.group != self.group {
            return Err(invalid("group certificate does not match the blob"));
        }
        if c.gversion_from > group_cert.gversion {
            return Err(invalid(
                "sender certificate is newer than the known group version",
            ));
        }
        self.verify_sender(&c.ed25519_pk)
    }

    /// Member path: decrypts using a cfrag produced by the server with this member's kfrag.
    pub fn open_reencrypted(
        &self,
        my_sk: &UmbralSecretKey,
        gpk: &UmbralPublicKey,
        kfrag_signing_pk: &UmbralPublicKey,
        cfrag: &[u8],
    ) -> Result<Vec<u8>> {
        let capsule: Capsule = crypto::from_umbral_bytes(&self.capsule, "capsule")?;
        let cfrag: CapsuleFrag = crypto::from_umbral_bytes(cfrag, "cfrag")?;
        let cfrag = cfrag
            .verify(&capsule, kfrag_signing_pk, gpk, &my_sk.public_key())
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
        kfrag_signing_key: UmbralSigner,
        root: Ed25519SigningKey,
        sender: Ed25519SigningKey,
        cert: MembershipCert,
        reader: UmbralSecretKey,
    }

    fn membership(
        root: &Ed25519SigningKey,
        sender: &Ed25519SigningKey,
        group: &str,
    ) -> MembershipCert {
        let mut c = MembershipCert {
            group: group.into(),
            gversion_from: 1,
            machine_id: "m2".into(),
            ed25519_pk: sender.verifying_key().to_bytes(),
            issued_at: 1,
            root_sig: [0; 64],
        };
        c.sign(root);
        c
    }

    fn fixture() -> Fixture {
        let gsk = UmbralSecretKey::random();
        let root = ed25519_generate();
        let sender = ed25519_generate();
        Fixture {
            gpk: gsk.public_key(),
            gsk,
            kfrag_signing_key: UmbralSigner::new(UmbralSecretKey::random()),
            cert: membership(&root, &sender, "ops"),
            root,
            sender,
            reader: UmbralSecretKey::random(),
        }
    }

    fn seal(f: &Fixture, data: &[u8]) -> Blob {
        Blob::seal("reports/2026/q4.pdf", &f.cert, &f.sender, &f.gpk, data).unwrap()
    }

    fn group_cert(f: &Fixture, group: &str, gversion: u64) -> GroupCert {
        let mut c = GroupCert {
            group: group.into(),
            gversion,
            gpk: crypto::umbral_pk_bytes(&f.gpk),
            kfrag_signing_pk: crypto::umbral_pk_bytes(&f.kfrag_signing_key.verifying_key()),
            issued_at: 1,
            root_sig: [0; 64],
        };
        c.sign(&f.root);
        c
    }

    #[test]
    fn blob_id_rules() {
        for ok in [
            "a",
            "Invoice-7",
            "reports/2026/q4.pdf",
            "a_b.c-d",
            "x/...",
            ".hidden",
        ] {
            assert!(valid_blob_id(ok), "{ok} should be valid");
        }
        let long = "a".repeat(MAX_BLOB_ID_LEN + 1);
        for bad in [
            "",
            "/a",
            "a/",
            "a//b",
            "./a",
            "a/../b",
            "..",
            "a b",
            "a%2Fb",
            "a?b",
            "é",
            long.as_str(),
        ] {
            assert!(!valid_blob_id(bad), "{bad:?} should be invalid");
        }
        assert!(valid_blob_id(&"a".repeat(MAX_BLOB_ID_LEN)));
        let f = fixture();
        assert!(Blob::seal("a//b", &f.cert, &f.sender, &f.gpk, b"x").is_err());
        let mut b = seal(&f, b"x");
        b.blob_id = "../escape".into();
        assert!(
            b.verify_sender(&f.sender.verifying_key().to_bytes())
                .is_err()
        );
    }

    #[test]
    fn sender_certificate_checks() {
        let f = fixture();
        let rpk = f.root.verifying_key().to_bytes();
        let blob = seal(&f, b"x");
        blob.verify_sender_cert(&rpk, &group_cert(&f, "ops", 1))
            .unwrap();
        blob.verify_sender_cert(&rpk, &group_cert(&f, "ops", 5))
            .unwrap();

        // Reader's group view is older than the sender's membership.
        assert!(
            blob.verify_sender_cert(&rpk, &group_cert(&f, "ops", 0))
                .is_err()
        );
        // Group certificate for another group.
        assert!(
            blob.verify_sender_cert(&rpk, &group_cert(&f, "billing", 1))
                .is_err()
        );
        // Certificates signed by a different root.
        assert!(
            blob.verify_sender_cert(
                &ed25519_generate().verifying_key().to_bytes(),
                &group_cert(&f, "ops", 1)
            )
            .is_err()
        );

        // A valid certificate for another group cannot be used for an ops blob.
        let billing = membership(&f.root, &f.sender, "billing");
        let mut swapped = blob.clone();
        swapped.sender_cert = billing.clone();
        assert!(
            swapped
                .verify_sender_cert(&rpk, &group_cert(&f, "ops", 1))
                .is_err()
        );
        let billing_blob = Blob::seal("x", &billing, &f.sender, &f.gpk, b"x").unwrap();
        assert!(
            billing_blob
                .verify_sender_cert(&rpk, &group_cert(&f, "ops", 1))
                .is_err()
        );

        // Sealing with a key that does not match the certificate is refused.
        assert!(Blob::seal("x", &f.cert, &ed25519_generate(), &f.gpk, b"x").is_err());
    }

    fn cfrag_for(f: &Fixture, blob: &Blob, reader: &UmbralSecretKey) -> Vec<u8> {
        let kf = generate_kfrag(&f.gsk, &reader.public_key(), &f.kfrag_signing_key);
        let vkf = verify_kfrag(
            &kf,
            &f.kfrag_signing_key.verifying_key(),
            &f.gpk,
            &reader.public_key(),
        )
        .unwrap();
        reencrypt(&blob.capsule, vkf).unwrap()
    }

    #[test]
    fn roundtrip_member_and_recovery() {
        let f = fixture();
        let blob = seal(&f, b"secret data");
        blob.verify_sender(&f.sender.verifying_key().to_bytes())
            .unwrap();
        let cf = cfrag_for(&f, &blob, &f.reader);
        let pt = blob
            .open_reencrypted(&f.reader, &f.gpk, &f.kfrag_signing_key.verifying_key(), &cf)
            .unwrap();
        assert_eq!(pt, b"secret data");
        assert_eq!(blob.open_with_group_secret(&f.gsk).unwrap(), b"secret data");
    }

    #[test]
    fn unique_dek_per_blob() {
        let f = fixture();
        let a = seal(&f, b"same");
        let b = seal(&f, b"same");
        assert_ne!(a.capsule, b.capsule);
        assert_ne!(a.payload, b.payload);
    }

    #[test]
    fn cfrag_for_other_member_is_useless() {
        let f = fixture();
        let blob = seal(&f, b"x");
        let other = UmbralSecretKey::random();
        let cf = cfrag_for(&f, &blob, &other);
        assert!(
            blob.open_reencrypted(&f.reader, &f.gpk, &f.kfrag_signing_key.verifying_key(), &cf)
                .is_err()
        );
    }

    #[test]
    fn cfrag_for_other_capsule_rejected() {
        let f = fixture();
        let a = seal(&f, b"a");
        let b = seal(&f, b"b");
        let cf_b = cfrag_for(&f, &b, &f.reader);
        assert!(
            a.open_reencrypted(
                &f.reader,
                &f.gpk,
                &f.kfrag_signing_key.verifying_key(),
                &cf_b
            )
            .is_err()
        );
    }

    #[test]
    fn tampering_detected() {
        let f = fixture();
        let pk = f.sender.verifying_key().to_bytes();
        let blob = seal(&f, b"payload");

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
