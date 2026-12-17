//! Thin wrappers around the primitives: Umbral PRE, Ed25519, AES-256-GCM, SHA-256.

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use sha2::{Digest, Sha256};
use umbral_pre::{DefaultDeserialize, DefaultSerialize};

use crate::{Error, Result};

pub use ed25519_dalek::SigningKey as Ed25519SigningKey;
pub use umbral_pre::{
    Capsule, CapsuleFrag, KeyFrag, PublicKey as UmbralPublicKey, SecretKey as UmbralSecretKey,
    Signer as UmbralSigner,
};

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS random number generator unavailable");
    b
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

// ---------- Ed25519 ----------

pub fn ed25519_generate() -> Ed25519SigningKey {
    let seed = zeroize::Zeroizing::new(random_bytes::<32>());
    Ed25519SigningKey::from_bytes(&seed)
}

/// Ed25519 key derived deterministically from a 32-byte seed and a label.
pub fn ed25519_from_seed(seed: &[u8], label: &str) -> Result<Ed25519SigningKey> {
    let f = umbral_pre::SecretKeyFactory::from_secure_randomness(seed)
        .map_err(|e| Error::Decode(format!("seed: {e}")))?;
    let secret = f.make_secret(label.as_bytes());
    let mut sk = zeroize::Zeroizing::new([0u8; 32]);
    sk.copy_from_slice(&secret.as_secret()[..32]);
    Ok(Ed25519SigningKey::from_bytes(&sk))
}

pub fn ed25519_sign(sk: &Ed25519SigningKey, msg: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    sk.sign(msg).to_bytes()
}

pub fn ed25519_verify(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64], what: &'static str) -> Result<()> {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(pk).map_err(|_| Error::BadSignature(what))?;
    let sig = ed25519_dalek::Signature::from_bytes(sig);
    vk.verify_strict(msg, &sig)
        .map_err(|_| Error::BadSignature(what))
}

// ---------- Umbral encodings ----------

pub fn umbral_pk_bytes(pk: &UmbralPublicKey) -> Vec<u8> {
    pk.to_compressed_bytes().to_vec()
}

pub fn umbral_pk_from(b: &[u8]) -> Result<UmbralPublicKey> {
    UmbralPublicKey::try_from_compressed_bytes(b)
        .map_err(|e| Error::Decode(format!("umbral public key: {e}")))
}

/// Size of the seed from which Umbral secret keys are derived.
pub const UMBRAL_SEED_LEN: usize = 32;

/// Umbral secret keys are stored as 32-byte seeds and derived deterministically with a label,
/// because the Umbral crate does not allow importing raw scalar bytes.
pub fn umbral_sk_from_seed(seed: &[u8], label: &str) -> Result<UmbralSecretKey> {
    let f = umbral_pre::SecretKeyFactory::from_secure_randomness(seed)
        .map_err(|e| Error::Decode(format!("umbral seed: {e}")))?;
    Ok(f.make_key(label.as_bytes()))
}

pub fn to_umbral_bytes<T: DefaultSerialize>(v: &T) -> Vec<u8> {
    v.to_bytes()
        .expect("umbral serialization cannot fail")
        .into_vec()
}

pub fn from_umbral_bytes<T: for<'de> DefaultDeserialize<'de>>(b: &[u8], what: &str) -> Result<T> {
    T::from_bytes(b).map_err(|e| Error::Decode(format!("{what}: {e}")))
}

// ---------- Umbral PRE operations ----------

/// Creates a single re-encryption key fragment delegating `gsk` to `receiver` (threshold 1 of 1).
pub fn generate_kfrag(
    gsk: &UmbralSecretKey,
    receiver: &UmbralPublicKey,
    kfrag_signing_key: &UmbralSigner,
) -> Vec<u8> {
    let kfrags = umbral_pre::generate_kfrags(gsk, receiver, kfrag_signing_key, 1, 1, true, true);
    to_umbral_bytes(&kfrags[0].clone().unverify())
}

/// Verifies a kfrag against the kfrag signing key, the group key and the intended receiver.
pub fn verify_kfrag(
    kfrag: &[u8],
    kfrag_signing_pk: &UmbralPublicKey,
    gpk: &UmbralPublicKey,
    receiver: &UmbralPublicKey,
) -> Result<umbral_pre::VerifiedKeyFrag> {
    let kf: KeyFrag = from_umbral_bytes(kfrag, "kfrag")?;
    kf.verify(kfrag_signing_pk, Some(gpk), Some(receiver))
        .map_err(|_| Error::BadSignature("kfrag"))
}

/// Proxy step: re-encrypts a capsule with a verified kfrag. Learns nothing about the DEK.
pub fn reencrypt(capsule: &[u8], kfrag: umbral_pre::VerifiedKeyFrag) -> Result<Vec<u8>> {
    let capsule: Capsule = from_umbral_bytes(capsule, "capsule")?;
    let cfrag = umbral_pre::reencrypt(&capsule, kfrag);
    Ok(to_umbral_bytes(&cfrag.unverify()))
}

// ---------- AES-256-GCM ----------

pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    let c = Aes256Gcm::new_from_slice(key).map_err(|e| Error::Crypto(e.to_string()))?;
    let n = Nonce::try_from(&nonce[..]).map_err(|_| Error::Crypto("nonce".into()))?;
    c.encrypt(&n, Payload { msg: pt, aad })
        .map_err(|_| Error::Crypto("aead seal".into()))
}

pub fn aead_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    let c = Aes256Gcm::new_from_slice(key).map_err(|e| Error::Crypto(e.to_string()))?;
    let n = Nonce::try_from(&nonce[..]).map_err(|_| Error::Crypto("nonce".into()))?;
    c.decrypt(&n, Payload { msg: ct, aad })
        .map_err(|_| Error::Crypto("aead open".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_rejects_wrong_aad() {
        let k = random_bytes::<32>();
        let n = random_bytes::<12>();
        let ct = aead_seal(&k, &n, b"a", b"hello").unwrap();
        assert_eq!(aead_open(&k, &n, b"a", &ct).unwrap(), b"hello");
        assert!(aead_open(&k, &n, b"b", &ct).is_err());
    }

    #[test]
    fn kfrag_bound_to_receiver_and_group() {
        let gsk = UmbralSecretKey::random();
        let gpk = gsk.public_key();
        let other_gpk = UmbralSecretKey::random().public_key();
        let kfrag_signing_key = UmbralSigner::new(UmbralSecretKey::random());
        let bob = UmbralSecretKey::random().public_key();
        let eve = UmbralSecretKey::random().public_key();
        let kf = generate_kfrag(&gsk, &bob, &kfrag_signing_key);
        let vk = kfrag_signing_key.verifying_key();
        assert!(verify_kfrag(&kf, &vk, &gpk, &bob).is_ok());
        assert!(verify_kfrag(&kf, &vk, &gpk, &eve).is_err());
        assert!(verify_kfrag(&kf, &vk, &other_gpk, &bob).is_err());
        let wrong_kfrag_signing_pk = UmbralSigner::new(UmbralSecretKey::random()).verifying_key();
        assert!(verify_kfrag(&kf, &wrong_kfrag_signing_pk, &gpk, &bob).is_err());
    }

    #[test]
    fn umbral_key_derivation() {
        let seed = random_bytes::<UMBRAL_SEED_LEN>();
        let a = umbral_sk_from_seed(&seed, "x").unwrap();
        assert_eq!(
            a.public_key(),
            umbral_sk_from_seed(&seed, "x").unwrap().public_key()
        );
        assert_ne!(
            a.public_key(),
            umbral_sk_from_seed(&seed, "y").unwrap().public_key()
        );
        let pk = umbral_pk_from(&umbral_pk_bytes(&a.public_key())).unwrap();
        assert_eq!(pk, a.public_key());

        let e = ed25519_from_seed(&seed, "x").unwrap().verifying_key();
        assert_eq!(e, ed25519_from_seed(&seed, "x").unwrap().verifying_key());
        assert_ne!(e, ed25519_from_seed(&seed, "y").unwrap().verifying_key());
        assert!(ed25519_from_seed(&seed[..31], "x").is_err());
    }
}
