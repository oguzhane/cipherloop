//! Passphrase-encrypted files (root state, optionally machine keys): Argon2id + AES-256-GCM.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Error, Result, crypto, encoding::b64};

const AAD: &[u8] = b"cipherloop/v1/sealed-file";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Default for long-lived secrets: 64 MiB, 3 passes.
    pub const STRONG: KdfParams = KdfParams {
        m_cost_kib: 64 * 1024,
        t_cost: 3,
        p_cost: 1,
    };
    /// Cheap parameters for tests only.
    pub const TEST: KdfParams = KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedFile {
    pub format: String,
    pub kdf: KdfParams,
    #[serde(with = "b64")]
    pub salt: [u8; 16],
    #[serde(with = "b64")]
    pub nonce: [u8; 12],
    #[serde(with = "b64")]
    pub ciphertext: Vec<u8>,
}

fn derive(pass: &[u8], salt: &[u8; 16], p: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    let params = argon2::Params::new(p.m_cost_kib, p.t_cost, p.p_cost, Some(32))
        .map_err(|e| Error::Crypto(e.to_string()))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    a.hash_password_into(pass, salt, key.as_mut())
        .map_err(|e| Error::Crypto(e.to_string()))?;
    Ok(key)
}

pub fn seal(pass: &[u8], plaintext: &[u8], kdf: KdfParams) -> Result<SealedFile> {
    let salt = crypto::random_bytes::<16>();
    let nonce = crypto::random_bytes::<12>();
    let key = derive(pass, &salt, kdf)?;
    Ok(SealedFile {
        format: "cipherloop-sealed-v1".into(),
        kdf,
        salt,
        nonce,
        ciphertext: crypto::aead_seal(&key, &nonce, AAD, plaintext)?,
    })
}

pub fn open(pass: &[u8], f: &SealedFile) -> Result<Zeroizing<Vec<u8>>> {
    if f.format != "cipherloop-sealed-v1" {
        return Err(Error::Decode("unknown sealed file format".into()));
    }
    let key = derive(pass, &f.salt, f.kdf)?;
    crypto::aead_open(&key, &f.nonce, AAD, &f.ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| Error::Crypto("wrong passphrase or corrupted file".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_roundtrip() {
        let f = seal(b"pw", b"state", KdfParams::TEST).unwrap();
        assert_eq!(open(b"pw", &f).unwrap().as_slice(), b"state");
        assert!(open(b"wrong", &f).is_err());
    }
}
