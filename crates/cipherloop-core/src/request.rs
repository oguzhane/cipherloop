//! Ed25519-signed HTTP requests from machines to the server.

use crate::{
    Result,
    crypto::{self, Ed25519SigningKey},
    encoding::{Enc, b64_decode, b64_encode},
    error::invalid,
};

pub const H_MACHINE: &str = "x-cl-machine";
pub const H_TS: &str = "x-cl-ts";
pub const H_NONCE: &str = "x-cl-nonce";
pub const H_SIG: &str = "x-cl-sig";

/// Maximum accepted clock difference between machine and server, in seconds.
pub const MAX_SKEW_SECS: u64 = 300;
/// How long the server remembers nonces (must exceed 2 * MAX_SKEW_SECS).
pub const NONCE_TTL_SECS: u64 = 900;

const D_REQ: &str = "cipherloop/v1/req";

pub fn signing_bytes(
    method: &str,
    path_and_query: &str,
    body: &[u8],
    ts: u64,
    nonce: &str,
) -> Vec<u8> {
    let mut e = Enc::new(D_REQ);
    e.str(&method.to_ascii_uppercase())
        .str(path_and_query)
        .bytes(&crypto::sha256(body))
        .u64(ts)
        .str(nonce);
    e.finish()
}

/// Returns the four auth headers for a request.
pub fn sign(
    machine_id: &str,
    sk: &Ed25519SigningKey,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    ts: u64,
) -> [(&'static str, String); 4] {
    let nonce = hex::encode(crypto::random_bytes::<16>());
    let sig = crypto::ed25519_sign(sk, &signing_bytes(method, path_and_query, body, ts, &nonce));
    [
        (H_MACHINE, machine_id.to_owned()),
        (H_TS, ts.to_string()),
        (H_NONCE, nonce),
        (H_SIG, b64_encode(&sig)),
    ]
}

/// Parsed auth headers.
pub struct RequestAuth {
    pub machine_id: String,
    pub ts: u64,
    pub nonce: String,
    pub sig: [u8; 64],
}

impl RequestAuth {
    pub fn parse(machine: &str, ts: &str, nonce: &str, sig: &str) -> Result<Self> {
        let ts = ts.parse().map_err(|_| invalid("bad timestamp"))?;
        if nonce.len() != 32 || !nonce.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(invalid("bad nonce"));
        }
        let sig: [u8; 64] = b64_decode(sig)?
            .try_into()
            .map_err(|_| invalid("bad signature length"))?;
        Ok(RequestAuth {
            machine_id: machine.to_owned(),
            ts,
            nonce: nonce.to_owned(),
            sig,
        })
    }

    pub fn verify(
        &self,
        pk: &[u8; 32],
        method: &str,
        path_and_query: &str,
        body: &[u8],
    ) -> Result<()> {
        crypto::ed25519_verify(
            pk,
            &signing_bytes(method, path_and_query, body, self.ts, &self.nonce),
            &self.sig,
            "request",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ed25519_generate;

    #[test]
    fn request_binding() {
        let sk = ed25519_generate();
        let pk = sk.verifying_key().to_bytes();
        let h = sign("m1", &sk, "post", "/v1/blobs", b"body", 100);
        let a = RequestAuth::parse(&h[0].1, &h[1].1, &h[2].1, &h[3].1).unwrap();
        a.verify(&pk, "POST", "/v1/blobs", b"body").unwrap();
        assert!(a.verify(&pk, "POST", "/v1/blobs", b"other").is_err());
        assert!(a.verify(&pk, "GET", "/v1/blobs", b"body").is_err());
        assert!(a.verify(&pk, "POST", "/v1/blobs?x=1", b"body").is_err());
    }
}
