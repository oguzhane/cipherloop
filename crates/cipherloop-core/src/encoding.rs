//! Canonical, unambiguous byte encoding used for everything that is signed or hashed.
//!
//! Every field is written as a big-endian `u32` length followed by its bytes, and every encoding
//! starts with a domain-separation tag. JSON is only a wire format and is never signed directly.

pub struct Enc(Vec<u8>);

impl Enc {
    pub fn new(domain: &str) -> Self {
        let mut e = Enc(Vec::with_capacity(256));
        e.bytes(domain.as_bytes());
        e
    }

    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        let len = u32::try_from(b.len()).expect("field longer than u32::MAX");
        self.0.extend_from_slice(&len.to_be_bytes());
        self.0.extend_from_slice(b);
        self
    }

    pub fn str(&mut self, s: &str) -> &mut Self {
        self.bytes(s.as_bytes())
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.bytes(&v.to_be_bytes())
    }

    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.bytes(&[u8::from(v)])
    }

    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// Serde helper: byte containers as standard base64 strings.
pub mod b64 {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer, T: AsRef<[u8]>>(v: &T, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v.as_ref()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, T: TryFrom<Vec<u8>>>(
        d: D,
    ) -> Result<T, D::Error> {
        let s = String::deserialize(d)?;
        let v = STANDARD.decode(s).map_err(D::Error::custom)?;
        T::try_from(v).map_err(|_| D::Error::custom("invalid byte length"))
    }
}

pub fn b64_encode(b: &[u8]) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    STANDARD.encode(b)
}

pub fn b64_decode(s: &str) -> crate::Result<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    STANDARD
        .decode(s)
        .map_err(|e| crate::Error::Decode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_boundaries_are_unambiguous() {
        let mut a = Enc::new("d");
        a.str("ab").str("c");
        let mut b = Enc::new("d");
        b.str("a").str("bc");
        assert_ne!(a.finish(), b.finish());
    }

    #[test]
    fn domain_separates() {
        let mut a = Enc::new("x");
        a.str("v");
        let mut b = Enc::new("y");
        b.str("v");
        assert_ne!(a.finish(), b.finish());
    }
}
