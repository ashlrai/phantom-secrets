//! Lowercase-hex SHA-256 rendering for authority-bound identifiers.
//!
//! One implementation of "digest these bytes and render them as hex" so every
//! crate in the authority/broker/runtime subtree renders the same digest shape
//! instead of re-rolling `hex::encode(Sha256::digest(..))` per call site.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

/// Lowercase hex SHA-256 of `bytes` (64 characters).
///
/// Rendered text, not a checked [`crate::Sha256Digest`]: callers that keep the
/// value in a typed field parse it through `Sha256Digest::from_str`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Lowercase hex HMAC-SHA-256 of `parts` under `key`, in order.
///
/// Domain-separated digests bind several inputs; keep the update sequence in
/// one place so every caller authenticates the same layout. `key` may be any
/// length.
pub fn hmac_sha256_hex_parts(key: &[u8], parts: &[&[u8]]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key size");
    for part in parts {
        mac.update(part);
    }
    hex::encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hmac_sha256_hex_parts_matches_rfc4231_case_2_and_concatenates() {
        assert_eq!(
            hmac_sha256_hex_parts(b"Jefe", &[b"what do ya want for nothing?"]),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hmac_sha256_hex_parts(b"k", &[b"ab", b"c"]),
            hmac_sha256_hex_parts(b"k", &[b"abc"])
        );
    }
}
