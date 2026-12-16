//! Shared SHA-256 rendering and constant-time comparison helpers.

use sha2::{Digest, Sha256};

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Compare two byte slices without an early exit on the first differing byte,
/// so the time taken does not reveal how much of a secret-derived value
/// matched. Lengths are not secret: unequal lengths return `false` at once.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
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
    fn constant_time_eq_requires_equal_length_and_bytes() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"phantom", b"phantom"));
        assert!(!constant_time_eq(b"phantom", b"phantoM"));
        assert!(!constant_time_eq(b"Phantom", b"phantom"));
        assert!(!constant_time_eq(b"phantom", b"phantom\0"));
        assert!(!constant_time_eq(b"", b"\0"));
    }
}
