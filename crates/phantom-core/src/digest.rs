//! Shared SHA-256 rendering and constant-time comparison helpers.

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Lowercase hex SHA-256 over `parts` in order.
///
/// Domain-separated digests bind several inputs; keep the update sequence in
/// one place so every caller hashes the same layout.
pub fn sha256_hex_parts(parts: &[&[u8]]) -> String {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part);
    }
    hex::encode(digest.finalize())
}

/// Lowercase hex SHA-256 over `domain` then each name length-prefixed by its
/// big-endian u64 byte length, in order. `domain` keeps same-valued name sets
/// from different features from colliding; pass `b""` for the unlabeled form.
pub fn names_digest(domain: &[u8], names: &[String]) -> String {
    let mut digest = Sha256::new();
    digest.update(domain);
    for name in names {
        digest.update((name.len() as u64).to_be_bytes());
        digest.update(name.as_bytes());
    }
    hex::encode(digest.finalize())
}

/// Raw HMAC-SHA-256 over `parts` concatenated in order, under `key` (any key
/// length).
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key size");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Lowercase hex HMAC-SHA-256 of `data` under `key` (any key length).
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    hex::encode(hmac_sha256_parts(key, &[data]))
}

/// `N` fresh CSPRNG bytes rendered as lowercase hex (`2 * N` characters).
pub fn random_hex<const N: usize>() -> String {
    let mut bytes = [0_u8; N];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Compare two byte slices without an early exit on the first differing byte,
/// so the time taken does not reveal how much of a secret-derived value
/// matched. Lengths are not secret: unequal lengths return `false` at once.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    bool::from(left.ct_eq(right))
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
    fn sha256_hex_parts_matches_single_input_and_order() {
        assert_eq!(sha256_hex_parts(&[]), sha256_hex(b""));
        assert_eq!(sha256_hex_parts(&[b"abc"]), sha256_hex(b"abc"));
        assert_eq!(
            sha256_hex_parts(&[b"domain\0", b"abc"]),
            sha256_hex(b"domain\0abc")
        );
        // Parts concatenate exactly; callers that need boundary safety embed a
        // `\0` domain or use `names_digest`.
        assert_eq!(
            sha256_hex_parts(&[b"a", b"bc"]),
            sha256_hex_parts(&[b"ab", b"c"])
        );
    }

    #[test]
    fn names_digest_is_order_and_boundary_sensitive() {
        let names = |items: &[&str]| {
            items
                .iter()
                .map(|item| item.to_string())
                .collect::<Vec<_>>()
        };
        assert_ne!(
            names_digest(b"", &names(&["AB", "C"])),
            names_digest(b"", &names(&["A", "BC"]))
        );
        assert_ne!(
            names_digest(b"", &names(&["A", "B"])),
            names_digest(b"", &names(&["B", "A"]))
        );
        assert_ne!(
            names_digest(b"v1\0", &names(&["A"])),
            names_digest(b"v2\0", &names(&["A"]))
        );
        // The unlabeled form is exactly SHA-256 over the length-prefixed names.
        assert_eq!(
            names_digest(b"", &names(&["KEY"])),
            sha256_hex_parts(&[&3_u64.to_be_bytes(), b"KEY"])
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

    #[test]
    fn hmac_sha256_parts_equals_the_concatenated_single_input() {
        let whole = hmac_sha256_parts(b"key", &[b"abcdef"]);
        assert_eq!(hmac_sha256_parts(b"key", &[b"abc", b"", b"def"]), whole);
        assert_eq!(hex::encode(whole), hmac_sha256_hex(b"key", b"abcdef"));
    }

    #[test]
    fn hmac_sha256_hex_matches_rfc4231_case_2() {
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn random_hex_is_lowercase_hex_of_double_length_and_fresh() {
        let first = random_hex::<16>();
        assert_eq!(first.len(), 32);
        assert!(first
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_ne!(first, random_hex::<16>());
    }
}
