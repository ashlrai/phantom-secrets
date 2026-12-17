//! Fresh CSPRNG material for tokens, nonces and one-time keys.
//!
//! One implementation of "fill `N` bytes from the OS-seeded generator" so
//! every token, nonce and ephemeral key in the workspace draws from the same
//! primitive instead of re-rolling `thread_rng` + `fill_bytes` per call site.

use rand::RngCore;
use zeroize::Zeroizing;

/// `N` fresh CSPRNG bytes.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0_u8; N];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
}

/// `N` fresh CSPRNG bytes in a buffer scrubbed on drop, for material that is
/// itself a secret (generated passphrases, local store keys).
pub fn random_bytes_zeroizing<const N: usize>() -> Zeroizing<[u8; N]> {
    Zeroizing::new(random_bytes::<N>())
}

/// Lowercase hex of [`random_bytes`]: a `2 * N`-character token.
pub fn random_hex<const N: usize>() -> String {
    hex::encode(random_bytes::<N>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_bytes_returns_the_requested_width_and_is_fresh() {
        assert_eq!(random_bytes::<12>().len(), 12);
        assert_ne!(random_bytes::<32>(), random_bytes::<32>());
    }

    #[test]
    fn random_hex_is_lowercase_hex_of_twice_the_width() {
        let token = random_hex::<32>();
        assert_eq!(token.len(), 64);
        assert!(token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_ne!(random_hex::<16>(), random_hex::<16>());
    }

    #[test]
    fn random_bytes_zeroizing_wraps_fresh_bytes() {
        let key = random_bytes_zeroizing::<32>();
        assert_eq!(key.as_ref().len(), 32);
        assert_ne!(*key, *random_bytes_zeroizing::<32>());
    }
}
