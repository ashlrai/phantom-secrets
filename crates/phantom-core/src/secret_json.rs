//! Zeroizing deserialization of JSON secret values.
//!
//! Every place that decodes a JSON object of secret values (provider pulls,
//! team blobs, backup restore, cloud pull, MCP restore) shares this one
//! wrapper so the plaintext buffer deserialized by `serde_json` is scrubbed
//! when the wrapper is consumed or dropped.

use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

/// A JSON string value that scrubs its buffer on drop.
#[derive(serde::Deserialize)]
pub struct SecretValue(String);

impl SecretValue {
    /// Move the plaintext into a [`Zeroizing`] owner, leaving nothing behind.
    pub fn into_zeroizing(mut self) -> Zeroizing<String> {
        Zeroizing::new(std::mem::take(&mut self.0))
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Parse a JSON object of `name -> string` into zeroizing values.
pub fn parse_secret_map(
    bytes: &[u8],
) -> Result<BTreeMap<String, Zeroizing<String>>, serde_json::Error> {
    let parsed: BTreeMap<String, SecretValue> = serde_json::from_slice(bytes)?;
    Ok(parsed
        .into_iter()
        .map(|(name, value)| (name, value.into_zeroizing()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_object_of_strings() {
        let map = parse_secret_map(br#"{"A":"one","B":""}"#).unwrap();
        assert_eq!(map["A"].as_str(), "one");
        assert_eq!(map["B"].as_str(), "");
    }

    #[test]
    fn rejects_non_string_values() {
        assert!(parse_secret_map(br#"{"A":1}"#).is_err());
        assert!(parse_secret_map(b"[]").is_err());
    }
}
