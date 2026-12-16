use rand::RngCore;
use std::collections::HashMap;
use zeroize::Zeroize;

/// Prefix for all phantom tokens — easily identifiable, never collides with real API key formats.
pub const PHANTOM_PREFIX: &str = "phm_";

/// Length of the random hex portion of a phantom token (32 bytes = 64 hex chars).
const TOKEN_RANDOM_BYTES: usize = 32;

/// A phantom token that replaces a real secret. Contains only the token string, never the real value.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PhantomToken(String);

impl PhantomToken {
    /// Generate a new cryptographically random phantom token.
    pub fn generate() -> Self {
        let mut bytes = vec![0u8; TOKEN_RANDOM_BYTES];
        rand::thread_rng().fill_bytes(&mut bytes);
        let token = format!("{}{}", PHANTOM_PREFIX, hex::encode(&bytes));
        bytes.zeroize();
        Self(token)
    }

    /// Create a PhantomToken from an existing token string.
    /// Returns None if the string doesn't have the phm_ prefix.
    pub fn parse(s: &str) -> Option<Self> {
        if s.starts_with(PHANTOM_PREFIX) {
            Some(Self(s.to_string()))
        } else {
            None
        }
    }

    /// Get the token string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Check if a string looks like a phantom token.
    pub fn is_phantom_token(s: &str) -> bool {
        s.starts_with(PHANTOM_PREFIX)
    }
}

impl std::fmt::Debug for PhantomToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PhantomToken([REDACTED])")
    }
}

impl std::fmt::Display for PhantomToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Mapping from secret names to their phantom tokens.
#[derive(Debug, Default)]
pub struct TokenMap {
    /// secret_name -> phantom_token
    name_to_token: HashMap<String, PhantomToken>,
}

impl TokenMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a mapping. Generates a new phantom token for the given secret name.
    pub fn insert(&mut self, name: String) -> PhantomToken {
        let token = PhantomToken::generate();
        self.name_to_token.insert(name, token.clone());
        token
    }

    /// Insert a mapping with an existing phantom token.
    pub fn insert_with_token(&mut self, name: String, token: PhantomToken) {
        self.name_to_token.insert(name, token);
    }

    /// Get the phantom token for a secret name.
    pub fn get_token(&self, name: &str) -> Option<&PhantomToken> {
        self.name_to_token.get(name)
    }

    /// Get all secret names.
    pub fn secret_names(&self) -> Vec<&str> {
        self.name_to_token.keys().map(|s| s.as_str()).collect()
    }

    /// Number of mappings.
    pub fn len(&self) -> usize {
        self.name_to_token.len()
    }

    /// Whether the map is empty.
    pub fn is_empty(&self) -> bool {
        self.name_to_token.is_empty()
    }

    /// Remove a mapping by secret name.
    pub fn remove(&mut self, name: &str) -> Option<PhantomToken> {
        self.name_to_token.remove(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_phantom_token_generate() {
        let token = PhantomToken::generate();
        assert!(token.as_str().starts_with(PHANTOM_PREFIX));
        // phm_ (4 chars) + 64 hex chars = 68 total
        assert_eq!(token.as_str().len(), 4 + TOKEN_RANDOM_BYTES * 2);
    }

    #[test]
    fn test_phantom_tokens_are_unique() {
        let t1 = PhantomToken::generate();
        let t2 = PhantomToken::generate();
        assert_ne!(t1, t2);
    }

    #[test]
    fn test_is_phantom_token() {
        assert!(PhantomToken::is_phantom_token("phm_abc123"));
        assert!(!PhantomToken::is_phantom_token("sk-abc123"));
        assert!(!PhantomToken::is_phantom_token(""));
    }

    #[test]
    fn test_from_str() {
        assert!(PhantomToken::parse("phm_abc123").is_some());
        assert!(PhantomToken::parse("sk-abc123").is_none());
    }

    #[test]
    fn test_token_map_insert_and_lookup() {
        let mut map = TokenMap::new();
        let token = map.insert("OPENAI_API_KEY".to_string());

        assert_eq!(map.get_token("OPENAI_API_KEY"), Some(&token));
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn test_token_map_remove() {
        let mut map = TokenMap::new();
        let token = map.insert("KEY".to_string());
        let removed = map.remove("KEY");
        assert_eq!(removed.as_ref(), Some(&token));
        assert!(map.is_empty());
        assert!(map.get_token("KEY").is_none());
    }

    #[test]
    fn test_token_map_secret_names() {
        let mut map = TokenMap::new();
        map.insert("A".to_string());
        map.insert("B".to_string());
        let mut names = map.secret_names();
        names.sort();
        assert_eq!(names, vec!["A", "B"]);
    }

    #[test]
    fn generated_tokens_are_lowercase_hex_and_round_trip_through_parse() {
        let token = PhantomToken::generate();
        let body = token.as_str().strip_prefix(PHANTOM_PREFIX).unwrap();
        assert!(body
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let parsed = PhantomToken::parse(token.as_str()).unwrap();
        assert_eq!(parsed, token);
        assert!(parsed.to_string() == token.as_str());
    }

    #[test]
    fn debug_redacts_the_mapping_including_inside_a_map() {
        let mut map = TokenMap::new();
        let token = map.insert("EXAMPLE".into());
        assert!(!format!("{token:?}").contains(token.as_str()));
        assert!(!format!("{map:?}").contains(token.as_str()));
    }

    #[test]
    fn the_prefix_check_is_exact_and_case_sensitive() {
        for not_a_token in [
            "PHM_abc", "Phm_abc", " phm_abc", "xphm_abc", "phm-abc", "phm",
        ] {
            assert!(
                !PhantomToken::is_phantom_token(not_a_token),
                "{not_a_token}"
            );
            assert!(PhantomToken::parse(not_a_token).is_none(), "{not_a_token}");
        }
    }

    #[test]
    fn reinserting_a_name_replaces_its_token_without_growing_the_map() {
        let mut map = TokenMap::new();
        let first = map.insert("API_KEY".to_string());
        let second = map.insert("API_KEY".to_string());
        assert_ne!(first, second, "a fresh token is issued on every insert");
        assert_eq!(map.len(), 1);
        assert_eq!(map.get_token("API_KEY"), Some(&second));
    }

    #[test]
    fn an_existing_token_is_kept_verbatim_and_unknown_names_miss() {
        let mut map = TokenMap::new();
        let existing = PhantomToken::parse("phm_existing").unwrap();
        map.insert_with_token("DB_URL".to_string(), existing.clone());
        assert_eq!(map.get_token("DB_URL"), Some(&existing));
        assert!(
            map.get_token("db_url").is_none(),
            "names are case-sensitive"
        );
        assert!(map.remove("MISSING").is_none());
        assert_eq!(map.len(), 1);
    }
}
