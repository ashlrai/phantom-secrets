//! URL percent-decoding shared by the proxy route guard, the dotenv secret
//! heuristics and the OAuth loopback listener.
//!
//! One decoder keeps those three readers agreeing on what a URL says: the
//! proxy refuses `%2e%2e` by the same rules that `looks_like_secret` uses to
//! see through `?%74oken=...`.

/// Decode `%XX` escapes once, as a lenient server would, and `+` as a space
/// when `plus_as_space` is set (`application/x-www-form-urlencoded` query
/// components; `+` is literal in a path). A malformed or truncated escape is
/// kept literally, so this never fails. The input may be non-UTF-8, so an
/// already-decoded layer can be decoded again.
pub fn decode(bytes: &[u8], plus_as_space: bool) -> Vec<u8> {
    fn hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                match (
                    bytes.get(i + 1).copied().and_then(hex),
                    bytes.get(i + 2).copied().and_then(hex),
                ) {
                    (Some(high), Some(low)) => {
                        out.push(high << 4 | low);
                        i += 3;
                        continue;
                    }
                    _ => out.push(b'%'),
                }
            }
            b'+' if plus_as_space => out.push(b' '),
            byte => out.push(byte),
        }
        i += 1;
    }
    out
}

/// [`decode`] rendered as text, with invalid UTF-8 replaced by U+FFFD.
pub fn decode_lossy(input: &str, plus_as_space: bool) -> String {
    String::from_utf8_lossy(&decode(input.as_bytes(), plus_as_space)).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_escapes_in_either_case() {
        assert_eq!(decode(b"%2e%2E%41", false), b"..A");
        assert_eq!(decode_lossy("a%20b", false), "a b");
    }

    #[test]
    fn plus_is_a_space_only_when_asked() {
        assert_eq!(decode_lossy("a+b%2B", true), "a b+");
        assert_eq!(decode_lossy("a+b%2B", false), "a+b+");
    }

    #[test]
    fn malformed_and_truncated_escapes_stay_literal() {
        assert_eq!(decode(b"%", false), b"%");
        assert_eq!(decode(b"%4", false), b"%4");
        assert_eq!(decode(b"%zz%4g", false), b"%zz%4g");
        assert_eq!(decode(b"x%41%", false), b"xA%");
        // A non-ASCII byte after `%` is not a hex digit.
        assert_eq!(decode("%\u{e9}1".as_bytes(), false), "%\u{e9}1".as_bytes());
    }

    #[test]
    fn decodes_exactly_one_layer() {
        assert_eq!(decode(b"%252e", false), b"%2e");
        assert_eq!(decode(&decode(b"%252e", false), false), b".");
    }

    #[test]
    fn invalid_utf8_is_replaced_in_text_and_kept_in_bytes() {
        assert_eq!(decode(b"%ff", false), [0xff]);
        assert_eq!(decode_lossy("%ff", false), "\u{fffd}");
    }
}
