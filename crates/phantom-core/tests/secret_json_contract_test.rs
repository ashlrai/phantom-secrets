//! Behavior of `parse_secret_map`, the shared decoder for JSON objects of
//! secret values (cloud pull, team blobs, backup restore). It must accept
//! exactly one JSON object of strings and nothing else, and a refusal must not
//! repeat the document it refused.

use phantom_core::secret_json::{parse_secret_map, SecretValue};

#[test]
fn decodes_escapes_unicode_and_empty_values_exactly() {
    let body = r#"{"MULTI":"line1\nline2","QUOTE":"a\"b\\c","UNI":"café 🚀","EMPTY":""}"#;
    let map = parse_secret_map(body.as_bytes()).unwrap();
    assert_eq!(map["MULTI"].as_str(), "line1\nline2");
    assert_eq!(map["QUOTE"].as_str(), "a\"b\\c");
    assert_eq!(map["UNI"].as_str(), "café 🚀");
    assert_eq!(map["EMPTY"].as_str(), "");
    assert_eq!(map.len(), 4);
}

#[test]
fn an_empty_object_is_an_empty_map() {
    assert!(parse_secret_map(b"{}").unwrap().is_empty());
    assert!(parse_secret_map(b" \n{ }\n").unwrap().is_empty());
}

#[test]
fn only_a_single_object_of_strings_is_accepted() {
    for body in [
        &br#"{"A":null}"#[..],
        br#"{"A":true}"#,
        br#"{"A":["x"]}"#,
        br#"{"A":{"B":"x"}}"#,
        br#"["A","x"]"#,
        br#""just a string""#,
        b"null",
        b"",
        b"{",
        br#"{"A":"x"} {"B":"y"}"#,
        br#"{"A":"x"}garbage"#,
        br#"{"A":"unterminated}"#,
        b"{\"A\":\"\xff\xfe\"}",
    ] {
        assert!(
            parse_secret_map(body).is_err(),
            "accepted {:?}",
            String::from_utf8_lossy(body)
        );
    }
}

#[test]
fn a_refusal_never_repeats_the_secret_it_choked_on() {
    let error = parse_secret_map(br#"{"A":"sk-live-abc123","B":7}"#).unwrap_err();
    assert!(!error.to_string().contains("sk-live-abc123"), "{error}");
}

#[test]
fn absurdly_deep_nesting_is_an_error_not_a_crash() {
    let mut body = String::from(r#"{"A":"#);
    body.push_str(&"[".repeat(10_000));
    assert!(parse_secret_map(body.as_bytes()).is_err());
}

#[test]
fn a_secret_value_hands_over_its_plaintext_once() {
    let value: SecretValue = serde_json::from_str(r#""hunter2""#).unwrap();
    assert_eq!(value.into_zeroizing().as_str(), "hunter2");
}
