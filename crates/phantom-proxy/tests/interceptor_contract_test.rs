//! Public contract of `Interceptor`: what the proxy is allowed to build from a
//! session's secrets. Values here are synthetic fixtures, never real secrets.

use base64::Engine as _;
use phantom_proxy::Interceptor;
use std::collections::HashMap;

const SECRET: &str = "fixture-value-0123456789abcdef";

fn named(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[test]
fn len_counts_session_tokens_and_ignores_named_secrets() {
    let empty = Interceptor::new(HashMap::new());
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);

    // A named secret alone is route-owned, not a session token.
    let named_only = Interceptor::new_with_named(HashMap::new(), named(&[("KEY", SECRET)]));
    assert!(named_only.is_empty());

    let scoped = Interceptor::new_scoped(
        HashMap::from([
            (
                "phm_a".to_string(),
                ("A".to_string(), "va-12345678".to_string()),
            ),
            (
                "phm_b".to_string(),
                ("B".to_string(), "vb-12345678".to_string()),
            ),
        ]),
        HashMap::new(),
    );
    assert!(!scoped.is_empty());
    assert_eq!(scoped.len(), 2);
}

#[test]
fn header_format_substitutes_every_placeholder_and_only_for_known_names() {
    let interceptor = Interceptor::new_with_named(HashMap::new(), named(&[("KEY", SECRET)]));
    assert_eq!(
        interceptor.format_header_for_secret_key("{secret}", "KEY"),
        Some(SECRET.to_string())
    );
    assert_eq!(
        interceptor.format_header_for_secret_key("Token token={secret}; again={secret}", "KEY"),
        Some(format!("Token token={SECRET}; again={SECRET}"))
    );
    // A format with no placeholder carries no secret.
    assert_eq!(
        interceptor.format_header_for_secret_key("static", "KEY"),
        Some("static".to_string())
    );
    assert_eq!(
        interceptor.format_header_for_secret_key("Bearer {secret}", "OTHER"),
        None
    );
}

#[test]
fn a_phantom_token_is_not_a_name_for_header_injection() {
    // Client-visible tokens never resolve to a vault value.
    let interceptor = Interceptor::new_scoped(
        HashMap::from([("phm_a".to_string(), ("KEY".to_string(), SECRET.to_string()))]),
        HashMap::new(),
    );
    assert_eq!(
        interceptor.format_header_for_secret_key("Bearer {secret}", "phm_a"),
        None
    );
    assert_eq!(
        interceptor.format_header_for_secret_key("Bearer {secret}", "KEY"),
        None
    );
}

#[test]
fn basic_auth_round_trips_and_refuses_ambiguous_usernames() {
    let interceptor = Interceptor::new_with_named(HashMap::new(), named(&[("KEY", SECRET)]));
    let value = interceptor
        .format_basic_auth_for_secret_key("acct", "KEY")
        .unwrap();
    let encoded = value.strip_prefix("Basic ").expect("Basic scheme");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .unwrap();
    assert_eq!(decoded, format!("acct:{SECRET}").into_bytes());

    // A colon would shift the user/password split.
    assert!(interceptor
        .format_basic_auth_for_secret_key("a:b", "KEY")
        .is_none());
    assert!(interceptor
        .format_basic_auth_for_secret_key("acct", "NOPE")
        .is_none());
}

#[test]
fn response_scrubber_removes_session_secrets_and_the_injected_derived_value() {
    let interceptor = Interceptor::new_scoped(
        HashMap::from([("phm_a".to_string(), ("KEY".to_string(), SECRET.to_string()))]),
        HashMap::new(),
    );
    let derived = base64::engine::general_purpose::STANDARD.encode(format!("acct:{SECRET}x"));
    let scrubber = interceptor.to_response_scrubber_with_injected(Some(("KEY", &derived)));

    let body = format!("{{\"echo\":\"{SECRET}\",\"auth\":\"{derived}\",\"ok\":true}}");
    let (out, event) = scrubber.scrub_buffered(Some("application/json"), body.as_bytes());
    let out = String::from_utf8(out).unwrap();
    assert!(event.scrubbed);
    assert!(!out.contains(SECRET), "{out}");
    assert!(!out.contains(&derived), "{out}");
    assert!(out.contains("\"ok\":true"), "{out}");
}

#[test]
fn an_empty_injected_value_is_ignored_rather_than_matching_everything() {
    let interceptor = Interceptor::new_scoped(HashMap::new(), HashMap::new());
    let scrubber = interceptor.to_response_scrubber_with_injected(Some(("KEY", "")));
    let (out, event) = scrubber.scrub_buffered(Some("text/plain"), b"plain response");
    assert_eq!(out, b"plain response");
    assert!(!event.scrubbed);
}
