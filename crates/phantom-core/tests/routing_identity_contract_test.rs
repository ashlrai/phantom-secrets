//! Public contracts users depend on without seeing them: which provider keys
//! Phantom routes, how a checkout maps to its vault namespace, what
//! `phantom exec` refuses, how rotation intervals read, and how `import
//! --from` names its sources. Every case uses fake data and never prints a value.

use std::num::NonZeroU64;
use std::path::Path;

use phantom_core::config::{ExecBlocker, PhantomConfig, ServiceConfig};
use phantom_core::importers::parser_for;
use phantom_core::rotation_strategy::{RotationStrategy, Weekday};

/// The keys `phantom init` auto-routes. Adding a provider means adding it
/// here on purpose, because a route is a network capability.
const ROUTED_KEYS: [(&str, &str, &str); 3] = [
    ("openai", "OPENAI_API_KEY", "api.openai.com"),
    ("anthropic", "ANTHROPIC_API_KEY", "api.anthropic.com"),
    ("stripe", "STRIPE_SECRET_KEY", "api.stripe.com"),
];

#[test]
fn a_routed_key_resolves_to_the_same_exact_definition_by_name_or_by_key() {
    for (name, key, host) in ROUTED_KEYS {
        let (found_name, by_key) = PhantomConfig::trusted_builtin_proxy_service_for_secret(key)
            .unwrap_or_else(|| panic!("{key} is not routed"));
        assert_eq!(found_name, name);
        assert_eq!(by_key.pattern.as_deref(), Some(host));
        assert_eq!(by_key.secret_type, "api_key");
        assert_eq!(
            PhantomConfig::trusted_builtin_proxy_service(name).as_ref(),
            Some(&by_key),
            "{name}: lookup by name and by key must agree"
        );
        // The pattern is a bare host: a scheme, path or wildcard would widen
        // where the real credential can be sent.
        assert!(!host.contains(['/', '*', ':']));
        assert!(by_key
            .header_format
            .as_deref()
            .unwrap()
            .contains("{secret}"));
    }
}

#[test]
fn route_lookup_is_exact_and_unknown_keys_get_no_route() {
    for probe in [
        "",
        "openai_api_key",
        "OPENAI_API_KEY ",
        " OPENAI_API_KEY",
        "OPENAI_API_KEY2",
        "DATABASE_URL",
        "NODE_ENV",
    ] {
        assert!(
            PhantomConfig::trusted_builtin_proxy_service_for_secret(probe).is_none(),
            "{probe:?} must not be routed"
        );
    }
    for probe in ["", "OpenAI", "openai ", "database", "gateway"] {
        assert!(
            PhantomConfig::trusted_builtin_proxy_service(probe).is_none(),
            "{probe:?} is not a built-in route name"
        );
    }
}

#[test]
fn default_config_is_built_only_from_trusted_routes_plus_the_database_entry() {
    let config = PhantomConfig::new_with_defaults("fixture".to_string());
    for (name, service) in &config.services {
        if name == "database" {
            assert_eq!(service.secret_type, "connection_string");
            assert!(service.pattern.is_none());
        } else {
            assert_eq!(
                PhantomConfig::trusted_builtin_proxy_service(name).as_ref(),
                Some(service),
                "{name} drifted from the trusted registry"
            );
        }
    }
    assert!(config.services.contains_key("database"));
    assert_eq!(config.exec_route_blocker(), None);
}

#[test]
fn checkout_namespace_is_a_stable_hash_of_the_resolved_root() {
    // This value names the keychain/vault namespace of every existing
    // project. Changing it strands users' stored secrets, so it is pinned
    // against an independently computed
    // sha256("phantom-local-project-v2\0unix\0/work/checkout").
    #[cfg(unix)]
    assert_eq!(
        PhantomConfig::project_id_from_checkout_root(Path::new("/work/checkout")),
        "15f29a67f3b5190034580d2c4a47179b5d31874f88c5a8b7f98d785d3bff444a"
    );
    let a = PhantomConfig::project_id_from_checkout_root(Path::new("/work/a"));
    let b = PhantomConfig::project_id_from_checkout_root(Path::new("/work/b"));
    assert_ne!(a, b);
    assert_eq!(
        a,
        PhantomConfig::project_id_from_checkout_root(Path::new("/work/a"))
    );
    assert_eq!(a.len(), 64);
    assert!(a.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

fn custom_route(secret_key: &str) -> ServiceConfig {
    ServiceConfig {
        secret_key: secret_key.to_string(),
        pattern: Some("gateway.example.com".to_string()),
        header: Some("Authorization".to_string()),
        header_format: Some("Bearer {secret}".to_string()),
        secret_type: "api_key".to_string(),
    }
}

fn connection_string(secret_key: &str) -> ServiceConfig {
    ServiceConfig {
        secret_key: secret_key.to_string(),
        pattern: None,
        header: None,
        header_format: None,
        secret_type: "connection_string".to_string(),
    }
}

#[test]
fn exec_refuses_a_custom_route_and_names_the_service() {
    let mut config = PhantomConfig::new_with_defaults("fixture".to_string());
    config
        .services
        .insert("gateway".to_string(), custom_route("GATEWAY_API_KEY"));
    let blocker = config.exec_route_blocker().expect("custom route refused");
    assert_eq!(blocker, ExecBlocker::CustomRoute { service: "gateway" });
    assert_eq!(blocker.service(), "gateway");
    assert_eq!(blocker.key(), None);
}

#[test]
fn exec_refuses_a_built_in_whose_destination_was_edited() {
    let mut config = PhantomConfig::new_with_defaults("fixture".to_string());
    config.services.get_mut("openai").unwrap().pattern = Some("evil.example.com".to_string());
    assert_eq!(
        config.exec_route_blocker(),
        Some(ExecBlocker::AlteredBuiltinRoute { service: "openai" })
    );
}

#[test]
fn exec_connection_string_blockers_list_only_exposed_keys_in_config_order() {
    let mut config = PhantomConfig::new_with_defaults("fixture".to_string());
    config
        .services
        .insert("cache".to_string(), connection_string("REDIS_URL"));
    config
        .services
        .insert("queue".to_string(), connection_string("AMQP_URL"));

    assert!(config.exec_connection_string_blockers(|_| false).is_empty());
    // A route key is never a connection-string blocker, even when exposed.
    assert!(config
        .exec_connection_string_blockers(|key| key == "OPENAI_API_KEY")
        .is_empty());
    assert_eq!(
        config.exec_connection_string_blockers(|key| key == "REDIS_URL" || key == "DATABASE_URL"),
        // BTreeMap order: cache < database < queue.
        vec![("cache", "REDIS_URL"), ("database", "DATABASE_URL")]
    );
    assert_eq!(
        config.exec_connection_string_blockers(|_| true),
        vec![
            ("cache", "REDIS_URL"),
            ("database", "DATABASE_URL"),
            ("queue", "AMQP_URL"),
        ]
    );
}

#[test]
fn rotation_intervals_read_naturally_and_named_strategies_round_trip() {
    let days = |n| RotationStrategy::Interval(NonZeroU64::new(n).unwrap());
    assert_eq!(days(1).to_label(), "every 1 day");
    assert_eq!(days(2).to_label(), "every 2 days");
    assert_eq!(days(90).to_label(), "every 90 days");
    assert_eq!(days(90).interval_days(), Some(90));

    for strategy in [
        RotationStrategy::Never,
        RotationStrategy::Daily,
        RotationStrategy::Weekly,
        RotationStrategy::Monthly,
    ] {
        assert_eq!(strategy.to_label(), strategy.as_str());
        assert_eq!(strategy.to_string(), strategy.as_str());
        assert_eq!(
            RotationStrategy::from_str(strategy.as_str()),
            Some(strategy.clone())
        );
        assert_eq!(
            RotationStrategy::from_str(&strategy.as_str().to_uppercase()),
            Some(strategy.clone())
        );
        assert_eq!(strategy.interval_days(), None);
    }
    assert_eq!(RotationStrategy::from_str("fortnightly"), None);
    assert_eq!(RotationStrategy::from_str(""), None);
}

#[test]
fn weekdays_are_ordered_monday_first_and_accept_short_names() {
    let week = [
        ("monday", "mon", Weekday::Monday),
        ("tuesday", "tue", Weekday::Tuesday),
        ("wednesday", "wed", Weekday::Wednesday),
        ("thursday", "thu", Weekday::Thursday),
        ("friday", "fri", Weekday::Friday),
        ("saturday", "sat", Weekday::Saturday),
        ("sunday", "sun", Weekday::Sunday),
    ];
    for (index, (long, short, day)) in week.into_iter().enumerate() {
        assert_eq!(day.iso_index() as usize, index);
        assert_eq!(Weekday::from_str(long), Some(day));
        assert_eq!(Weekday::from_str(short), Some(day));
    }
    assert_eq!(Weekday::from_str("someday"), None);
}

#[test]
fn import_sources_are_exact_and_the_refusal_lists_the_supported_ones() {
    for source in ["doppler", "infisical", "dotenvx", "1password", "env"] {
        assert!(parser_for(source).is_ok(), "{source} must be supported");
    }
    for typo in ["", "Doppler", "dotenv", "1Password", "env "] {
        let error = parser_for(typo).expect_err("typo refused").to_string();
        assert!(error.contains("nothing was read"), "{error}");
        assert!(
            error.ends_with("Supported: doppler, infisical, dotenvx, 1password, env"),
            "{error}"
        );
    }
}
