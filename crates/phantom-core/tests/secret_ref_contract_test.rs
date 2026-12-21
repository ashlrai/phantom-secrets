//! Behavior of `secret://NAME` references: the launcher's value-free way to
//! name a stored secret. Anything that merely resembles a reference must fail
//! closed rather than reach a child process as a literal value.

use phantom_core::secret_ref::{SecretRef, SecretRefError, MAX_NAME_LEN, SCHEME};

#[test]
fn names_follow_environment_variable_rules_exactly() {
    for name in ["A", "_", "_9", "openai_api_key", "Mixed_Case_9", "A1B2"] {
        let reference = SecretRef::new(name).unwrap();
        assert_eq!(reference.name(), name);
        assert_eq!(reference.to_string(), format!("{SCHEME}{name}"));
        assert_eq!(
            SecretRef::parse(&reference.to_string()).unwrap().unwrap(),
            reference
        );
    }
}

#[test]
fn lookalike_and_control_characters_are_refused() {
    for name in [
        "9LIVES",
        "A.B",
        "A:B",
        "A\0B",
        "A\tB",
        "A\r",
        "A ",
        " A",
        // Fullwidth and accented letters look canonical but are not ASCII.
        "\u{ff21}BC",
        "CAFÉ",
        "ключ",
        "A\u{200b}",
    ] {
        assert_eq!(
            SecretRef::new(name),
            Err(SecretRefError::InvalidName),
            "{name:?}"
        );
        assert!(
            SecretRef::parse(&format!("{SCHEME}{name}"))
                .unwrap()
                .is_err(),
            "{name:?}"
        );
    }
}

#[test]
fn an_empty_name_is_distinct_from_an_invalid_one() {
    assert_eq!(SecretRef::new(""), Err(SecretRefError::EmptyName));
    assert_eq!(
        SecretRef::parse(SCHEME).unwrap(),
        Err(SecretRefError::EmptyName)
    );
}

#[test]
fn length_limit_counts_bytes_and_is_inclusive() {
    assert!(SecretRef::new(&"A".repeat(MAX_NAME_LEN)).is_ok());
    assert_eq!(
        SecretRef::new(&"A".repeat(MAX_NAME_LEN + 1)),
        Err(SecretRefError::InvalidName)
    );
}

#[test]
fn only_the_exact_lowercase_scheme_marks_a_reference() {
    for value in [
        "secret:/NAME",
        "secrets://NAME",
        "Secret://NAME",
        "SECRET://NAME",
        "x-secret://NAME",
        "\u{feff}secret://NAME",
        "",
    ] {
        assert!(SecretRef::parse(value).is_none(), "{value:?}");
    }
    // Only the prefix is stripped: a second scheme is part of the (invalid) name.
    assert_eq!(
        SecretRef::parse("secret://secret://NAME").unwrap(),
        Err(SecretRefError::InvalidName)
    );
}

#[test]
fn every_refusal_message_is_input_free_and_actionable() {
    for error in [SecretRefError::EmptyName, SecretRefError::InvalidName] {
        let shown = error.to_string();
        assert!(shown.contains("name"), "{shown}");
        assert!(!shown.contains("secret://NAME"));
    }
    assert!(SecretRefError::InvalidName
        .to_string()
        .contains("[A-Za-z_][A-Za-z0-9_]*"));
}
