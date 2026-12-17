//! Behavior of `dotenv_ignore_state`: would Git keep the root dotenv file out
//! of a commit, given a `.gitignore` body? Wrong answers either warn about safe
//! projects or pass projects whose secrets Git would commit.

use phantom_core::gitignore::{dotenv_ignore_state, DotenvIgnore};

fn state(body: &str) -> DotenvIgnore {
    dotenv_ignore_state(body, ".env")
}

#[test]
fn an_empty_or_comment_only_file_covers_nothing() {
    for body in ["", "\n", "# .env\n", "   \n\n# only comments\n"] {
        assert_eq!(state(body), DotenvIgnore::NotCovered, "{body:?}");
    }
}

#[test]
fn rules_for_other_files_never_cover_the_dotenv() {
    for body in [
        ".env.local\n",
        ".envrc\n",
        "env\n",
        "*.log\n",
        "config/.env\n",
        ".env/\n",
    ] {
        assert_eq!(state(body), DotenvIgnore::NotCovered, "{body:?}");
    }
}

#[test]
fn the_last_matching_rule_wins_in_both_directions() {
    assert_eq!(state(".env\n!.env\n"), DotenvIgnore::Negated);
    assert_eq!(state("!.env\n.env\n"), DotenvIgnore::Ignored);
    assert_eq!(state(".env\n!.env\n.env\n"), DotenvIgnore::Ignored);
    // A negation of some other file leaves the verdict alone.
    assert_eq!(state(".env\n!.env.example\n"), DotenvIgnore::Ignored);
}

#[test]
fn a_wildcard_that_covers_it_is_then_undone_by_a_specific_negation() {
    assert_eq!(state(".env*\n!.env\n"), DotenvIgnore::Negated);
    assert_eq!(state("*\n!.env\n"), DotenvIgnore::Negated);
}

#[test]
fn it_answers_for_whatever_file_name_is_asked_about() {
    let body = ".env.production\n.env.local\n";
    assert_eq!(
        dotenv_ignore_state(body, ".env.local"),
        DotenvIgnore::Ignored
    );
    assert_eq!(dotenv_ignore_state(body, ".env"), DotenvIgnore::NotCovered);
}

#[test]
fn patterns_it_cannot_read_err_toward_a_warning() {
    // Character classes and escapes are not interpreted, so they never claim
    // coverage (a warning is safe; a false all-clear is not).
    for body in ["[.]env\n", "\\.env\n", ".en[v]\n"] {
        assert_eq!(state(body), DotenvIgnore::NotCovered, "{body:?}");
    }
}

#[test]
fn trailing_spaces_are_dropped_but_other_whitespace_is_part_of_the_name() {
    assert_eq!(state(".env   \n"), DotenvIgnore::Ignored);
    assert_eq!(state(".env\t\n"), DotenvIgnore::NotCovered);
}

#[test]
fn a_hostile_pattern_of_many_stars_returns_promptly() {
    let body = format!("{}x\n", "*".repeat(5000));
    let started = std::time::Instant::now();
    assert_eq!(state(&body), DotenvIgnore::NotCovered);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}
