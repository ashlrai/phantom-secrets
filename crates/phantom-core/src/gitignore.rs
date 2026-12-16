//! Does `.gitignore` actually keep the project's dotenv file out of Git?
//!
//! Doctor and `phantom agent` used to answer that by looking for one literal
//! `.env` line. Git is not that literal: `/.env` and `.env*` ignore the file
//! just as well, and a later `!.env` un-ignores it however many times it was
//! listed above. So the old checks warned about projects that were already
//! safe (and appended a duplicate line when fixing them) and passed projects
//! whose `.env` Git would happily commit.
//!
//! This is deliberately a small, conservative reader rather than a gitignore
//! engine: it answers one question, for one file name at the repository root.
//! A pattern it does not understand (character classes, escapes) counts as not
//! covering the file, which errs toward a warning rather than a false all-clear.

/// What the project's ignore file says about a root dotenv file, after every
/// rule in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DotenvIgnore {
    /// A rule ignores the file and nothing below it takes it back.
    Ignored,
    /// The file was ignored, then a later `!` rule un-ignored it.
    Negated,
    /// No rule in the file covers it at all.
    NotCovered,
}

/// `*` and `?` glob match within one path segment, as gitignore applies them.
///
/// Greedy with a single backtrack point, so a hostile `.gitignore` full of
/// stars costs O(pattern × name), never exponential time.
fn glob_matches(pattern: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some((p, n));
            p += 1;
        } else if let Some((star_p, star_n)) = star {
            p = star_p + 1;
            n = star_n + 1;
            star = Some((star_p, star_n + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&ch| ch == b'*')
}

/// Whether `pattern` (already stripped of any `!`) covers `name` at the root.
fn covers_root_file(pattern: &str, name: &str) -> bool {
    // A trailing slash means "directory only", which a file never matches.
    if pattern.ends_with('/') || pattern.contains(['[', '\\']) {
        return false;
    }
    // A leading `/` anchors to the root; a leading `**/` (or `/**/`) matches
    // any depth, the root included. Either way the rest must name the file
    // itself.
    let pattern = pattern
        .strip_prefix("/**/")
        .or_else(|| pattern.strip_prefix("**/"))
        .or_else(|| pattern.strip_prefix('/'))
        .unwrap_or(pattern);
    // Any other separator addresses a path below the root.
    if pattern.contains('/') {
        return false;
    }
    glob_matches(pattern.as_bytes(), name.as_bytes())
}

/// Read a `.gitignore` body and report what it does to the root file `name`.
///
/// Git applies the last matching rule, so the file is read in order and the
/// final verdict wins. Like Git, one leading UTF-8 byte-order mark is skipped:
/// editors on Windows write one, and without this a BOM-prefixed first rule
/// (often `.env` itself) reads as uncovered, so doctor warns about a safe
/// project and `--fix` appends a duplicate line.
pub fn dotenv_ignore_state(content: &str, name: &str) -> DotenvIgnore {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut state = DotenvIgnore::NotCovered;
    for line in content.lines() {
        // Git drops trailing spaces (not tabs) unless escaped.
        let line = line.trim_end_matches(' ');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (negated, pattern) = match line.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, line),
        };
        if !covers_root_file(pattern, name) {
            continue;
        }
        state = if negated {
            DotenvIgnore::Negated
        } else {
            DotenvIgnore::Ignored
        };
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_and_equivalent_patterns_all_count_as_ignored() {
        for body in [
            ".env\n",
            "/.env\n",
            "**/.env\n",
            "/**/.env\n",
            ".env*\n",
            ".e?v\n",
            "node_modules\n.env  \n",
            "# comment\n\n.env\n",
            ".*\n",
            "*\n",
        ] {
            assert_eq!(
                dotenv_ignore_state(body, ".env"),
                DotenvIgnore::Ignored,
                "body: {body:?}"
            );
        }
        assert_eq!(
            dotenv_ignore_state(".env*\n", ".env.development"),
            DotenvIgnore::Ignored
        );
        assert_eq!(
            dotenv_ignore_state(".env.*\n", ".env.development"),
            DotenvIgnore::Ignored
        );
    }

    #[test]
    fn a_later_negation_wins_and_an_earlier_one_does_not() {
        assert_eq!(
            dotenv_ignore_state(".env\n!.env\n", ".env"),
            DotenvIgnore::Negated
        );
        assert_eq!(
            dotenv_ignore_state("!.env\n.env\n", ".env"),
            DotenvIgnore::Ignored
        );
        assert_eq!(
            dotenv_ignore_state("*\n!.env\n", ".env"),
            DotenvIgnore::Negated
        );
        assert_eq!(
            dotenv_ignore_state(".env*\n!.env.example\n", ".env"),
            DotenvIgnore::Ignored
        );
    }

    #[test]
    fn patterns_for_other_paths_do_not_cover_the_root_file() {
        for body in [
            "",
            "node_modules\n",
            ".env.local\n",
            ".env.*\n",
            ".env/\n",
            "./.env\n",
            "config/.env\n",
            "api/.env\n",
            "env\n",
            "[.]env\n",
            "\\.env\n",
            ".env\t\n",
        ] {
            assert_eq!(
                dotenv_ignore_state(body, ".env"),
                DotenvIgnore::NotCovered,
                "body: {body:?}"
            );
        }
        assert_eq!(
            dotenv_ignore_state(".env\n", ".env.development"),
            DotenvIgnore::NotCovered
        );
    }

    /// Git skips a leading UTF-8 BOM (`git check-ignore` ignores `.env` for
    /// `\xEF\xBB\xBF.env\n`), so the first rule must still apply. Only the
    /// leading mark is skipped: a BOM inside a later line is a literal byte.
    #[test]
    fn a_leading_byte_order_mark_does_not_hide_the_first_rule() {
        assert_eq!(
            dotenv_ignore_state("\u{feff}.env\n", ".env"),
            DotenvIgnore::Ignored
        );
        assert_eq!(
            dotenv_ignore_state("\u{feff}.env\n!.env\n", ".env"),
            DotenvIgnore::Negated
        );
        assert_eq!(
            dotenv_ignore_state("node_modules\n\u{feff}.env\n", ".env"),
            DotenvIgnore::NotCovered
        );
    }

    /// A `.gitignore` saved with Windows line endings behaves like Git: the
    /// `\r` ending a rule is not part of the pattern.
    #[test]
    fn crlf_line_endings_do_not_change_the_verdict() {
        assert_eq!(
            dotenv_ignore_state("node_modules\r\n.env\r\n", ".env"),
            DotenvIgnore::Ignored
        );
        assert_eq!(
            dotenv_ignore_state(".env\r\n!.env\r\n", ".env"),
            DotenvIgnore::Negated
        );
    }

    /// The verdict is per file name: doctor judges the managed dotenv by its
    /// own name, so `.env.production` is not cleared by a `.env` rule and a
    /// negation of a sibling leaves it ignored.
    #[test]
    fn verdict_is_for_the_named_file_only() {
        let body = ".env\n.env.*\n!.env.example\n";
        assert_eq!(dotenv_ignore_state(body, ".env"), DotenvIgnore::Ignored);
        assert_eq!(
            dotenv_ignore_state(body, ".env.production"),
            DotenvIgnore::Ignored
        );
        assert_eq!(
            dotenv_ignore_state(body, ".env.example"),
            DotenvIgnore::Negated
        );
        assert_eq!(
            dotenv_ignore_state("*.env\n", ".env"),
            DotenvIgnore::Ignored,
            "`*` matches the empty string, as in Git"
        );
    }

    /// A pathological pattern full of stars is answered in linear-ish time
    /// rather than backtracking exponentially (doctor reads untrusted repos).
    #[test]
    fn many_stars_do_not_backtrack_exponentially() {
        let pattern = format!("{}x\n", "*".repeat(4096));
        let name = ".".repeat(4096);
        let started = std::time::Instant::now();
        assert_eq!(dotenv_ignore_state(&pattern, &name), DotenvIgnore::NotCovered);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}
