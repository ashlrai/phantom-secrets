//! Competitor-format importers for `phantom import --from <source>`.
//!
//! Each importer implements the [`Importer`] trait and is responsible for
//! parsing its source format into a `BTreeMap<String, Zeroizing<String>>`.
//! Values are wrapped in `Zeroizing` so they are wiped from memory when
//! dropped; they must never be written to disk in plaintext.

pub mod doppler;
pub mod dotenvx;
pub mod infisical;
pub mod onepassword;

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result};
use zeroize::Zeroizing;

use crate::fs;

/// Competitor exports are parsed in memory, so cap the authoritative file
/// handle before allocating. This matches the encrypted-backup safety bound.
pub const MAX_COMPETITOR_IMPORT_BYTES: u64 = 64 * 1024 * 1024;

/// A parsed set of secrets — key → zeroizing value.
pub type SecretMap = BTreeMap<String, Zeroizing<String>>;

/// Common interface for all format-specific importers.
pub trait Importer {
    /// Parse raw bytes from the source format and return a secret map.
    ///
    /// - Empty (and JSON `null`) values are skipped silently.
    /// - An entry whose value cannot be one secret (a JSON array or nested
    ///   object) refuses the whole import rather than being dropped.
    /// - A name that appears more than once refuses the whole import (the
    ///   dotenv path already did); picking one of two values silently could
    ///   store the wrong credential.
    fn parse(input: &[u8]) -> Result<SecretMap>;
}

/// Top-level entry point: read `file`, detect the format by `source` name,
/// parse it with the appropriate importer, and return the secret map.
///
/// `source` must be one of: `doppler`, `infisical`, `dotenvx`, `1password`, `env`.
pub fn import_from(source: &str, file: &Path) -> Result<SecretMap> {
    let parser = parser_for(source)?;
    let bytes = read_competitor_export(file)?;
    parser(bytes.as_slice())
}

/// A parser for one import source format.
pub type SourceParser = fn(&[u8]) -> Result<SecretMap>;

/// The parser for `source`, or an error naming the supported sources. Call it
/// before reading the file so a typo in `--from` fails first.
pub fn parser_for(source: &str) -> Result<SourceParser> {
    Ok(match source {
        "doppler" => doppler::DopplerImporter::parse,
        "infisical" => infisical::InfisicalImporter::parse,
        "dotenvx" => dotenvx::DotenvxImporter::parse,
        "1password" => onepassword::OnePasswordImporter::parse,
        "env" => env_importer,
        // The list stays last: doc checks read every word after "Supported: ".
        other => anyhow::bail!(
            "Unknown import source '{other}'; nothing was read. Re-run as `phantom import --from <source> --file <path>` with one of the supported sources. Supported: doppler, infisical, dotenvx, 1password, env"
        ),
    })
}

/// The refusal for an import file over the size limit. Never includes content.
pub fn too_large_error(label: &str, path: &Path, limit_bytes: u64) -> anyhow::Error {
    anyhow::anyhow!(
        "The {label} {} is larger than the {} MiB import limit; nothing was imported. Check that --file names the export itself, or split the export into smaller files and import each one.",
        path.display(),
        limit_bytes / (1024 * 1024)
    )
}

/// Read an import from one authoritative regular-file handle without following
/// a final-component symlink or Windows reparse point. The path is reopened
/// after the bounded read and must still identify the same file.
fn read_competitor_export(file: &Path) -> Result<Zeroizing<Vec<u8>>> {
    read_competitor_export_with_hook(file, || Ok(()))
}

fn read_competitor_export_with_hook(
    path: &Path,
    after_open: impl FnOnce() -> Result<()>,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut opened = match fs::open_nofollow(path) {
        Ok(file) => file,
        #[cfg(unix)]
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            anyhow::bail!(
                "Import source must not be a symlink: {}. Nothing was imported; point --file at the real file (for example `phantom import --from env --file \"$(realpath <link>)\"`).",
                path.display()
            )
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Cannot open import file {}", path.display()))
        }
    };
    if !fs::handle_is_plain_file(&opened)? {
        let refusal = if cfg!(unix) {
            "must be a regular non-symlink file"
        } else if cfg!(windows) {
            "is a reparse point or is not a regular file"
        } else {
            "is not a regular file"
        };
        anyhow::bail!(
            "Import source {refusal}: {}. Nothing was imported; export the secrets to an ordinary file and pass it with --file.",
            path.display()
        );
    }
    let metadata = opened.metadata()?;
    if metadata.len() > MAX_COMPETITOR_IMPORT_BYTES {
        return Err(too_large_error(
            "import source",
            path,
            MAX_COMPETITOR_IMPORT_BYTES,
        ));
    }
    after_open()?;

    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    opened
        .by_ref()
        .take(MAX_COMPETITOR_IMPORT_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("Cannot read import file {}", path.display()))?;
    if bytes.len() as u64 > MAX_COMPETITOR_IMPORT_BYTES {
        return Err(too_large_error(
            "import source",
            path,
            MAX_COMPETITOR_IMPORT_BYTES,
        ));
    }
    let reopened = fs::open_nofollow(path)
        .with_context(|| format!("Cannot re-open import file {}", path.display()))?;
    if !fs::reopened_is_same_file(&opened, &reopened)? {
        anyhow::bail!(
            "Import source changed while it was being read: {}. Nothing was imported; wait for whatever is writing it to finish, then re-run `phantom import`.",
            path.display()
        );
    }
    Ok(bytes)
}

/// Convert one JSON export value into an importable string.
///
/// Strings are taken as-is and numbers/bools are coerced; `null` means unset
/// and yields `None` (skipped like an empty value). Arrays and objects cannot
/// be represented as a single secret, so the whole import is refused instead
/// of silently dropping that entry while reporting success. The error names
/// the entry and its JSON type, never a value.
pub(crate) fn json_scalar(
    source: &str,
    name: &str,
    value: &serde_json::Value,
) -> Result<Option<String>> {
    match value {
        serde_json::Value::String(text) => Ok(Some(text.clone())),
        serde_json::Value::Number(number) => Ok(Some(number.to_string())),
        serde_json::Value::Bool(flag) => Ok(Some(flag.to_string())),
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Array(_) => Err(unsupported_entry(source, name, "an array")),
        serde_json::Value::Object(_) => Err(unsupported_entry(source, name, "a nested object")),
    }
}

/// Parse a top-level JSON object keeping every entry in source order,
/// including repeated names. `serde_json::Map` collapses a repeated key to
/// its last value, which would hide an ambiguous export from
/// [`refuse_duplicate_names`].
pub(crate) fn parse_json_object_entries(
    input: &[u8],
) -> serde_json::Result<Vec<(String, serde_json::Value)>> {
    struct Entries(Vec<(String, serde_json::Value)>);

    impl<'de> serde::Deserialize<'de> for Entries {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct EntriesVisitor;

            impl<'de> serde::de::Visitor<'de> for EntriesVisitor {
                type Value = Entries;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON object at the top level")
                }

                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut access: A,
                ) -> Result<Entries, A::Error> {
                    let mut entries = Vec::new();
                    while let Some(entry) = access.next_entry::<String, serde_json::Value>()? {
                        entries.push(entry);
                    }
                    Ok(Entries(entries))
                }
            }

            deserializer.deserialize_map(EntriesVisitor)
        }
    }

    serde_json::from_slice::<Entries>(input).map(|entries| entries.0)
}

/// Refuse an import in which any name appears more than once. Two values for
/// one name are ambiguous: importing either one silently could replace a
/// working credential with a stale one. The error names the entry, never a
/// value.
pub(crate) fn refuse_duplicate_names<'a>(
    source: &str,
    names: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for name in names {
        if !seen.insert(name) {
            anyhow::bail!(
                "{source} input has duplicate entry '{name}'; nothing was imported. \
                 Keep one value for each name and retry."
            );
        }
    }
    Ok(())
}

/// Refuse an import in which any name is not an environment variable name
/// (`[A-Za-z_][A-Za-z0-9_]*`, the rule `phantom add` enforces). A JSON export
/// can carry any string as a name, such as a 1Password label (`API Key`), an
/// Infisical key with `-` or `.`, or a name containing `=`; vaulting it would
/// report success for a secret that `phantom exec` can never inject.
///
/// The error lists every offending entry (escaped, bounded) with a suggested
/// environment-safe name so one rename pass fixes the export. Nothing is
/// renamed here: a silent rename could collide with, or shadow, another
/// entry. The error names entries, never a value.
pub(crate) fn refuse_invalid_names<'a>(
    source: &str,
    names: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    const MAX_LISTED: usize = 10;
    let invalid: Vec<&str> = names
        .into_iter()
        .filter(|name| !crate::dotenv::is_canonical_env_name(name))
        .collect();
    if invalid.is_empty() {
        return Ok(());
    }
    let listed = invalid
        .iter()
        .take(MAX_LISTED)
        .map(|name| describe_invalid_name(name))
        .collect::<Vec<_>>()
        .join(", ");
    let more = match invalid.len().saturating_sub(MAX_LISTED) {
        0 => String::new(),
        extra => format!(", and {extra} more"),
    };
    let count = match invalid.len() {
        1 => "1 entry".to_string(),
        many => format!("{many} entries"),
    };
    anyhow::bail!(
        "{source} has {count} whose name is not an environment variable name \
         ([A-Za-z_][A-Za-z0-9_]*); nothing was imported: {listed}{more}. \
         Rename them in the export to the variable your app reads and retry."
    )
}

/// `"name" (rename to "suggestion")`, with long names shortened so a
/// malformed export cannot produce an unbounded error message.
fn describe_invalid_name(name: &str) -> String {
    const MAX_SHOWN_CHARS: usize = 64;
    let shorten = |text: &str| -> String {
        if text.chars().count() > MAX_SHOWN_CHARS {
            let head: String = text.chars().take(MAX_SHOWN_CHARS).collect();
            format!("{head:?}...")
        } else {
            format!("{text:?}")
        }
    };
    if name.is_empty() {
        return "\"\" (give it a name)".to_string();
    }
    let mut suggestion: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if suggestion.starts_with(|c: char| c.is_ascii_digit()) {
        suggestion.insert(0, '_');
    }
    format!("{} (rename to {})", shorten(name), shorten(&suggestion))
}

/// Refuse an export that is not UTF-8 text but UTF-16 or UTF-32, naming the
/// encoding and how to convert it.
///
/// Windows PowerShell 5.1 writes UTF-16 LE with a byte-order mark for `>` and
/// for `Out-File` without `-Encoding`, so a Windows export is often UTF-16.
/// Every importer reads UTF-8 only, and used to fail with an unexplained JSON
/// syntax error or "not valid UTF-8". The file is refused rather than
/// transcoded: a silent conversion would hide which bytes were vaulted. A
/// UTF-16/32 byte-order mark, or a NUL in either of the first two bytes
/// (BOM-less UTF-16, which no valid UTF-8 export starts with), marks a wide
/// encoding. The error names the source and the encoding, never a value.
pub fn refuse_non_utf8_encoding(source: &str, input: &[u8]) -> Result<()> {
    let encoding = match input {
        [0x00, 0x00, 0xFE, 0xFF, ..] => "UTF-32 BE",
        [0xFF, 0xFE, 0x00, 0x00, ..] => "UTF-32 LE",
        [0xFE, 0xFF, ..] => "UTF-16 BE",
        [0xFF, 0xFE, ..] => "UTF-16 LE",
        [0x00, second, ..] if *second != 0x00 => "UTF-16 BE",
        [first, 0x00, ..] if *first != 0x00 => "UTF-16 LE",
        _ => return Ok(()),
    };
    let iconv_name = encoding.replace(' ', "");
    anyhow::bail!(
        "{source} file is encoded as {encoding}, not UTF-8; nothing was imported. \
         Phantom reads UTF-8 exports only: re-save the file as UTF-8 and retry, \
         for example `iconv -f {iconv_name} -t UTF-8 <file> > <new-file>`, or in \
         PowerShell `Get-Content <file> | Set-Content -Encoding utf8 <new-file>`."
    )
}

/// Refuse a UTF-16/32 export ([`refuse_non_utf8_encoding`]), then drop one
/// leading UTF-8 byte-order mark ([`strip_utf8_bom`]).
pub(crate) fn utf8_export_body<'a>(source: &str, input: &'a [u8]) -> Result<&'a [u8]> {
    refuse_non_utf8_encoding(source, input)?;
    Ok(strip_utf8_bom(input))
}

/// Drop one leading UTF-8 byte-order mark. Windows PowerShell 5.1 writes one
/// for `Out-File -Encoding utf8`; serde_json rejects it, and the content
/// sniffers would otherwise misread a BOM-prefixed JSON export as dotenv.
pub(crate) fn strip_utf8_bom(input: &[u8]) -> &[u8] {
    input.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(input)
}

pub(crate) fn unsupported_entry(source: &str, name: &str, kind: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{source} entry '{name}' has {kind} value that cannot be imported as one secret; \
         nothing was imported. Export flat KEY: value pairs and retry."
    )
}

/// Refuse a dotenv source that dotenvx 1.x encrypted in place.
///
/// Such a file carries a `DOTENV_PUBLIC_KEY` header and `KEY="encrypted:..."`
/// values. Phantom has no private key, so those values are ciphertext, and
/// storing them would report success while replacing a working credential
/// with noise that `phantom exec` and the proxy then inject. The check only
/// fires when the header is present, so an ordinary value that happens to
/// start with `encrypted:` keeps importing. The error names the entry, never
/// a value. Detection is [`crate::dotenv::DotenvFile::dotenvx_encrypted_entry`],
/// shared with `phantom init` and MCP; only the import wording differs.
pub fn refuse_dotenvx_ciphertext(dotenv: &crate::dotenv::DotenvFile) -> Result<()> {
    if let Some(entry) = dotenv.dotenvx_encrypted_entry() {
        anyhow::bail!(
            "Entry '{}' is still dotenvx-encrypted (the file has a {} header); \
             nothing was imported.\n\
             Run `dotenvx decrypt --stdout > .env.decrypted` first, then import \
             .env.decrypted instead.",
            entry,
            crate::dotenv::DOTENVX_PUBLIC_KEY_NAME
        );
    }
    Ok(())
}

/// Reuse phantom-core's existing dotenv parser for plain `.env` files.
pub(crate) fn env_importer(input: &[u8]) -> Result<SecretMap> {
    refuse_non_utf8_encoding("env", input)?;
    let content =
        std::str::from_utf8(input).map_err(|_| anyhow::anyhow!("File is not valid UTF-8; nothing was imported. Re-save it as UTF-8 and re-run `phantom import`"))?;
    let dotenv = crate::dotenv::DotenvFile::parse_str(content);
    dotenv
        .validate_for_mutation()
        .map_err(|error| {
            anyhow::anyhow!(
                "Malformed dotenv import refused: {error}; nothing was imported. Fix that line (one KEY=value per line, each name once), then re-run `phantom import`"
            )
        })?;
    refuse_dotenvx_ciphertext(&dotenv)?;
    let mut map = SecretMap::new();
    for entry in dotenv.entries() {
        if entry.value.is_empty() {
            continue;
        }
        // `validate_for_mutation` already refused any repeated name.
        map.insert(entry.key.clone(), Zeroizing::new(entry.value.clone()));
    }
    Ok(map)
}

#[cfg(test)]
mod secure_read_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn bounded_reader_returns_zeroizing_bytes() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("export.env");
        std::fs::write(&path, b"TOKEN=secret").unwrap();
        let bytes: Zeroizing<Vec<u8>> = read_competitor_export(&path).unwrap();
        assert_eq!(bytes.as_slice(), b"TOKEN=secret");
    }

    #[test]
    fn malformed_dotenv_import_is_rejected_without_returning_partial_plaintext() {
        let error = env_importer(b"API_KEY=plaintext-must-not-escape\nBROKEN_RECORD\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("Malformed dotenv import refused"));
        assert!(error.contains("nothing was imported"), "{error}");
        assert!(error.contains("`phantom import`"), "{error}");
        assert!(!error.contains("plaintext-must-not-escape"));
    }

    fn dotenvx_encrypted_file(sealed_value: &str) -> String {
        let public = ["03", "fakepublicplaceholder"].concat();
        format!(
            "#/-------------------[DOTENV_PUBLIC_KEY]--------------------/\n\
             DOTENV_PUBLIC_KEY=\"{public}\"\n\
             PLAIN_NAME=plain_value\n\
             SEALED_NAME=\"{sealed_value}\"\n"
        )
    }

    #[test]
    fn env_and_infisical_dotenv_refuse_dotenvx_ciphertext() {
        // A dotenvx 1.x file encrypted in place carries a DOTENV_PUBLIC_KEY
        // header and `encrypted:` values. Without the private key those are
        // ciphertext; storing them would report success while replacing the
        // credential with noise that exec and the proxy then inject.
        let ciphertext = ["encrypted:", "BFakeCipher", "PlaceholderOnly=="].concat();
        let input = dotenvx_encrypted_file(&ciphertext);
        type Parser = fn(&[u8]) -> Result<SecretMap>;
        let parsers: [(&str, Parser); 2] = [
            ("env", env_importer),
            ("infisical", infisical::InfisicalImporter::parse),
        ];
        for (label, parser) in parsers {
            let error = parser(input.as_bytes())
                .err()
                .map(|error| error.to_string())
                .unwrap_or_default();
            assert!(
                error.contains("'SEALED_NAME'"),
                "{label} import was not refused"
            );
            assert!(error.contains("dotenvx decrypt"), "{label} gave no remedy");
            assert!(error.contains("nothing was imported"), "{label}");
            assert!(
                !error.contains("BFakeCipher"),
                "{label} error echoed a value"
            );
            assert!(
                !error.contains("plain_value"),
                "{label} error echoed a value"
            );
        }
    }

    #[test]
    fn encrypted_prefix_without_dotenvx_header_still_imports() {
        // Without the dotenvx header the prefix alone is not proof of
        // ciphertext, so an ordinary value that happens to start with it
        // keeps importing unchanged.
        let value = ["encrypted:", "not-dotenvx"].concat();
        let input = format!("LITERAL_NAME={value}\n");
        let map = env_importer(input.as_bytes()).unwrap();
        assert!(map.get("LITERAL_NAME").map(|v| v.as_str()) == Some(value.as_str()));
    }

    #[test]
    fn decrypted_dotenvx_file_still_imports_through_env() {
        let input = dotenvx_encrypted_file("decrypted-plain");
        let map = env_importer(input.as_bytes()).unwrap();
        assert!(map.get("SEALED_NAME").map(|v| v.as_str()) == Some("decrypted-plain"));
        assert!(map.get("PLAIN_NAME").map(|v| v.as_str()) == Some("plain_value"));
    }

    #[test]
    fn oversized_import_is_rejected_before_allocation() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("huge.json");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_COMPETITOR_IMPORT_BYTES + 1).unwrap();
        let error = read_competitor_export(&path).unwrap_err().to_string();
        assert!(
            error.contains("larger than the 64 MiB import limit"),
            "{error}"
        );
        assert!(error.contains("nothing was imported"), "{error}");
        assert!(error.contains("split the export"), "{error}");
    }

    #[test]
    fn unknown_source_names_the_command_before_reading_the_file() {
        let missing = Path::new("definitely-missing-import-file.json");
        let error = import_from("dopler", missing).unwrap_err().to_string();
        assert!(error.contains("Unknown import source 'dopler'"), "{error}");
        assert!(error.contains("nothing was read"), "{error}");
        assert!(
            error.contains("`phantom import --from <source> --file <path>`"),
            "{error}"
        );
        // Doc checks parse the list after this marker to the end.
        assert!(
            error.ends_with("Supported: doppler, infisical, dotenvx, 1password, env"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_import_is_rejected() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real.env");
        let link = dir.path().join("link.env");
        std::fs::write(&real, b"TOKEN=secret").unwrap();
        symlink(&real, &link).unwrap();
        let error = read_competitor_export(&link).unwrap_err();
        let text = error.to_string();
        assert!(text.contains("must not be a symlink"));
        assert!(text.contains("Nothing was imported"), "{text}");
    }

    #[test]
    fn invalid_utf8_env_import_says_how_to_fix_it() {
        let error = env_importer(b"KEY=\xFF\xFE\x80").unwrap_err().to_string();
        assert!(error.contains("nothing was imported"), "{error}");
        assert!(error.contains("re-run `phantom import`"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn path_swap_after_open_is_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("export.env");
        let replacement = dir.path().join("replacement.env");
        std::fs::write(&path, b"TOKEN=original").unwrap();
        std::fs::write(&replacement, b"TOKEN=replacement").unwrap();

        let error = read_competitor_export_with_hook(&path, || {
            std::fs::rename(&replacement, &path)?;
            Ok(())
        })
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("changed while it was being read"));
    }

    /// The Windows handle-bound open, reparse refusal and identity re-check
    /// live in `fs.rs`, which pins that contract; this reader must go through
    /// those helpers rather than open the path itself.
    #[test]
    fn reader_opens_and_rechecks_through_the_shared_nofollow_helpers() {
        let source = include_str!("mod.rs");
        let reader = &source[source.find("fn read_competitor_export_with_hook(").unwrap()..];
        let reader = &reader[..reader.find("/// Convert one JSON export value").unwrap()];
        assert_eq!(reader.matches("fs::open_nofollow(path)").count(), 2);
        assert!(reader.contains("fs::handle_is_plain_file(&opened)"));
        assert!(reader.contains("fs::reopened_is_same_file(&opened, &reopened)"));
        assert!(!reader.contains("File::open"));
        assert!(!reader.contains("OpenOptions"));
    }

    #[test]
    fn json_sources_refuse_duplicate_keys_instead_of_silently_picking_one() {
        // serde_json collapses a repeated object key to its last value, so a
        // hand-assembled or merged export with two different values for one
        // name used to import whichever came last, with no warning. The
        // dotenv path already refuses duplicates; every JSON path must too.
        let first = ["first", "-dup-", "value"].concat();
        let second = ["second", "-dup-", "value"].concat();
        type Parser = fn(&[u8]) -> Result<SecretMap>;
        let cases: [(&str, Parser, String); 4] = [
            (
                "1password",
                onepassword::OnePasswordImporter::parse,
                format!(r#"{{"DUP_NAME":"{first}","OTHER_NAME":"x","DUP_NAME":"{second}"}}"#),
            ),
            (
                "dotenvx",
                dotenvx::DotenvxImporter::parse,
                format!(r#"{{"DUP_NAME":"{first}","DUP_NAME":"{second}"}}"#),
            ),
            (
                "doppler",
                doppler::DopplerImporter::parse,
                format!(r#"{{"DUP_NAME":{{"raw":"{first}"}},"DUP_NAME":{{"raw":"{second}"}}}}"#),
            ),
            (
                "infisical",
                infisical::InfisicalImporter::parse,
                format!(
                    r#"[{{"key":"DUP_NAME","value":"{first}"}},{{"key":"DUP_NAME","value":"{second}"}}]"#
                ),
            ),
        ];
        for (label, parser, input) in cases {
            let outcome = parser(input.as_bytes());
            assert!(outcome.is_err(), "{label} accepted a duplicate key");
            let message = outcome.err().map(|e| e.to_string()).unwrap_or_default();
            assert!(
                message.contains("duplicate") && message.contains("DUP_NAME"),
                "{label} refusal does not name the duplicate entry"
            );
            assert!(
                !message.contains("-dup-"),
                "{label} refusal leaked an input value"
            );
        }
    }

    #[test]
    fn json_sources_refuse_names_that_are_not_environment_keys() {
        // A JSON export can carry any string as a name: a 1Password label
        // ("API Key"), a hand-merged file, or a name with `=`. `phantom add`
        // refuses such names, but the JSON importers used to vault them, so
        // `phantom exec` could never inject them as environment variables.
        let held = ["held", "-bad-", "value"].concat();
        type Parser = fn(&[u8]) -> Result<SecretMap>;
        type Render = fn(&str, &str) -> String;
        let parsers: [(&str, Parser, Render); 4] = [
            (
                "1password",
                onepassword::OnePasswordImporter::parse,
                |name, value| format!(r#"{{"GOOD_NAME":"x",{name:?}:"{value}"}}"#),
            ),
            ("dotenvx", dotenvx::DotenvxImporter::parse, |name, value| {
                format!(r#"{{"GOOD_NAME":"x",{name:?}:"{value}"}}"#)
            }),
            ("doppler", doppler::DopplerImporter::parse, |name, value| {
                format!(r#"{{"GOOD_NAME":"x",{name:?}:{{"computed":"{value}"}}}}"#)
            }),
            (
                "infisical",
                infisical::InfisicalImporter::parse,
                |name, value| {
                    format!(
                        r#"[{{"key":"GOOD_NAME","value":"x"}},{{"key":{name:?},"value":"{value}"}}]"#
                    )
                },
            ),
        ];
        for (label, parser, render) in parsers {
            for bad in ["API Key", "A=B", "9LIVES", "", "dash-name", "dot.name"] {
                let outcome = parser(render(bad, &held).as_bytes());
                assert!(outcome.is_err(), "{label} accepted name {bad:?}");
                let message = outcome.err().map(|e| e.to_string()).unwrap_or_default();
                assert!(
                    message.contains("environment variable name")
                        && message.contains("nothing was imported"),
                    "{label} refusal for {bad:?} does not explain itself"
                );
                assert!(
                    !message.contains("-bad-"),
                    "{label} refusal leaked an input value"
                );
            }
            let ok = parser(render("lower_ok_9", &held).as_bytes());
            assert!(ok.is_ok(), "{label} refused a valid environment key");
        }
    }

    #[test]
    fn invalid_name_refusal_lists_every_offending_name_with_a_rename() {
        // Infisical allows `-` and `.` in secret keys, so one export can hold
        // many names that are not environment keys. Naming only the first one
        // made users fix and retry once per entry; the refusal lists all of
        // them (in source order) and suggests an environment-safe rename,
        // without renaming anything itself.
        let held = ["held", "-bad-", "value"].concat();
        let input = format!(
            r#"[{{"key":"GOOD_NAME","value":"x"}},{{"key":"db-host","value":"{held}"}},{{"key":"app.port","value":"{held}"}},{{"key":"9LIVES","value":"{held}"}}]"#
        );
        let outcome = infisical::InfisicalImporter::parse(input.as_bytes());
        assert!(outcome.is_err(), "infisical accepted invalid names");
        let message = outcome.err().map(|e| e.to_string()).unwrap_or_default();
        for expected in [
            "\"db-host\" (rename to \"db_host\")",
            "\"app.port\" (rename to \"app_port\")",
            "\"9LIVES\" (rename to \"_9LIVES\")",
            "nothing was imported",
            "3 entries",
        ] {
            assert!(message.contains(expected), "refusal lacks {expected:?}");
        }
        assert!(
            !message.contains("GOOD_NAME"),
            "refusal named a valid entry"
        );
        assert!(!message.contains("-bad-"), "refusal leaked an input value");
    }

    #[test]
    fn invalid_name_refusal_is_bounded_for_huge_exports() {
        let names: Vec<String> = (0..50).map(|index| format!("bad-{index}")).collect();
        let error = refuse_invalid_names("Infisical", names.iter().map(String::as_str))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains("50 entries"), "count missing");
        assert!(error.contains("\"bad-0\""), "first name missing");
        assert!(error.contains("and 40 more"), "overflow note missing");
        assert!(!error.contains("\"bad-49\""), "list was not bounded");
    }

    #[test]
    fn json_sources_accept_a_leading_utf8_bom() {
        // Windows PowerShell 5.1 (`Out-File -Encoding utf8`, `Set-Content
        // -Encoding UTF8`) writes a UTF-8 BOM. serde_json rejects it, and
        // the infisical/dotenvx sniffers then misread a JSON export as dotenv.
        let held = ["bom", "-held-", "value"].concat();
        type Parser = fn(&[u8]) -> Result<SecretMap>;
        let cases: [(&str, Parser, String); 4] = [
            (
                "1password",
                onepassword::OnePasswordImporter::parse,
                format!(r#"{{"BOM_NAME":"{held}"}}"#),
            ),
            (
                "dotenvx",
                dotenvx::DotenvxImporter::parse,
                format!(r#"{{"BOM_NAME":"{held}"}}"#),
            ),
            (
                "doppler",
                doppler::DopplerImporter::parse,
                format!(r#"{{"BOM_NAME":{{"computed":"{held}"}}}}"#),
            ),
            (
                "infisical",
                infisical::InfisicalImporter::parse,
                format!(r#"[{{"key":"BOM_NAME","value":"{held}"}}]"#),
            ),
        ];
        for (label, parser, body) in cases {
            let input = format!("\u{feff}{body}");
            let map = parser(input.as_bytes());
            assert!(map.is_ok(), "{label} refused a BOM-prefixed export");
            let map = map.unwrap_or_default();
            assert!(
                map.get("BOM_NAME").map(|v| v.as_str()) == Some(held.as_str()),
                "{label} did not import the BOM-prefixed entry"
            );
            assert_eq!(map.len(), 1, "{label}");
        }
    }

    fn utf16_bytes(text: &str, big_endian: bool, with_bom: bool) -> Vec<u8> {
        let mut units: Vec<u16> = Vec::new();
        if with_bom {
            units.push(0xFEFF);
        }
        units.extend(text.encode_utf16());
        units
            .into_iter()
            .flat_map(|unit| {
                if big_endian {
                    unit.to_be_bytes()
                } else {
                    unit.to_le_bytes()
                }
            })
            .collect()
    }

    #[test]
    fn every_source_refuses_utf16_with_a_named_encoding_and_a_remedy() {
        // Windows PowerShell 5.1 writes UTF-16 LE with a BOM for `>` and
        // `Out-File` by default. Every importer used to fail with an
        // unexplained JSON syntax or "not valid UTF-8" error instead of
        // saying what is wrong with the file and how to fix it.
        let held = ["wide", "-held-", "value"].concat();
        type Parser = fn(&[u8]) -> Result<SecretMap>;
        let cases: [(&str, Parser, String); 7] = [
            (
                "1password",
                onepassword::OnePasswordImporter::parse,
                format!(r#"{{"WIDE_NAME":"{held}"}}"#),
            ),
            (
                "dotenvx-json",
                dotenvx::DotenvxImporter::parse,
                format!(r#"{{"WIDE_NAME":"{held}"}}"#),
            ),
            (
                "dotenvx-env",
                dotenvx::DotenvxImporter::parse,
                format!("WIDE_NAME={held}\n"),
            ),
            (
                "doppler",
                doppler::DopplerImporter::parse,
                format!(r#"{{"WIDE_NAME":{{"computed":"{held}"}}}}"#),
            ),
            (
                "infisical-json",
                infisical::InfisicalImporter::parse,
                format!(r#"[{{"key":"WIDE_NAME","value":"{held}"}}]"#),
            ),
            (
                "infisical-env",
                infisical::InfisicalImporter::parse,
                format!("WIDE_NAME={held}\n"),
            ),
            ("env", env_importer, format!("WIDE_NAME={held}\n")),
        ];
        let layouts = [
            (false, true, "UTF-16 LE"),
            (true, true, "UTF-16 BE"),
            (false, false, "UTF-16 LE"),
            (true, false, "UTF-16 BE"),
        ];
        for (label, parser, body) in &cases {
            for (big_endian, with_bom, encoding) in layouts {
                let input = utf16_bytes(body, big_endian, with_bom);
                let outcome = parser(&input);
                assert!(outcome.is_err(), "{label} accepted {encoding}");
                let message = outcome.err().map(|e| e.to_string()).unwrap_or_default();
                assert!(
                    message.contains(encoding),
                    "{label} refusal does not name {encoding}"
                );
                assert!(
                    message.contains("UTF-8") && message.contains("re-save"),
                    "{label} refusal gives no conversion remedy"
                );
                assert!(
                    message.contains("nothing was imported"),
                    "{label} refusal does not say nothing was imported"
                );
                assert!(!message.contains("-held-"), "{label} leaked a value");
            }
        }
    }

    #[test]
    fn every_source_refuses_utf32_with_a_named_encoding() {
        let body = "{\"WIDE_NAME\":\"x\"}";
        let le: Vec<u8> = std::iter::once(0xFEFF_u32)
            .chain(body.chars().map(u32::from))
            .flat_map(u32::to_le_bytes)
            .collect();
        let be: Vec<u8> = std::iter::once(0xFEFF_u32)
            .chain(body.chars().map(u32::from))
            .flat_map(u32::to_be_bytes)
            .collect();
        type Parser = fn(&[u8]) -> Result<SecretMap>;
        let parsers: [(&str, Parser); 5] = [
            ("1password", onepassword::OnePasswordImporter::parse),
            ("dotenvx", dotenvx::DotenvxImporter::parse),
            ("doppler", doppler::DopplerImporter::parse),
            ("infisical", infisical::InfisicalImporter::parse),
            ("env", env_importer),
        ];
        for (label, parser) in parsers {
            for (input, encoding) in [(&le, "UTF-32 LE"), (&be, "UTF-32 BE")] {
                let message = parser(input)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                assert!(
                    message.contains(encoding),
                    "{label} refusal does not name {encoding}"
                );
            }
        }
    }

    #[test]
    fn utf8_input_is_not_mistaken_for_utf16() {
        // Only a UTF-16/32 BOM, or a NUL in the first two bytes, marks a wide
        // encoding. Ordinary UTF-8, with or without its own BOM and with
        // non-ASCII values, keeps importing.
        let value = ["caf\u{e9}", "-ok"].concat();
        for prefix in ["", "\u{feff}"] {
            let json = format!("{prefix}{{\"UTF8_NAME\":\"{value}\"}}");
            let map = onepassword::OnePasswordImporter::parse(json.as_bytes()).unwrap();
            assert!(map.get("UTF8_NAME").map(|v| v.as_str()) == Some(value.as_str()));
            let env = format!("{prefix}UTF8_NAME={value}\n");
            let map = env_importer(env.as_bytes()).unwrap();
            assert!(map.get("UTF8_NAME").map(|v| v.as_str()) == Some(value.as_str()));
        }
        assert!(env_importer(b"").unwrap().is_empty());
        assert!(env_importer(b"\n").unwrap().is_empty());
    }

    #[test]
    fn env_import_accepts_bom_crlf_and_export_prefix() {
        let held = ["crlf", "-held-", "value"].concat();
        let input = format!(
            "\u{feff}export FIRST_NAME={held}\r\nSECOND_NAME=\"{held}\"\r\nEMPTY_NAME=\r\n"
        );
        let map = env_importer(input.as_bytes()).unwrap();
        assert!(map.get("FIRST_NAME").map(|v| v.as_str()) == Some(held.as_str()));
        assert!(map.get("SECOND_NAME").map(|v| v.as_str()) == Some(held.as_str()));
        assert!(!map.contains_key("EMPTY_NAME"));
    }

    #[test]
    fn env_import_refuses_duplicate_names() {
        let error = env_importer(b"DUP_NAME=one\nDUP_NAME=two\n")
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains("duplicate") && error.contains("DUP_NAME"));
    }
}
