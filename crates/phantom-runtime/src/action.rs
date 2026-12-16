use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::path::{Component, Path};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum EngineeringAction {
    CargoCheck {
        #[serde(skip_serializing_if = "Option::is_none")]
        package: Option<PackageName>,
        cwd: RelativeCwd,
    },
    CargoTest {
        #[serde(skip_serializing_if = "Option::is_none")]
        package: Option<PackageName>,
        #[serde(skip_serializing_if = "Option::is_none")]
        filter: Option<TestFilter>,
        cwd: RelativeCwd,
    },
    CargoClippy {
        #[serde(skip_serializing_if = "Option::is_none")]
        package: Option<PackageName>,
        cwd: RelativeCwd,
    },
    CargoFmtCheck {
        cwd: RelativeCwd,
    },
}

impl EngineeringAction {
    pub const fn required_operation(&self) -> phantom_authority::Operation {
        phantom_authority::Operation::RunEngineeringCheck
    }

    pub(crate) fn argv(&self) -> Vec<String> {
        match self {
            Self::CargoCheck { package, .. } => {
                let mut args = vec!["check".into(), "--locked".into()];
                append_package(&mut args, package);
                args
            }
            Self::CargoTest {
                package, filter, ..
            } => {
                let mut args = vec!["test".into(), "--locked".into()];
                append_package(&mut args, package);
                if let Some(filter) = filter {
                    args.push("--".into());
                    args.push(filter.0.clone());
                }
                args
            }
            Self::CargoClippy { package, .. } => {
                let mut args = vec!["clippy".into(), "--locked".into()];
                append_package(&mut args, package);
                args.extend(["--".into(), "-D".into(), "warnings".into()]);
                args
            }
            Self::CargoFmtCheck { .. } => {
                vec!["fmt".into(), "--all".into(), "--".into(), "--check".into()]
            }
        }
    }

    pub(crate) fn cwd(&self) -> &RelativeCwd {
        match self {
            Self::CargoCheck { cwd, .. }
            | Self::CargoTest { cwd, .. }
            | Self::CargoClippy { cwd, .. }
            | Self::CargoFmtCheck { cwd } => cwd,
        }
    }

    pub fn canonical_digest(&self) -> Result<String, phantom_authority::CanonicalJsonError> {
        Ok(hex::encode(sha2::Sha256::digest(
            phantom_authority::canonical_json_v1(self)?,
        )))
    }
}

fn append_package(args: &mut Vec<String>, package: &Option<PackageName>) {
    if let Some(package) = package {
        args.extend(["--package".into(), package.0.clone()]);
    } else {
        args.push("--workspace".into());
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct PackageName(
    #[schemars(
        length(min = 1, max = 128),
        regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
    )]
    String,
);

impl PackageName {
    pub fn parse(value: impl Into<String>) -> Result<Self, ActionError> {
        let value = value.into();
        if value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            && valid_bounded(&value, 128, |byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
            })
        {
            Ok(Self(value))
        } else {
            Err(ActionError::InvalidPackage)
        }
    }
}

impl<'de> Deserialize<'de> for PackageName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct TestFilter(
    #[schemars(
        length(min = 1, max = 128),
        regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
    )]
    String,
);

impl TestFilter {
    pub fn parse(value: impl Into<String>) -> Result<Self, ActionError> {
        let value = value.into();
        if value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            && valid_bounded(&value, 128, |byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
            })
        {
            Ok(Self(value))
        } else {
            Err(ActionError::InvalidFilter)
        }
    }
}

impl<'de> Deserialize<'de> for TestFilter {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct RelativeCwd(#[schemars(length(min = 1, max = 512))] String);

impl RelativeCwd {
    pub fn workspace_root() -> Self {
        Self(".".into())
    }

    pub fn parse(value: impl Into<String>) -> Result<Self, ActionError> {
        let value = value.into();
        let path = Path::new(&value);
        if value.is_empty()
            || value.len() > 512
            || value.contains('\0')
            || path.is_absolute()
            || (value != "."
                && path
                    .components()
                    .any(|component| !matches!(component, Component::Normal(_))))
        {
            return Err(ActionError::InvalidCwd);
        }
        Ok(Self(value))
    }

    #[cfg(test)]
    pub(crate) fn resolve(&self, root: &Path) -> std::path::PathBuf {
        if self.0 == "." {
            root.to_path_buf()
        } else {
            root.join(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for RelativeCwd {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

fn valid_bounded(value: &str, max: usize, allowed: impl Fn(u8) -> bool) -> bool {
    !value.is_empty() && value.len() <= max && value.bytes().all(allowed)
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ActionError {
    #[error("invalid package name")]
    InvalidPackage,
    #[error("invalid test filter")]
    InvalidFilter,
    #[error("working directory must be a contained relative path")]
    InvalidCwd,
}

use sha2::Digest;

#[cfg(test)]
mod tests {
    use super::*;

    fn cwd(value: &str) -> RelativeCwd {
        RelativeCwd::parse(value).unwrap()
    }

    #[test]
    fn package_and_filter_accept_only_bounded_cargo_safe_names() {
        for ok in ["phantom-core", "a", "x_y.z", "A1-b_2.c"] {
            assert!(PackageName::parse(ok).is_ok(), "{ok}");
        }
        // Option-like, spaced, shell-ish, empty, non-ASCII, NUL, or oversize
        // input must never reach cargo's argv.
        for bad in [
            "",
            "-p",
            "--manifest-path",
            ".hidden",
            "_x",
            "a b",
            "a;b",
            "a/b",
            "a\0b",
            "pâckage",
            "a:b",
        ] {
            assert_eq!(
                PackageName::parse(bad),
                Err(ActionError::InvalidPackage),
                "{bad:?}"
            );
        }
        assert!(PackageName::parse("a".repeat(128)).is_ok());
        assert!(PackageName::parse("a".repeat(129)).is_err());

        // A filter additionally allows `::` module paths but is never option-like.
        assert!(TestFilter::parse("audit::tests::name_1").is_ok());
        for bad in ["", "--nocapture", "-x", ":lead", "a b", "a\nb", "a*"] {
            assert_eq!(
                TestFilter::parse(bad),
                Err(ActionError::InvalidFilter),
                "{bad:?}"
            );
        }
        assert!(TestFilter::parse("t".repeat(129)).is_err());
    }

    #[test]
    fn cwd_must_stay_inside_the_workspace() {
        for ok in [".", "crates", "crates/phantom-core", "a.b/c-d"] {
            assert!(RelativeCwd::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "/",
            "/etc",
            "..",
            "../x",
            "a/../b",
            "a/..",
            "./a",
            "a\0b",
            &"a/".repeat(300),
        ] {
            assert_eq!(
                RelativeCwd::parse(bad),
                Err(ActionError::InvalidCwd),
                "{bad:?}"
            );
        }
        assert_eq!(RelativeCwd::workspace_root(), cwd("."));
    }

    #[test]
    fn cwd_resolves_under_the_root() {
        let root = Path::new("/ws");
        assert_eq!(cwd(".").resolve(root), root);
        assert_eq!(cwd("a/b").resolve(root), root.join("a/b"));
    }

    #[test]
    fn argv_pins_locked_and_scopes_to_the_named_package_or_workspace() {
        let pkg = Some(PackageName::parse("fixture").unwrap());
        let check = |package| EngineeringAction::CargoCheck {
            package,
            cwd: cwd("."),
        };
        assert_eq!(
            check(pkg.clone()).argv(),
            ["check", "--locked", "--package", "fixture"]
        );
        assert_eq!(check(None).argv(), ["check", "--locked", "--workspace"]);

        let test = EngineeringAction::CargoTest {
            package: pkg.clone(),
            filter: Some(TestFilter::parse("name").unwrap()),
            cwd: cwd("."),
        };
        assert_eq!(
            test.argv(),
            ["test", "--locked", "--package", "fixture", "--", "name"]
        );
        let unfiltered = EngineeringAction::CargoTest {
            package: None,
            filter: None,
            cwd: cwd("."),
        };
        assert_eq!(unfiltered.argv(), ["test", "--locked", "--workspace"]);

        let clippy = EngineeringAction::CargoClippy {
            package: None,
            cwd: cwd("."),
        };
        assert_eq!(
            clippy.argv(),
            ["clippy", "--locked", "--workspace", "--", "-D", "warnings"]
        );
        assert_eq!(
            EngineeringAction::CargoFmtCheck { cwd: cwd("x") }.argv(),
            ["fmt", "--all", "--", "--check"]
        );
    }

    #[test]
    fn every_action_requires_the_engineering_check_operation() {
        let action = EngineeringAction::CargoFmtCheck { cwd: cwd(".") };
        assert_eq!(
            action.required_operation(),
            phantom_authority::Operation::RunEngineeringCheck
        );
    }

    #[test]
    fn deserialization_applies_the_same_validation_and_rejects_unknown_fields() {
        let ok: EngineeringAction = serde_json::from_str(
            r#"{"action":"cargo_check","package":"phantom-core","cwd":"crates"}"#,
        )
        .unwrap();
        assert_eq!(ok.cwd(), &cwd("crates"));

        for bad in [
            r#"{"action":"cargo_check","cwd":"../x"}"#,
            r#"{"action":"cargo_check","package":"--evil","cwd":"."}"#,
            r#"{"action":"cargo_test","filter":"-x","cwd":"."}"#,
            r#"{"action":"cargo_check","cwd":".","extra":1}"#,
            r#"{"action":"cargo_publish","cwd":"."}"#,
            r#"{"action":"cargo_check"}"#,
        ] {
            assert!(
                serde_json::from_str::<EngineeringAction>(bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn digest_is_stable_and_binds_every_field() {
        let base = EngineeringAction::CargoTest {
            package: Some(PackageName::parse("a").unwrap()),
            filter: Some(TestFilter::parse("f").unwrap()),
            cwd: cwd("."),
        };
        let digest = base.canonical_digest().unwrap();
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(digest, base.clone().canonical_digest().unwrap());

        let reparsed: EngineeringAction =
            serde_json::from_str(&serde_json::to_string(&base).unwrap()).unwrap();
        assert_eq!(reparsed.canonical_digest().unwrap(), digest);

        let variants = [
            EngineeringAction::CargoTest {
                package: Some(PackageName::parse("b").unwrap()),
                filter: Some(TestFilter::parse("f").unwrap()),
                cwd: cwd("."),
            },
            EngineeringAction::CargoTest {
                package: Some(PackageName::parse("a").unwrap()),
                filter: None,
                cwd: cwd("."),
            },
            EngineeringAction::CargoTest {
                package: Some(PackageName::parse("a").unwrap()),
                filter: Some(TestFilter::parse("f").unwrap()),
                cwd: cwd("sub"),
            },
            EngineeringAction::CargoCheck {
                package: Some(PackageName::parse("a").unwrap()),
                cwd: cwd("."),
            },
        ];
        for variant in variants {
            assert_ne!(variant.canonical_digest().unwrap(), digest, "{variant:?}");
        }
    }
}
