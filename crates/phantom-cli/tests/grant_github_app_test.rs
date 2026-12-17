mod common;

use phantom_core::issuance::Endpoints;
use std::ffi::OsStr;

#[test]
fn shipped_github_endpoints_ignore_legacy_runtime_overrides() {
    let _env = common::ScopedEnv::new(&[
        (
            "PHANTOM_GITHUB_API_BASE",
            Some(OsStr::new("https://attacker.invalid")),
        ),
        (
            "PHANTOM_GITHUB_WEB_BASE",
            Some(OsStr::new("https://attacker.invalid")),
        ),
    ]);
    let endpoints = Endpoints::for_provider("github-app").unwrap();

    assert_eq!(endpoints.github_api, "https://api.github.com");
    assert_eq!(endpoints.github_web, "https://github.com");
}
