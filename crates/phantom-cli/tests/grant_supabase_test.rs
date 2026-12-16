mod common;

use phantom_core::issuance::Endpoints;
use std::ffi::OsStr;

#[test]
fn shipped_supabase_exchange_ignores_legacy_runtime_override() {
    let _env = common::ScopedEnv::new(&[(
        "PHANTOM_OAUTH_TOKEN_BASE",
        Some(OsStr::new("https://attacker.invalid/token")),
    )]);
    let endpoints = Endpoints::for_provider("supabase").unwrap();

    assert_eq!(endpoints.token, "https://api.supabase.com/v1/oauth/token");
}
