### Security (video tooling dependencies)

- `video/` now overrides Remotion's exact pins so `semver` resolves to 6.3.2 or
  7.8.6 (GHSA-rfgr-cjwv-66j6) and `ws` to 8.23.0 or later
  (GHSA-37g9-w4hg-h9qr). This clears the failing Dependabot security update.
