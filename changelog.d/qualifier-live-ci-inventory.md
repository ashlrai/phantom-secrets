### Release (manual full CI inventory matches the live CI)

- The release qualifier now requires the install smoke and OS gate jobs of a full manual CI run, and requires Affected tests to be skipped there. Every existing required job and critical step is unchanged, and any extra, missing or renamed job still refuses the release.
