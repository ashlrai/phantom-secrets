### Fixed (keychain and cloud errors name the real fix)

- A locked or unreadable OS keychain while signing in, opening the cloud vault key, or loading the team keypair no longer says "check your network". The error now says to unlock the keychain from a terminal.
- A set `PHANTOM_API_URL` now says to unset it (`unset PHANTOM_API_URL`), not to check the network and log in again.
- A corrupt keychain index no longer suggests `phantom init`, which hits the same error. It names the index entry and says secret values were not touched. A corrupt metadata sidecar says to restore it rather than delete it, since deleting it would drop expiry, rotation and read-only protections.
- An unreadable lifecycle-metadata refusal and a `.phantom.toml` change during `phantom remove` now name the command to run next.
- MCP cloud and team tools now return sign-in, plan, version-conflict, Phantom Cloud and keychain failures as `-32600` user-fixable state errors with a next step, not as `-32603` server faults. A cloud copy that will not decrypt or parse explains why and what to push or log in with.
