### Changed (vault unlock, proxy start/stop and staged-check errors name the next step)

- An encrypted-file vault that will not decrypt now names its path and says to set `PHANTOM_VAULT_PASSPHRASE` to the passphrase the secrets were stored with, or, if that passphrase is right, to move the damaged file aside and restore from `phantom import FILE` or `phantom cloud pull`. A missing, empty or unreadable stored fallback passphrase says the same, and the keychain-fallback failure no longer prints two `Vault error:` prefixes.
- Vault lock failures name the directory to check; data from a newer Phantom (vault, team blob or key share) points to `phantom upgrade --check-only`.
- `phantom start` with nothing to proxy, `phantom stop` outside a terminal or with no legacy state, and `phantom check --staged` git or non-UTF-8 failures now say what to run next and name the staged file.
