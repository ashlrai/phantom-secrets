### Fixed

- `phantom check --staged` includes added content that resembles a Git patch header.
- `phantom exec` reports the original batch vault failure and stops before launching the child. Only a missing entry in the default environment triggers a lookup under the legacy name.
- Proxy session and approval checks use the shared `subtle` constant-time byte comparison.
- Debug output redacts Phantom mappings, including mappings in token maps. Generation test failures report the failed condition without printing dotenv contents.
- Vault lock errors display the directory separately from the Unix permissions command, so the command works with spaces in directory names.
