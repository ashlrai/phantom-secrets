### Removed (unused core import reader)

- Removed `phantom_core::importers::import_from`, its private file reader and `MAX_COMPETITOR_IMPORT_BYTES`. `phantom import --from` already reads the file with its own reader in the CLI and only asks core for the parser (`importers::parser_for`), so nothing shipped called them. `AGENTS.md` and `CLAUDE.md` now name `parser_for` as the dispatcher.
- Removed the `HookError::Permissions` variant, which nothing constructs: the pre-commit hook is written executable in one step.
