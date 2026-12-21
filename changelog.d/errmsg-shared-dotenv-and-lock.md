### Changed (error messages)

- A managed dotenv that does not parse is now reported the same way by
  `status`, `why`, `start`, `add`, `import`, `pull`, `copy`, `expiry`, `rotate`,
  `env`, `doctor` and `init --dry-run`: what was skipped, the line to fix
  (one `KEY=value` per line, each name once), and `phantom doctor` to see it.
- A project lock that could not be taken is reported with one message by
  `wrap`, `unwrap`, `env`, `rotate`, `doctor --fix`, `agent setup` and
  `setup --client claude`: another phantom command is probably still writing,
  so wait and rerun.
- `phantom setup --client codex` says what is wrong with an unreadable
  `~/.codex/config.toml`, that nothing was changed, and how to move it aside.
- `phantom unwrap` reports an unwritable or unsupported `package.json` with the
  same next steps as `phantom wrap`; `phantom watch` explains a watcher the
  operating system refused to start.
