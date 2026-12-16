### Changed (failure messages name the next command)

- Sixteen more CLI failures now say what happened and the exact command to run next: `rotate --shadow`/`--provider` without `--name`, `import --from` with `--passphrase-file`, `unwrap` without a package.json, `exec` with no command, `reveal` without a terminal, a mismatched reveal or `mcp-approve` confirmation, a failed clipboard copy, `leaks` policy/audit-log read failures, `upgrade` with no releases or a read-only install target, and an over-long secret name for `remove`.
