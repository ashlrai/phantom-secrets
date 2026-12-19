### Fixed (actionable errors)

- `phantom watch` names `phantom init` when there is nothing to watch and says
  what shape a malformed dotenv needs; `phantom unwrap` reports a bad
  `package.json` with the same line/column wording as `phantom wrap`.
- `phantom validate schedule` lists the accepted intervals on a bad one, and
  the trusted-terminal refusal for cloud vault effects says to rerun from an
  interactive terminal.
