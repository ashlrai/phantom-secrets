### Fixed (actionable errors)

- `phantom sync` with an empty vault, a `--platform` filter that matches no
  target, or a blocked dry run now says why and names the next command.
- `phantom watch` names `phantom init` when there is nothing to watch and says
  what shape a malformed dotenv needs; `phantom unwrap` reports a bad
  `package.json` with the same line/column wording as `phantom wrap`.
- `phantom validate schedule` lists the accepted intervals on a bad one, and
  the trusted-terminal refusals for cloud and schedule changes say to rerun
  from an interactive terminal.
