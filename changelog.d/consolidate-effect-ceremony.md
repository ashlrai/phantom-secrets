### Changed (one typed-effect ceremony and one preflight config reader)

- `phantom cloud`, `phantom team`, `phantom audit` and `phantom export`/`import` now print their effect preamble, the agent-authority warning and the typed-challenge prompt through one shared helper, in place of four copies. `phantom cloud` and `phantom team` read `.phantom.toml` for preflight through one shared reader in place of two copies. Prompts, refusal messages and behavior are unchanged.
