### Fixed (README documents the global `--debug` flag)

- The README Command Reference now lists the global flags (`--verbose`, `--debug`, `--quiet`, `--json`) and says `--debug` adds anyhow's numbered causes and a stack backtrace to a failure, matching `phantom --help`. `--debug` shipped in v0.8.25 but no user doc mentioned it.
