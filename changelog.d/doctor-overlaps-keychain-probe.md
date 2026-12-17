### Changed (faster `phantom doctor`)

- `phantom doctor` now starts the OS-keychain login probe and the read-only pre-commit hook inspection on background threads while the file checks run, instead of running them one after another. The report text, order and exit codes are unchanged; `doctor --fix` keeps its strictly sequential repair order.
