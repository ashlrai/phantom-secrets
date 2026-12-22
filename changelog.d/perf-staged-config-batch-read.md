### Changed (faster `phantom check --staged`)

- `phantom check --staged` reads every staged dotenv, `.envrc` and `.phantom.toml` blob with one `git cat-file --batch` spawn instead of one `git show` per file. A commit staging six such files drops from about 86 ms to 25 ms in the check. Findings and refusal messages are unchanged: a file the batch cannot account for is read on its own.
