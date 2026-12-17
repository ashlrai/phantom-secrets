### Changed (pre-commit hook lookup runs git once)

- Finding the effective pre-commit hook now takes one `git rev-parse` call instead of three. That lookup runs in `phantom doctor`, `phantom agent status`, `phantom init`, the MCP status and doctor tools, and hook installs. In a git repository `phantom doctor` drops from about 32 ms to about 13 ms (macOS, release build). The rules are unchanged: a hook path that holds a line break, is not UTF-8, or contains `..` is still refused, and a lookup that fails inside a work tree is still reported as an error rather than as "not a git repository".
