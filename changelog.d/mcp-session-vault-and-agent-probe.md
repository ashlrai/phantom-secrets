### Changed (MCP vault reuse and `phantom agent status` probe)

- The MCP server keeps one vault backend handle per project for the length of a session, so the encrypted-file vault derives its key once instead of once per tool call. Every operation still re-locks and re-reads the current ciphertext, so writes from another process and a stale passphrase surface the same as on a fresh open.
- `phantom agent status` and the MCP agent readiness report open the vault only after every dotenv file has parsed, and no longer run a throwaway first pass. A malformed dotenv reports its parse finding without spending a vault unlock.
