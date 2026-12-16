### Changed (common errors name the cause and the exact command to fix it)

- Missing project config, unparseable `.phantom.toml` or `.env`, a missing or already-existing secret, an expired Phantom Cloud login, a sync version conflict, a plan-gated command, and Phantom Cloud HTTP failures (rate limit, server fault, client failure) now say what happened and the next command to run (`phantom init`, `phantom list`, `phantom add NAME --stdin`, `phantom login`, `phantom cloud pull`, `phantom doctor`). Messages never echo response bodies or values.
- Removed the unused `PhantomError::ProxyError` variant.
