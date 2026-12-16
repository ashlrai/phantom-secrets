### Changed (one copy of the query-URL, terminal-check and nonce helpers)

- The consent engines for PKCE, Supabase, Stripe, Vercel and Sentry build
  their browser URLs through one `issuance::build_query_url` instead of four
  private copies of the same percent-encoder and query builder.
- CLI commands that require an attached terminal share
  `util::terminals_attached`, and the typed-challenge commands share
  `util::fresh_confirmation_nonce`. Refusal messages, challenges and prompts
  are unchanged.
