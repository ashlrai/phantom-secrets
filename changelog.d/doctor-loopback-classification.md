### Fixed (`phantom doctor` loopback checks)

- `phantom doctor --all` no longer reports a gateway base URL as loopback when
  a backslash hides the real host (`http://other.example\@localhost`), and it
  now classifies every bracketed IPv6 host by its address: `[0:0:0:0:0:0:0:1]`
  and `[::ffff:127.0.0.1]` are loopback, `[2001:db8::1]` is non-loopback
  instead of unparseable.
- The LiteLLM checks in `phantom doctor` use the same classifier. A host name
  that only starts with `127.` (`127.other.example`) no longer counts as
  loopback, so such an `api_base` is not reported as routed through Phantom
  and such a `--host` is reported as a public bind.
