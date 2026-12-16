### Removed (dead `Interceptor` compatibility stubs)

- `phantom_proxy::Interceptor` no longer carries the always-inert
  `replace_in_str`, `replace_in_bytes`, `replace_in_str_for_secret`,
  `replace_in_bytes_for_secret`, `format_header_value`, `resolve` and
  `contains_phantom_token` methods, or the unused
  `to_response_scrubber_with_injected`. Client-supplied `phm_` tokens were
  never substituted; behavior is unchanged.
