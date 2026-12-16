### Removed (unused compatibility code)

- The `phantom_proxy::Interceptor` methods that only passed client bytes
  through or duplicated `ResponseScrubber` (`replace_in_*`, `resolve`,
  `contains_phantom_token*`, `format_header_value`, `scrub_response_*`,
  `max_secret_len`, `len`, `is_empty`, `to_response_scrubber`). Nothing in
  Phantom called them; the proxy still forwards client bodies unchanged and
  scrubs responses through `ResponseScrubber`.
- `phantom_vault::shadowing`, the metadata model behind the disabled
  `rotate --shadow` and `--promote` flags. No command read it.
- `phantom_core::secret_detector`; use `phantom_core::redact`, which it
  re-exported.
- `scripts/ci/first-failure.mjs`, which no workflow ran.
