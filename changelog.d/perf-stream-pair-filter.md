### Changed (streamed responses scrub about 1.8 times faster)

- A streamed response byte that could open a credential prefix, such as the `s` in "tokens", is now settled by a two-byte check instead of running every matcher. A clean 8 MiB event stream scrubs in about 23 ms instead of 42 ms. The same bytes are redacted as before.
