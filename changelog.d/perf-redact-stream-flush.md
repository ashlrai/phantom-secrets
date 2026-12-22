### Changed (`phantom redact --stream` is several times faster on bulk logs)

- `phantom redact --stream` now flushes whenever it is about to wait for more input, instead of after every line. A slow producer still sees each line at once, while a 41 MB log of 400,000 lines piped to a file finishes in about 0.3 s instead of 2.3 s.
- A long line no longer slows down every line after it. The command used to wipe its whole line buffer after each line, so one line near the 1 MiB limit made each later line cost about a millisecond; it now wipes only the bytes it used.
