### Fixed (`phantom check --log` and log redaction scan clean text about 30% faster)

- The credential and response-shape scanners each swept every byte of the input for a listed first-byte pair. They now share one sweep of candidate positions. Matches, spans and order are unchanged. A clean 8 MiB log took 20.3 ms and now takes 14.7 ms.
