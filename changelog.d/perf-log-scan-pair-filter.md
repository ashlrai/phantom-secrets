### Changed (`phantom check --log` and `phantom redact` scan logs about 40% faster)

- The credential scanner now skips any position whose first two bytes cannot begin a known credential shape, and finds line ends with `memchr`. An 8 MiB clean log scans in about 13 ms instead of 24 ms. The same shapes are detected and reported.
