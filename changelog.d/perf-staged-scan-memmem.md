### Fixed (`phantom check --staged` scans code about 45 times faster)

- The staged-code credential scan tested every byte against nine prefixes. It now jumps between prefix hits with a substring search. Findings, order and labels are unchanged: a test compares the scan with the old per-byte version on overlapping and nested prefixes. A 4 MB diff took 55 to 67 ms and now takes 1.3 ms.
