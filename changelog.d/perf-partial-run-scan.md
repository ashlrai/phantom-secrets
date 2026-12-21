### Changed (proxy response scrubbing is about four times faster)

- Scrubbing a buffered response body for partial echoes of a protected value now skips text that cannot hold one, instead of hashing every 12-byte window. A clean 1 MB JSON body scrubs in about 0.85 ms instead of 3.5 ms, and streamed responses benefit too. The same partial runs are redacted as before.
