### Changed (streamed responses scrub clean bytes about 8x faster)

- The streaming response scrubber now forwards runs of bytes that cannot begin a managed value or a known credential prefix without running the per-byte matchers. Clean 8 MiB streamed bodies went from about 6 MiB/s to about 49 MiB/s. Redaction output is unchanged at every chunk size.
