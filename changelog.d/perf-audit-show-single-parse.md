### Fixed (`phantom audit show` reads a large log about 2x faster)

- Each line in the newest 8 MiB window was parsed twice when `--op` or `--name` was set, and fully built into a JSON tree when it was not. Each line is now parsed once, and only validated when there is no filter. Output, skipped-line counts and warnings are unchanged. An 8 MiB window took 55 ms unfiltered and 101 ms filtered; it now takes 24 ms and 57 ms.
