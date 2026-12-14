### CI (macOS and Windows legs off pull requests and the merge queue)

- Pull requests and the merge queue run Ubuntu jobs only. The `Affected build (macos)` and `Affected build (windows)` jobs are removed, the `install smoke (macos)` and `install smoke (windows)` jobs run on schedule and manual dispatch only, and `Affected tests` runs on Ubuntu. The daily run still tests macOS, Linux, and Windows. `CI Gate` and its needs are unchanged.
