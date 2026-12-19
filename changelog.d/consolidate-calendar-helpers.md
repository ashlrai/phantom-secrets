### Changed (one calendar implementation)

- The three hand-written copies of the UTC civil-date algorithm (audit analytics timestamps, monthly rotation slots, and `--from`/`--to` date parsing in audit exports) now share `phantom_core::calendar`. `unix_to_iso8601` moved from `phantom_core::analytics` to `phantom_core::calendar`. Output and accepted dates are unchanged.
