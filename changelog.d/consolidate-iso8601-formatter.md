### Changed (one UTC timestamp formatter)

- Four hand-rolled copies of the Unix-seconds to `YYYY-MM-DDTHH:MM:SSZ` conversion (MCP server, leak alerts, posture history, `phantom audit` display) now call `phantom_core::analytics::unix_to_iso8601`. Output is unchanged. Removed the public `phantom_core::posture::rfc3339_utc`.
