### Changed (one alert reader, one anomaly class)

- `phantom audit alerts` and the MCP `phantom_audit_alerts` tool now list recorded alerts through one shared read-only reader, `phantom_core::leak_correlation::LeakIncidentAlerter::read_only`, and take the alerts file path and the backend labels (`webhook`, `slack`, `pagerduty`) from `phantom-core` in place of a copy each. Output, review plans and refusals are unchanged.
- `phantom_proxy::rate_limiter::AnomalyClass` is now a re-export of `phantom_core::audit::AnomalyClass` in place of a second copy of the enum. The serialized values (`normal`, `caution`, `alert`) and scores are unchanged.
