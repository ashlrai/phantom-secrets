### Removed (unused library helpers)

- Removed public helpers that nothing in the workspace called:
  `PostureLedger::default_location`, `ExportFilter::from_date_strings`,
  `ShadowedSecret::from_meta`, `StreamingScrubState::is_suppressing`,
  `AuditLeakScan::leak_event_count`, `LeakIncidentAlerter::load_recent_alerts` (use
  `scan_recent_alerts(n)?.alerts`), `SchedulerState::secs_until_next_run`,
  `mcp_approval::prune_stale_approvals`, and
  `rotation_provider::STRIPE_APP_SECRET_KEY_ENV`.
- Removed the `audit::log_batch_item_succeeded` and
  `audit::log_team_member_revoked` emitters. Batch vendor rotation and team
  member revocation are hard-denied, so neither event could be written.
