# GUI fixtures

Every fixture in this directory is written from its real backend builder — never invent a field that the builder does not produce. When a builder's output shape changes, update the matching fixture directly from the builder alongside the UI view-model mapping.

The advisor fixtures are pinned to their builders by `tests/test_advisor_permission_modes.py` (`test_the_advisor_state_fixture_is_the_builders_output`, `test_the_advisor_settings_fixture_is_the_builders_output`, `test_the_advisor_permissions_fixture_is_the_builders_output`, `test_the_permission_events_fixture_is_the_watchers_output`), so a hand edit that drifts from the builder fails the suite. The one substitution is `[advisor] workspace`: the fixture names the POSIX folder the docs use, and the builder is given a folder the test machine has.

## Fixture to builder map

| Fixture | Endpoint | Backend builder |
|---|---|---|
| `advisor-conversation.json` | `GET /ui/api/advisor/conversations/<id>` | GUI advisor panel contract (`GET /ui/api/advisor/conversations/<id>`) |
| `advisor-permission-events.json` | `GET /ui/api/advisor/turns/<turn_id>/stream` | `advisor._permission_watcher()` (`permission_request` and `permission_answer` events) |
| `advisor-permissions.json` | `GET /ui/api/advisor/permissions?turn=<id>` | `advisor_permissions.list_requests()`, `advisor_permissions.record_request()`, `advisor_permissions.answer_request()`, `advisor_permissions.summary_of()` |
| `advisor-proposals.json` | `GET /ui/api/advisor/proposals?conversation=<id>` | GUI decisions/proposals contract (`GET /ui/api/advisor/proposals`) |
| `advisor-state.json` | `GET /ui/api/advisor/state` | `EngineApi.advisor_state()` (`permission_mode`, `permission_modes_offered`, `workspace` and `workspace_refused` included) |
| `alerts.json` | `GET /api/v1/alerts` | GUI alerts contract (`GET /api/v1/alerts`, `agimaestro_alerts`) |
| `agents.json` | `GET /api/v1/agents` | `mcp_server._handle_agimaestro_agents_overview()`, `discovery.snapshot_to_dict()`, `advisor.AdvisorStatus.to_dict()` |
| `apply-policy.json` | `GET /api/v1/apply-policy` | `apply_policy.get_policy()`, `apply_policy.list_policies()`, `apply_policy.DEFAULT_POLICY` |
| `benchmarks.json` | `GET /api/v1/benchmarks` | `benchmarks.store.benchmarks_document()`, `benchmarks.declarations.resolve_benchmarks()` |
| `context.json` | `GET /api/v1/context` | `runtime_context.store.context_document()`, `runtime_context.declaration.spec()` |
| `decision-preview.json` | `POST /ui/api/ops/preview` (alias `/ui/api/decisions/preview`) | GUI operations/decisions contract (`POST /ui/api/ops/preview`) |
| `discovered-projects.json` | `GET /ui/api/projects/discover` | `EngineApi.projects_discover()`, `cli.discover_antigravity_projects()` (each item marked `registered` and `project_key`) |
| `execution-job.json` | `GET /api/v1/jobs/<id>` | `EngineApi.job_document()`, `engine.jobs.job_document()`, `engine.execution._result()` |
| `finding.json` | `GET /api/v1/findings/<id>` | `EngineApi.finding_document()`, `finding_detail.finding_document()`, `finding_merge._source_record()`, `review.list_project_findings()` |
| `findings.json` | `GET /api/v1/findings` | `EngineApi.findings_document()`, `review.list_project_findings()`, `learning.attach_learned_rank()`, `runtime_signals.usage.attach_runtime_seen()` |
| `job.json` | `GET /api/v1/jobs/<id>` | `EngineApi.job_document()`, `engine.jobs.job_document()`, `budget.usage_document()` |
| `jobs.json` | `GET /api/v1/jobs` | `EngineApi.jobs_document()`, `engine.jobs.job_summary()` |
| `learning-rules.json` | `GET /api/v1/learning/rules` | `learning.rules_document()`, `learning.routing_document()` |
| `mcp-clients.json` | `GET /api/v1/mcp/clients` | `mcp_auth.list_clients()` (`PUBLIC_COLUMNS`, never tokens or hashes) |
| `notifications.json` | `GET /api/v1/notifications/webhook` | `EngineApi.webhook_document()`, `notifications.read_webhook()`, `notifications.webhook_origin()` |
| `models.json` | `GET /api/v1/models` | `model_catalog.catalog_overview()`, `model_routing_proposals.pending_proposal()`, `table_history()`, `auto_approval_summary()`, `routing_table_health()`, `measurement_overview()`, `RoutingTable.to_dict()`, `model_probes.probe_summary()` |
| `offmachine-previews.json` | `POST /ui/api/ops/preview` | Off-machine download, autostart install/uninstall, MCP registration/revocation, and embedding provider preview contracts |
| `operation-previews.json` | `POST /ui/api/ops/preview` | Critical model operations, remediation replan, execution start, and Engine restart/stop preview contracts |
| `project-settings.json` | `GET /api/v1/projects/<key>/settings` | `EngineApi.project_settings_document()`, `project_settings.get_settings()` |
| `projects.json` | `GET /api/v1/projects` | `EngineApi.projects_document()`, `mcp_server._status_projects()` |
| `routine-previews.json` | `POST /ui/api/ops/preview` | Routine preview contracts: `runtime.pull`, `schedule.run_all`, `maintenance.recover`, `maintenance.verify_backup` |
| `send-previews.json` | `POST /ui/api/ops/preview` | Off-machine send preview contracts: `report.upload`, `advisories.export`, `notify.webhook_set`, `notify.webhook_remove`, `engine.rotate_token` |
| `run.json` | `GET /api/v1/runs/<run_id>` | `EngineApi.run_document()` (`audit_runs` row plus its `report_publications` row, ADR 0020 §6) |
| `runtime-previews.json` | `POST /ui/api/ops/preview` | Off-machine preview contracts: `context.set`, `context.remove`, `context.check`, `runtime.add`, `runtime.remove`, `runtime.exposure`, `bench.run` |
| `runtime-sources.json` | `agimaestro runtime list --json` (no HTTP route yet) | `runtime_signals.list_sources()`, `runtime_signals.exposure_of()` |
| `runs.json` | `GET /api/v1/runs` | `EngineApi.runs_document()` (`audit_runs` table) |
| `schedules.json` | `GET /api/v1/schedules` | `EngineApi.schedules_document()`, `engine.schedules.schedule_document()` |
| `settings.json` | `GET /api/v1/settings` | `EngineApi.settings_document()`, `gui_settings.settings_document()`, and the advisor block (`[advisor] permission_mode`, `workspace`, `permission_modes_offered`, `warnings`) |
| `tools.json` | `GET /api/v1/tools` | `EngineApi.tools_document()`, `tool_runner.tools_status()` |
| `upkeep.json` | `GET /ui/api/upkeep` (alias `GET /api/v1/upkeep`) | Upkeep contract (ADR 0025: `enabled`, `last_check`, `actions`, `counts`, `learned`, `review`, `update`) |
| `usage.json` | `GET /api/v1/usage` | `usage.build_usage()`, `usage._quota_document()`, `usage._forecast()`, `quota_reserve.reserve_document()` |
