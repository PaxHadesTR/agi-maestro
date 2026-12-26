-- Schema (no data) of a live Antigravity Auditor (v1) database, for the import-v1 migration tests.

-- PRAGMA user_version = 0; 63 objects.

CREATE TABLE account_profiles (
            user_profile_id TEXT PRIMARY KEY,
            label TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE application_account_contexts (
            account_context_id TEXT PRIMARY KEY,
            user_profile_id TEXT NOT NULL REFERENCES account_profiles(user_profile_id),
            application_instance_id TEXT NOT NULL REFERENCES application_instances(application_instance_id),
            application_id TEXT NOT NULL,
            provider TEXT NOT NULL,
            authentication_mode TEXT NOT NULL CHECK(authentication_mode IN (
                'SUBSCRIPTION','OAUTH_SUBSCRIPTION','API_KEY','ENTERPRISE',
                'ORGANIZATION_MANAGED','LOCAL_ONLY','UNKNOWN'
            )),
            account_scope TEXT NOT NULL DEFAULT 'USER_ACCOUNT',
            workspace_scope TEXT,
            subscription_tier TEXT,
            subscription_source TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK(subscription_source IN (
                'APPLICATION_RUNTIME','OFFICIAL_READ_ONLY_INTERFACE',
                'USER_DECLARED','ADMIN_POLICY','UNKNOWN'
            )),
            entitlement_state TEXT NOT NULL DEFAULT 'UNKNOWN',
            metadata_json TEXT NOT NULL DEFAULT '{}',
            observed_at TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE application_instances (
            application_instance_id TEXT PRIMARY KEY,
            user_profile_id TEXT NOT NULL REFERENCES account_profiles(user_profile_id),
            application_id TEXT NOT NULL,
            installation_state TEXT NOT NULL,
            packaging_mode TEXT NOT NULL DEFAULT 'unknown',
            version TEXT,
            executable_basename TEXT,
            evidence_ref TEXT,
            observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE apply_policies (
            project_key TEXT PRIMARY KEY,
            policy_json TEXT NOT NULL,
            updated_by TEXT NOT NULL,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE audit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_key TEXT,
    run_id TEXT,
    event_type TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
, actor TEXT DEFAULT 'system', broker_id TEXT DEFAULT 'broker-local', exec_id TEXT, approval_id TEXT, request_id TEXT, before_state_digest TEXT, after_state_digest TEXT, auth_ref TEXT, payload_digest TEXT, prev_event_hash TEXT, event_hash TEXT, result TEXT DEFAULT 'SUCCESS');

CREATE TABLE audit_quality_metrics (
    metric_id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    audit_run_id TEXT NOT NULL UNIQUE REFERENCES audit_runs(run_id),
    verification_run_id TEXT REFERENCES audit_verification_runs(verification_run_id),
    primary_model_id TEXT,
    verifier_model_id TEXT,
    skill_version_hash TEXT,
    total_primary_candidates INTEGER NOT NULL DEFAULT 0,
    verifier_discovered_candidates INTEGER NOT NULL DEFAULT 0,
    confirmed_findings INTEGER NOT NULL DEFAULT 0,
    partially_confirmed_findings INTEGER NOT NULL DEFAULT 0,
    rejected_findings INTEGER NOT NULL DEFAULT 0,
    unverifiable_findings INTEGER NOT NULL DEFAULT 0,
    evidence_validation_failures INTEGER NOT NULL DEFAULT 0,
    fabricated_reference_detections INTEGER NOT NULL DEFAULT 0,
    severity_changes INTEGER NOT NULL DEFAULT 0,
    confidence_changes INTEGER NOT NULL DEFAULT 0,
    remediation_proposals_rejected INTEGER NOT NULL DEFAULT 0,
    dispatch_failures INTEGER NOT NULL DEFAULT 0,
    verification_duration_seconds REAL,
    actual_subagent_invocations INTEGER NOT NULL DEFAULT 0,
    finding_precision REAL,
    evidence_accuracy REAL,
    false_positive_rate REAL,
    severity_calibration_rate REAL,
    remediation_safety_rate REAL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
, requested_model TEXT, observed_model TEXT, model_attestation_status TEXT, total_tokens INTEGER NOT NULL DEFAULT 0, cross_model_verified INTEGER NOT NULL DEFAULT 0);

CREATE TABLE "audit_runs" (
                run_id TEXT PRIMARY KEY,
                project_key TEXT NOT NULL REFERENCES projects(project_key),
                trigger_source TEXT NOT NULL DEFAULT 'scheduled',
                status TEXT NOT NULL CHECK(status IN (
                    'IDLE','PREFLIGHT','PRIMARY_AUDIT_RUNNING','DISPATCHED','ANALYZING',
                    'VERIFICATION_PENDING','VERIFICATION_DISPATCHING','VERIFICATION_RUNNING',
                    'EVIDENCE_VALIDATION','READY_FOR_REVIEW','PENDING_APPROVAL',
                    'VERIFICATION_FAILED','VERIFICATION_BLOCKED','VERIFICATION_STALE','VERIFICATION_UNCERTAIN',
                    'RECOVERABLE','FAILED','STALE','COMPLETED','PARTIAL','ARCHIVED',
                    'INGESTED','APPROVED','EXECUTING','ROLLED_BACK','QUARANTINED','RECOVERED','SKIPPED'
                )),
                snapshot_id TEXT,
                base_commit TEXT,
                working_tree_hash TEXT,
                retry_count INTEGER NOT NULL DEFAULT 0,
                max_retries INTEGER NOT NULL DEFAULT 2,
                heartbeat_at TEXT,
                superseded_by TEXT,
                started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                finished_at TEXT,
                agent_conversation_id TEXT,
                primary_model TEXT,
                primary_model_attestation TEXT,
                report_path TEXT,
                summary_json TEXT,
                error TEXT
            , evidence_anomaly_json TEXT, completed_by_review INTEGER NOT NULL DEFAULT 0);

CREATE TABLE audit_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL UNIQUE REFERENCES audit_runs(run_id),
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    repo_path TEXT NOT NULL,
    base_commit_sha TEXT NOT NULL,
    working_tree_hash TEXT NOT NULL,
    file_hashes_json TEXT NOT NULL DEFAULT '{}',
    snapshot_complete INTEGER NOT NULL DEFAULT 1 CHECK(snapshot_complete IN (0,1)),
    incomplete_reason TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE audit_verification_runs (
    verification_run_id TEXT PRIMARY KEY,
    audit_run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    snapshot_id TEXT NOT NULL,
    base_commit_sha TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN (
        'PENDING','DISPATCHING','RUNNING','EVIDENCE_VALIDATION',
        'FINALIZED','COMPLETED','FAILED','BLOCKED','STALE','UNCERTAIN','ARCHIVED'
    )),
    verifier_conversation_id TEXT,
    verifier_model_id TEXT,
    verifier_model_source TEXT NOT NULL DEFAULT 'UNVERIFIED',
    verifier_agent_id TEXT,
    invocation_mechanism TEXT,
    subagent_invocations INTEGER NOT NULL DEFAULT 0,
    dispatch_attempt INTEGER NOT NULL DEFAULT 0,
    submission_count INTEGER NOT NULL DEFAULT 0,
    submitted_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    started_at TEXT,
    completed_at TEXT,
    error_code TEXT,
    error_message TEXT,
    idempotency_key TEXT NOT NULL UNIQUE
, requested_model TEXT, observed_model TEXT, verifier_attestation_status TEXT NOT NULL DEFAULT 'MODEL_ATTESTATION_INCOMPLETE', input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0, thinking_tokens INTEGER NOT NULL DEFAULT 0, total_tokens INTEGER NOT NULL DEFAULT 0, execution_duration REAL NOT NULL DEFAULT 0.0, permission_capability_status TEXT NOT NULL DEFAULT 'READ_ONLY_UNVERIFIED');

CREATE TABLE candidate_findings (
    candidate_id TEXT PRIMARY KEY,
    candidate_finding_id TEXT NOT NULL,
    run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    snapshot_id TEXT NOT NULL,
    base_commit_sha TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
    confidence TEXT NOT NULL CHECK(confidence IN ('CONFIRMED','LIKELY','SPECULATIVE')),
    file_path TEXT,
    symbol TEXT,
    line_start INTEGER,
    line_end INTEGER,
    evidence TEXT NOT NULL,
    impact TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    file_sha256 TEXT,
    evidence_sha256 TEXT,
    source_origin TEXT NOT NULL DEFAULT 'PRIMARY' CHECK(source_origin IN ('PRIMARY','VERIFIER_DISCOVERED')),
    discovered_by_conversation_id TEXT,
    discovered_in_verification_run_id TEXT,
    status TEXT NOT NULL DEFAULT 'CANDIDATE' CHECK(status IN ('CANDIDATE','CONFIRMED','PARTIALLY_CONFIRMED','REJECTED','UNVERIFIABLE','STALE','ARCHIVED')),
    canonical_finding_id TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(run_id, candidate_finding_id),
    UNIQUE(run_id, fingerprint)
);

CREATE TABLE decisions (
    decision_id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    decision TEXT NOT NULL CHECK(decision IN ('APPLY','DEFER','DISMISS','SKIP')),
    note TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
, run_id TEXT, actor TEXT NOT NULL DEFAULT 'user', superseded INTEGER NOT NULL DEFAULT 0);

CREATE TABLE execution_approvals (
    approval_id TEXT PRIMARY KEY,
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    approval_token TEXT NOT NULL UNIQUE,
    approved_finding_ids TEXT NOT NULL,
    base_commit TEXT NOT NULL,
    working_tree_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'AUTHORIZED' CHECK(status IN ('AUTHORIZED','CONSUMED','REVOKED','EXPIRED')),
    authorized_by TEXT NOT NULL DEFAULT 'user',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TEXT NOT NULL
, single_use_nonce TEXT, consumed_at TEXT, cbeat_payload TEXT, cbeat_signature TEXT, allowed_scope_digest TEXT, evidence_digest TEXT, test_policy_digest TEXT, max_repair_attempts INTEGER DEFAULT 2, execution_id TEXT, policy_snapshot TEXT);

CREATE TABLE execution_leases (
            lease_id TEXT PRIMARY KEY,
            exec_id TEXT NOT NULL REFERENCES execution_runs(exec_id),
            worker_id TEXT NOT NULL,
            fencing_token INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL CHECK(status IN ('ACTIVE', 'EXPIRED', 'RELEASED', 'REVOKED')),
            acquired_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            expires_at TEXT NOT NULL,
            last_heartbeat_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            lease_ttl_seconds INTEGER NOT NULL DEFAULT 300
        );

CREATE TABLE execution_runs (
    exec_id TEXT PRIMARY KEY,
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    approval_id TEXT NOT NULL REFERENCES execution_approvals(approval_id),
    status TEXT NOT NULL CHECK(status IN ('PREFLIGHT','RUNNING','VERIFYING','COMPLETED','PARTIAL','FAILED','QUARANTINED','STALE','ROLLED_BACK')),
    worktree_path TEXT,
    branch_name TEXT,
    base_commit TEXT NOT NULL,
    working_tree_hash TEXT NOT NULL,
    retry_count INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 2,
    integration_test_passed INTEGER,
    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT,
    error TEXT
, review_branch TEXT, heartbeat_at TEXT, review_commit TEXT, tests_json TEXT, delivery_json TEXT);

CREATE TABLE execution_worktree_ops (
    op_id TEXT PRIMARY KEY,
    exec_id TEXT NOT NULL UNIQUE,
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    approval_id TEXT NOT NULL REFERENCES execution_approvals(approval_id),
    repo_path TEXT NOT NULL,
    worktree_path TEXT NOT NULL,
    branch_name TEXT,
    base_commit TEXT,
    worktree_existed_before INTEGER NOT NULL DEFAULT 0 CHECK(worktree_existed_before IN (0,1)),
    branch_existed_before INTEGER NOT NULL DEFAULT 0 CHECK(branch_existed_before IN (0,1)),
    status TEXT NOT NULL CHECK(status IN ('PREPARING','INTENT_RECORDED','WORKTREE_CREATED','COMMITTED','COMPENSATED','COMPENSATION_FAILED')),
    error TEXT,
    cleanup_error TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE finding_checkpoints (
            checkpoint_id TEXT PRIMARY KEY,
            exec_id TEXT NOT NULL REFERENCES execution_runs(exec_id),
            finding_id TEXT NOT NULL REFERENCES findings(finding_id),
            base_commit TEXT NOT NULL,
            scope_digest TEXT NOT NULL,
            manifest_hash TEXT NOT NULL,
            checkpoint_path TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE', 'QUARANTINED', 'RESTORED')),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            quarantine_reason TEXT
        );

CREATE TABLE finding_executions (
    finding_exec_id TEXT PRIMARY KEY,
    exec_id TEXT NOT NULL REFERENCES execution_runs(exec_id),
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    status TEXT NOT NULL CHECK(status IN ('PENDING','REVALIDATED','IN_PROGRESS','VERIFIED','ROLLED_BACK','SKIPPED_RECONCILIATION','FAILED')),
    checkpoint_id TEXT,
    checkpoint_path TEXT,
    repair_attempts INTEGER NOT NULL DEFAULT 0 CHECK(repair_attempts >= 0 AND repair_attempts <= 2),
    happy_test_passed INTEGER,
    adversarial_test_passed INTEGER,
    red_team_passed INTEGER,
    red_team_notes TEXT,
    diff_summary TEXT,
    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT,
    error TEXT, commit_sha TEXT,
    UNIQUE(exec_id, finding_id)
);

CREATE TABLE finding_history (
    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    run_id TEXT REFERENCES audit_runs(run_id),
    from_lifecycle TEXT,
    to_lifecycle TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system',
    reason TEXT,
    evidence_hash TEXT,
    file_blob_hash TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE finding_verification_results (
    result_id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_finding_id TEXT NOT NULL,
    verification_run_id TEXT NOT NULL REFERENCES audit_verification_runs(verification_run_id),
    audit_run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    verdict TEXT NOT NULL CHECK(verdict IN ('CONFIRMED','PARTIALLY_CONFIRMED','REJECTED','UNVERIFIABLE')),
    verified_severity TEXT NOT NULL CHECK(verified_severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
    verified_confidence TEXT NOT NULL CHECK(verified_confidence IN ('CONFIRMED','LIKELY','SPECULATIVE')),
    technical_rationale TEXT NOT NULL,
    corrected_claim TEXT,
    source_evidence_json TEXT NOT NULL,
    remediation_review TEXT NOT NULL,
    remediation_safe INTEGER NOT NULL DEFAULT 1 CHECK(remediation_safe IN (0,1)),
    acceptance_criteria TEXT NOT NULL,
    evidence_validation_status TEXT NOT NULL DEFAULT 'PENDING' CHECK(evidence_validation_status IN ('PENDING','PASSED','VALID','FAILED','INVALID','UNVERIFIABLE','STALE','FABRICATED_REFERENCE')),
    evidence_validation_details_json TEXT NOT NULL DEFAULT '{}',
    reviewed_file_hashes_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, duplicate_of TEXT,
    UNIQUE(verification_run_id, candidate_finding_id)
);

CREATE TABLE "findings" (
                finding_id TEXT PRIMARY KEY,
                project_key TEXT NOT NULL REFERENCES projects(project_key),
                run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
                fingerprint TEXT NOT NULL,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL CHECK(severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
                confidence TEXT NOT NULL CHECK(confidence IN ('CONFIRMED','LIKELY','SPECULATIVE')),
                file_path TEXT,
                symbol TEXT,
                line_start INTEGER,
                line_end INTEGER,
                evidence TEXT NOT NULL,
                impact TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                evidence_hash TEXT,
                file_blob_hash TEXT,
                first_seen_run_id TEXT,
                last_seen_run_id TEXT,
                lifecycle TEXT NOT NULL DEFAULT 'OPEN' CHECK(lifecycle IN ('OPEN','DEFERRED','DISMISSED','SKIPPED','RESOLVED','STALE','ARCHIVED','REJECTED','APPROVED','SUPPRESSED')),
                dismissed_reason TEXT,
                dismissed_evidence_hash TEXT,
                dismissed_file_blob_hash TEXT,
                verification_status TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED' CHECK(verification_status IN ('CANDIDATE','VERIFIED','CONFIRMED','PARTIALLY_VERIFIED','PARTIALLY_CONFIRMED','REJECTED','UNVERIFIABLE','LEGACY_UNVERIFIED','STALE')),
                execution_eligible INTEGER NOT NULL DEFAULT 0 CHECK(execution_eligible IN (0,1)),
                remediation_safe INTEGER NOT NULL DEFAULT 1 CHECK(remediation_safe IN (0,1)),
                verification_run_id TEXT,
                verified_by_run_id TEXT,
                verified_at TEXT,
                verifier_conversation_id TEXT,
                evidence_validation_status TEXT NOT NULL DEFAULT 'UNCHECKED',
                snapshot_id TEXT,
                base_commit_sha TEXT,
                acceptance_criteria TEXT,
                remediation_review TEXT,
                technical_rationale TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, "model_independent" INTEGER NOT NULL DEFAULT 0,
                UNIQUE(project_key, fingerprint)
            );

CREATE TABLE model_benchmark_runs (
            run_id TEXT PRIMARY KEY,
            backend TEXT NOT NULL,
            model_slug TEXT NOT NULL,
            bench_version TEXT NOT NULL,
            bench_sha256 TEXT NOT NULL,
            suite TEXT NOT NULL,
            rep INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL CHECK(status IN ('OK','INVALID_OUTPUT','ERROR','ATTESTATION_FAILED')),
            score REAL,
            metrics_json TEXT NOT NULL DEFAULT '{}',
            total_tokens INTEGER,
            latency_seconds REAL,
            conversation_id TEXT,
            error TEXT,
            started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL
        );

CREATE TABLE model_budget_reservations (
    reservation_id TEXT PRIMARY KEY,
    audit_run_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    finding_fingerprint TEXT,
    task_type TEXT NOT NULL,
    estimated_tokens INTEGER NOT NULL DEFAULT 0,
    reserved_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    lease_expires_at TEXT NOT NULL
);

CREATE TABLE model_budget_usage (
    usage_id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_run_id TEXT,
    model_id TEXT NOT NULL,
    task_type TEXT NOT NULL,
    finding_fingerprint TEXT,
    tokens_consumed INTEGER NOT NULL DEFAULT 0,
    request_count INTEGER NOT NULL DEFAULT 1,
    recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE model_capability_evidence (
            evidence_row_id TEXT PRIMARY KEY,
            capability_profile_id TEXT NOT NULL REFERENCES model_capability_profiles(capability_profile_id),
            dimension TEXT NOT NULL CHECK(dimension IN (
                'REASONING','ARCHITECTURE','CODING','DEBUGGING','TOOL_CALLING',
                'STRUCTURED_OUTPUT','LONG_CONTEXT','MULTIMODAL',
                'PARALLEL_AGENT_COORDINATION','ADVERSARIAL_VERIFICATION'
            )),
            status TEXT NOT NULL CHECK(status IN (
                'VERIFIED','DOCUMENTED','USER_REPORTED','EXPERIMENTAL','UNKNOWN','NOT_SUPPORTED'
            )),
            evidence_source TEXT NOT NULL,
            confidence TEXT NOT NULL DEFAULT 'UNKNOWN',
            model_version TEXT,
            evidence_ref TEXT,
            notes TEXT,
            observed_at TEXT NOT NULL,
            expires_at TEXT,
            recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE model_capability_profiles (
            capability_profile_id TEXT PRIMARY KEY,
            application_id TEXT NOT NULL,
            application_model_id TEXT NOT NULL,
            provider TEXT NOT NULL DEFAULT 'unknown',
            canonical_model_id TEXT,
            model_version TEXT,
            model_family TEXT NOT NULL DEFAULT 'UNKNOWN',
            variant TEXT,
            reasoning_effort_variant TEXT,
            is_orchestrator_wrapper INTEGER NOT NULL DEFAULT 0 CHECK(is_orchestrator_wrapper IN (0,1)),
            orchestrator_wrapper_identity TEXT,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(application_id, application_model_id)
        );

CREATE TABLE model_catalog_snapshots (
            snapshot_id TEXT PRIMARY KEY,
            backend TEXT NOT NULL,
            catalog_sha256 TEXT NOT NULL,
            model_count INTEGER NOT NULL,
            models_json TEXT NOT NULL,
            diff_json TEXT NOT NULL DEFAULT '{}',
            observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE model_catalog_state (
            backend TEXT PRIMARY KEY,
            last_checked_at TEXT NOT NULL,
            last_status TEXT NOT NULL CHECK(last_status IN ('INITIAL','UNCHANGED','CHANGED','ERROR')),
            last_snapshot_id TEXT REFERENCES model_catalog_snapshots(snapshot_id),
            last_error TEXT,
            consecutive_errors INTEGER NOT NULL DEFAULT 0
        );

CREATE TABLE model_dispatches (
    dispatch_id TEXT PRIMARY KEY,
    audit_run_id TEXT REFERENCES audit_runs(run_id),
    verification_run_id TEXT REFERENCES audit_verification_runs(verification_run_id),
    finding_fingerprint TEXT,
    task_type TEXT NOT NULL,
    task_risk TEXT NOT NULL,
    requested_model TEXT NOT NULL,
    observed_model TEXT,
    reasoning_level TEXT,
    model_identity_source TEXT NOT NULL DEFAULT 'UNVERIFIED',
    model_attestation_status TEXT NOT NULL DEFAULT 'MODEL_ATTESTATION_INCOMPLETE',
    routing_policy_version TEXT NOT NULL,
    conversation_id TEXT,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    thinking_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    execution_duration REAL NOT NULL DEFAULT 0.0,
    fallback_reason TEXT,
    error_code TEXT,
    error_message TEXT,
    permission_capability_status TEXT NOT NULL DEFAULT 'READ_ONLY_UNVERIFIED',
    dispatch_status TEXT NOT NULL,
    decision_reason TEXT,
    idempotency_key TEXT UNIQUE,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE model_effort_profiles (
            effort_profile_id TEXT PRIMARY KEY,
            application_id TEXT NOT NULL,
            application_model_id TEXT NOT NULL,
            account_context_id TEXT REFERENCES application_account_contexts(account_context_id),
            supported_efforts_json TEXT NOT NULL DEFAULT '[]',
            raw_supported_efforts_json TEXT NOT NULL DEFAULT '[]',
            default_effort TEXT NOT NULL DEFAULT 'UNKNOWN',
            raw_default_effort TEXT,
            selected_effort TEXT,
            independently_configurable INTEGER NOT NULL DEFAULT 0 CHECK(independently_configurable IN (0,1)),
            managed_by_orchestrator INTEGER NOT NULL DEFAULT 0 CHECK(managed_by_orchestrator IN (0,1)),
            orchestrator_structure_json TEXT,
            provenance TEXT NOT NULL DEFAULT 'UNKNOWN',
            evidence_ref TEXT,
            observed_at TEXT NOT NULL,
            recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE model_entitlement_observations (
            observation_id TEXT PRIMARY KEY,
            account_context_id TEXT NOT NULL REFERENCES application_account_contexts(account_context_id),
            application_instance_id TEXT NOT NULL REFERENCES application_instances(application_instance_id),
            application_id TEXT NOT NULL,
            model_id TEXT NOT NULL,
            entitlement_state TEXT NOT NULL CHECK(entitlement_state IN (
                'DOCUMENTED_ONLY','BUNDLED_CATALOG','CONFIGURED','RUNTIME_OBSERVED',
                'ACCOUNT_ENUMERATED','USER_DECLARED','USER_CONFIRMED_SELECTABLE',
                'SELECTABLE_VERIFIED','INVOCATION_OBSERVED','TEMPORARILY_UNAVAILABLE',
                'QUOTA_EXHAUSTED','POLICY_BLOCKED','NOT_SUPPORTED','UNKNOWN','ERROR'
            )),
            provenance TEXT NOT NULL,
            confidence TEXT NOT NULL DEFAULT 'UNKNOWN',
            evidence_ref TEXT NOT NULL,
            notes TEXT,
            observed_at TEXT NOT NULL,
            expires_at TEXT,
            recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE model_evidence_reports (
            report_id TEXT PRIMARY KEY,
            backend TEXT NOT NULL,
            researcher_model TEXT NOT NULL,
            catalog_snapshot_id TEXT,
            target_lines_json TEXT NOT NULL DEFAULT '{}',
            status TEXT NOT NULL CHECK(status IN ('COMPLETED','NO_VERIFIED_SCORES','NO_WEB_EVIDENCE','INVALID_OUTPUT','ERROR','ATTESTATION_FAILED')),
            scores_json TEXT NOT NULL DEFAULT '[]',
            rejected_json TEXT NOT NULL DEFAULT '[]',
            web_tool_calls INTEGER NOT NULL DEFAULT 0,
            issues_json TEXT NOT NULL DEFAULT '[]',
            conversation_id TEXT,
            attestation_status TEXT,
            error TEXT,
            created_at TEXT NOT NULL
        );

CREATE TABLE model_probe_runs (
            probe_run_id TEXT PRIMARY KEY,
            backend TEXT NOT NULL,
            model_slug TEXT NOT NULL,
            suite_version TEXT NOT NULL,
            catalog_snapshot_id TEXT,
            status TEXT NOT NULL CHECK(status IN ('PASSED','DEGRADED','FAILED','ERROR','ATTESTATION_FAILED')),
            score REAL,
            metrics_json TEXT NOT NULL DEFAULT '{}',
            conversation_id TEXT,
            attestation_status TEXT,
            error TEXT,
            started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL
        );

CREATE TABLE model_research_reports (
            report_id TEXT PRIMARY KEY,
            backend TEXT NOT NULL,
            researcher_model TEXT NOT NULL,
            catalog_snapshot_id TEXT,
            target_lines_json TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('COMPLETED','NO_WEB_EVIDENCE','INVALID_OUTPUT','ERROR','ATTESTATION_FAILED')),
            report_json TEXT NOT NULL DEFAULT '{}',
            web_tool_calls INTEGER NOT NULL DEFAULT 0,
            issues_json TEXT NOT NULL DEFAULT '[]',
            conversation_id TEXT,
            attestation_status TEXT,
            error TEXT,
            created_at TEXT NOT NULL
        );

CREATE TABLE notification_outbox (
    notification_id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_key TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE projects (
    project_key TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    repo_path TEXT NOT NULL UNIQUE,
    antigravity_project_id TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
    schedule_cron TEXT NOT NULL DEFAULT '0 4 * * 1',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
, repo_fingerprint TEXT, health_status TEXT NOT NULL DEFAULT 'HEALTHY', stale_timeout_seconds INTEGER NOT NULL DEFAULT 3600, max_retries INTEGER NOT NULL DEFAULT 2, min_free_mb INTEGER NOT NULL DEFAULT 500, last_known_commit TEXT, max_run_retries INTEGER NOT NULL DEFAULT 2, approval_mode TEXT NOT NULL DEFAULT 'simple', test_command TEXT, test_timeout_seconds INTEGER, delivery_mode TEXT NOT NULL DEFAULT 'local');

CREATE TABLE quarantined_worktrees (
    quarantine_id TEXT PRIMARY KEY,
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    exec_id TEXT NOT NULL REFERENCES execution_runs(exec_id),
    worktree_path TEXT NOT NULL,
    reason TEXT NOT NULL,
    preserved_diff_path TEXT,
    status TEXT NOT NULL DEFAULT 'QUARANTINED' CHECK(status IN ('QUARANTINED','CLEANED')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    cleaned_at TEXT
);

CREATE TABLE quota_observations (
            quota_observation_id TEXT PRIMARY KEY,
            account_context_id TEXT NOT NULL REFERENCES application_account_contexts(account_context_id),
            model_id TEXT,
            usage_category TEXT NOT NULL,
            quota_state TEXT NOT NULL CHECK(quota_state IN (
                'AVAILABLE','LOW','RATE_LIMITED','EXHAUSTED','UNKNOWN','NOT_EXPOSED','ERROR'
            )),
            remaining_quantity REAL,
            remaining_percentage REAL,
            reset_at TEXT,
            rate_limited INTEGER NOT NULL DEFAULT 0 CHECK(rate_limited IN (0,1)),
            source TEXT NOT NULL,
            evidence_ref TEXT NOT NULL,
            observed_at TEXT NOT NULL,
            expires_at TEXT,
            recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE routing_candidate_explanations (
            explanation_id INTEGER PRIMARY KEY AUTOINCREMENT,
            decision_id TEXT NOT NULL REFERENCES routing_decisions(decision_id),
            role TEXT NOT NULL,
            application_id TEXT NOT NULL,
            account_context_id TEXT NOT NULL,
            model_id TEXT NOT NULL,
            eligibility TEXT NOT NULL CHECK(eligibility IN ('ACCEPTED','REJECTED','CONDITIONAL','UNKNOWN')),
            reason_codes_json TEXT NOT NULL,
            explanation_text TEXT NOT NULL,
            details_json TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE routing_decisions (
            decision_id TEXT PRIMARY KEY,
            user_profile_id TEXT NOT NULL REFERENCES account_profiles(user_profile_id),
            task_profile_id TEXT NOT NULL,
            risk TEXT NOT NULL,
            status TEXT NOT NULL,
            plan_json TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE routing_table_versions (
            version_id TEXT PRIMARY KEY,
            host TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('PROPOSED','ACTIVE','SUPERSEDED','REJECTED','WITHDRAWN')),
            assignments_json TEXT NOT NULL,
            rationale_json TEXT NOT NULL DEFAULT '[]',
            evidence_json TEXT NOT NULL DEFAULT '{}',
            base_version TEXT,
            created_at TEXT NOT NULL,
            decided_at TEXT,
            decided_by TEXT,
            decision_note TEXT
        );

CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE skill_inventory (
    scope TEXT NOT NULL,
    skill_name TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    description TEXT,
    discovered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(scope, path)
);

CREATE TABLE user_routing_preferences (
            policy_id TEXT PRIMARY KEY,
            user_profile_id TEXT NOT NULL UNIQUE REFERENCES account_profiles(user_profile_id),
            policy_json TEXT NOT NULL,
            schema_version TEXT NOT NULL DEFAULT '1.0.0',
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

CREATE TABLE verification_dispatch_queue (
    job_id TEXT PRIMARY KEY,
    verification_run_id TEXT NOT NULL UNIQUE REFERENCES audit_verification_runs(verification_run_id),
    audit_run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    snapshot_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN (
        'QUEUED','CLAIMED','DISPATCHING','RUNNING','COMPLETED',
        'RETRYABLE_FAILURE','BLOCKED_CONFIGURATION','DISPATCH_UNCERTAIN','FAILED'
    )),
    idempotency_key TEXT NOT NULL UNIQUE,
    lease_owner TEXT,
    lease_token TEXT,
    claimed_at TEXT,
    lease_expires_at TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    next_attempt_at TEXT,
    verifier_conversation_id TEXT,
    last_error_code TEXT,
    last_error_message TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_acct_ctx_user_app ON application_account_contexts(user_profile_id, application_id);

CREATE INDEX idx_app_instances_user ON application_instances(user_profile_id, application_id);

CREATE INDEX idx_budget_res_run ON model_budget_reservations(audit_run_id, model_id);

CREATE INDEX idx_cap_ev_profile_dim ON model_capability_evidence(capability_profile_id, dimension);

CREATE INDEX idx_effort_app_model ON model_effort_profiles(application_id, application_model_id, account_context_id);

CREATE INDEX idx_ent_obs_acct_model ON model_entitlement_observations(account_context_id, model_id, observed_at);

CREATE UNIQUE INDEX idx_execution_approvals_nonce ON execution_approvals(single_use_nonce);

CREATE UNIQUE INDEX idx_execution_leases_active_exec ON execution_leases(exec_id) WHERE status = 'ACTIVE';

CREATE INDEX idx_execution_leases_exec_worker ON execution_leases(exec_id, worker_id);

CREATE INDEX idx_finding_checkpoints_exec_finding ON finding_checkpoints(exec_id, finding_id);

CREATE INDEX idx_model_benchmark_runs_model ON model_benchmark_runs(backend, bench_sha256, model_slug);

CREATE INDEX idx_model_catalog_snapshots_backend ON model_catalog_snapshots(backend, observed_at);

CREATE INDEX idx_model_evidence_reports_backend ON model_evidence_reports(backend, created_at);

CREATE INDEX idx_model_probe_runs_model ON model_probe_runs(backend, model_slug, suite_version);

CREATE INDEX idx_quota_obs_acct_model ON quota_observations(account_context_id, model_id, observed_at);

CREATE INDEX idx_route_cand_dec ON routing_candidate_explanations(decision_id, role);

CREATE UNIQUE INDEX ux_active_audit_per_project
               ON audit_runs(project_key) WHERE status IN (
                   'PREFLIGHT','PRIMARY_AUDIT_RUNNING','DISPATCHED','ANALYZING',
                   'VERIFICATION_PENDING','VERIFICATION_DISPATCHING','VERIFICATION_RUNNING',
                   'EVIDENCE_VALIDATION','READY_FOR_REVIEW','PENDING_APPROVAL'
               );

CREATE UNIQUE INDEX ux_routing_table_active_per_host ON routing_table_versions(host) WHERE status='ACTIVE';

CREATE UNIQUE INDEX ux_routing_table_proposed_per_host ON routing_table_versions(host) WHERE status='PROPOSED';
