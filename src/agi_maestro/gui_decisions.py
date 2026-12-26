"""The GUI's decisions: one registry of families, each with a validator, a preview and a commit (ADR 0018 §3).

The GUI decides without a terminal, so the server has to prove two things before it acts: that a person is at the
browser (the GUI password, for a critical decision) and that what the person confirmed is what will happen (the
preview, and the token that pins it). This module owns the second half and the registry itself:

- **A family** is one decision the owner may make in the GUI. It has a validator (the payload's shape and the state
  it names), a preview builder (exactly what will happen, as items the confirmation shows) and a commit function.
  The commit calls the code path the terminal and the MCP tool already run — ``db.save_decisions``,
  ``finding_merge.unmerge_finding``, ``learning.undo_rule`` — and never a reimplementation of it, so a decision made
  in the GUI is the same record as the terminal's, with ``channel = "gui"`` and ``decided_by`` the operating-system
  user.
- **The class** of a family is what the GUI asks for it (ADR 0019 §2.1): ``routine`` needs the session and a
  confirmation, ``critical`` and ``offmachine`` also need the GUI password. ``findings.decide`` is ``critical`` when
  any item is an APPLY and ``routine`` otherwise; ``findings.unmerge`` and ``learning.undo`` are ``routine``, exactly
  as ADR 0018 §3 made them; every other family of ADR 0018 §3 is ``critical``. The preview answers the class, and
  ``critical`` stays ``class != "routine"`` for the GUI that reads it.
- **The preview token** is an HMAC over the family, the canonical payload and the canonical preview items, with a
  per-process random key, valid ten minutes. The commit recomputes the preview and compares, so a state that moved
  between the confirmation and the click is refused (``409 state_changed``) instead of applied to something the owner
  never saw.
- **The proposals** are the advisor's cards (ADR 0018 §4): the same validation and the same preview, stored in
  ``decision_proposals`` with the canonical preview's hash as their basis, so a card whose state moved is ``stale``
  and cannot be committed. A proposal decides nothing: only the owner's confirmation carries it out.

The preview runs the commit's own eligibility checks — ``db.decision_refusals`` for a batch,
``db.authorize_execution_checks`` for an authorization and ``execution_approval.resume_blocker`` for a resume, the
functions the commit paths also use and that write nothing — so a decision the commit would refuse is ``400 invalid``
with every refused item before the password is asked, instead of a confirmation the commit then refuses.

**The settings families** (ADR 0018 §2) are the same shape. ``project.settings`` takes exactly the keys
`project-settings set` takes and validates them with ``project_settings.validate_changes``, the function
``set_settings`` itself runs, so a value the terminal refuses is refused at the preview. ``config.set`` and
``config.reset`` are bounded by the allow-list of ``gui_settings``: a key it does not name is refused, so the GUI can
never write a credential, a path or a network endpoint, and the value is checked against the setting's type, bounds and
choices. Their commit is ``config_edit``, which rewrites one key of ``config.toml`` and reads the result back with the
program's own loader before it replaces the file. A change the program reads only at its next start carries a warning
(``gui_settings.SettingSpec.applies``).

The advisor guard the terminal path applies is applied here too: a process running as the advisor
(``AGI_MAESTRO_ROLE=advisor``) is refused, exactly as ``_require_human_terminal`` refuses it in the CLI.

**The routing, repository and learning families** are the same shape again, and every one of them is critical.
``routing.proposal.approve``, ``routing.proposal.reject``, ``routing.restore``, ``routing.deactivate`` and
``routing.auto_approve`` run ``model_routing_proposals``' own functions (``approve_proposal``, ``reject_proposal``,
``restore_version``, ``deactivate_table``, ``set_auto_approve``), and their preview reads the same stored row the
terminal's decision reads, so the confirmation names the same table and the same tier changes. ``rubrics.approve``,
``rubrics.revoke``, ``suppressions.approve`` and ``suppressions.revoke`` run ``rubrics``' and ``repo_suppressions``'
own ``approve``/``revoke``, and their preview is ``rubrics.approval_preview`` and
``repo_suppressions.approval_preview`` — the functions the terminal commands show their confirmation from — so the
confirmation carries the exact content being approved, escaped as repository text, and the hash the approval pins.
That hash is one of the preview's items, so the preview token covers it: a file that changes between the confirmation
and the click recomputes to other items and the commit is ``409 state_changed`` instead of pinning content the owner
never saw. ``learning.disable`` and ``learning.enable`` run ``learning.disable`` with the scope the terminal takes (no
project key is every project, one is that project), and their preview shows the switch before and after.

**``delivery.start``** is the last decision of ADR 0018 §3: starting a delivery the owner asks for, through the
existing delivery path with the trigger ``gui``. It runs ``executor.deliver_finalized_execution`` — the function
``agimaestro execute-approved --deliver-exec`` runs — and its preview is ``executor.delivery_preflight``, the check
that function itself calls, so an unknown or unfinished execution, one that already has its review branch or a
delivery job that still holds it, and a worktree that is gone, dirty or behind the repository are all ``400 invalid``
before the password is asked. The confirmation names the execution, the project's delivery mode, the merge blockers
``auto_delivery.merge_blockers`` computes and the findings the branch fixes, and its warnings say plainly that the
branch is pushed to the project's remote (and merged when the mode is ``auto_merge`` and nothing blocks). The answer
is the delivery state — the job, its status and the name of its log — and never a token.

**The Routine operations of ADR 0019 §2.1** are the same registry, with the class ``routine``: ``audit.start``,
``schedule.run_now``, ``jobs.cancel``, ``jobs.resume``, ``verification.recover``, ``maintenance.backup``,
``maintenance.integrity_check``, ``maintenance.prune``, ``notify.test`` and ``gui.logout_all``. Each runs the terminal
command's own code path — ``audit_launcher.start_audit_now``, ``schedules.run_now_document``, ``jobs.cancel``,
``jobs.resume``, ``verification.recover_verification_job``, ``db.backup_and_verify``,
``db.check_database_integrity``, ``maintenance.prune``, ``notifications.send_test_document`` and
``gui_auth.logout_all`` — and each preview says exactly what will happen, so the confirmation is the command's own
effect. They commit with the session alone: the password is what a ``critical`` or ``offmachine`` family asks for.

**The settings families of ADR 0019 §2.3** are the same registry again, and every one of them is ``critical``:
``config.set_table`` replaces one whole table of ``config.toml`` — an array of tables (``[[rubrics]]``,
``[[benchmarks]]``, ``[[ui_flows]]``) or a family of dotted tables (``[profiles.<name>]``, ``[backends.<name>]``,
``[budget.<kind>.<pool>]``, ``[quota.reserve.<pool>]``) — through ``config_edit.set_table``, with the program's
own loader for that table as the validator; ``schedule.set``, ``schedule.enable`` and ``schedule.disable`` run
``schedules.set_cron`` and ``schedules.set_enabled``, exactly ``agimaestro schedule set|enable|disable``;
``project.register`` runs ``cli.register_project``, exactly ``agimaestro register``, and ``project.remove`` runs
``cli.disable_project``, the one way a project leaves the schedule (the terminal has no command that removes
one); ``apply_policy.set`` and ``apply_policy.remove`` run ``apply_policy.merge_changes``, ``set_policy`` and
``remove_policy``, exactly ``agimaestro apply-policy set|remove``; and ``advisor.set`` runs
``advisor_settings.write_advisor_table`` after the terminal's own candidate check
(``advisor.advisor_rejection``), exactly ``agimaestro advisor set``.

**The quota-spending model operations and the Engine's control** (ADR 0019 §2, part 5) are the same registry once
more, and every one of them is ``critical``. ``models.sync``, ``models.measure``, ``models.probe``,
``models.research``, ``models.evidence`` and ``models.propose`` run ``model_ops``'s functions — the ones the terminal
commands run — as a ``model_task`` Engine job, because those commands run in the foreground in the terminal;
``models.setup`` enqueues the ``model_measure`` job the command itself enqueues; ``models.dispatch`` is
``agimaestro model-dispatch`` — one routed model call, as a ``model_dispatch`` job, with the routing decision the
program's own router makes named in the preview and never a model called there; ``remediations.replan`` runs
``remediation_replan.replan_unsafe_remediations`` as a ``remediation_replan`` job; ``execution.start`` runs
``executor.start_approved_execution``, exactly ``execute-approved --background``, with the approval
``resolve_execution_approval`` resolves and never its token; and ``engine.restart`` and ``engine.stop`` run
``engine.runner.restart_engine`` and ``engine.runner.stop_engine``. Each preview lists exactly what the operation will
spend — the models, the calls each one makes, the quota pool each one draws from and the budget scope — from the
program's own plans (``model_ops.sync_plan``, ``measure_plan``, ``probe_plan``, ``research_plan``, ``evidence_plan``),
and each refuses at the preview what the command refuses: a CLI that is not installed, a catalogue with nothing to
measure or probe, a run with nothing to replan, an approval that cannot start an execution. ``models.research``'s
confirmation names the lines it researches and the job researches exactly those (every policy-allowed line when none
is named), and the Engine's two families read ``engine.json``: a stop with no Engine running is ``400 invalid``, and a
restart says the Engine is not running instead of claiming jobs that are not there.

**The Off-machine and install families** (ADR 0019 §2.1, part 6a) are the same registry once more, and every one of
them is ``offmachine``: ``tools.pull``, ``embeddings.set``, ``engine.install``, ``engine.uninstall``, ``mcp.register``
and ``mcp.revoke``. Those commands are human-only in the terminal — an interactive terminal plus a typed confirmation
— and the GUI's confirmation plus the GUI password replaces that gate for the GUI path only; the terminal keeps its
gate. Each family runs the function the command runs after its own confirmation, so the effect is the terminal's:
``cli.tools_pull_plan`` and ``cli.pull_tool_images`` (as a ``tools_pull`` Engine job, because a download can take
minutes), ``cli.apply_embedding_choice``, ``cli.install_engine_autostart`` and ``cli.uninstall_engine_autostart``,
``cli.register_mcp_client`` and ``cli.revoke_mcp_client``. Each preview names exactly what the confirmation must name:
the registry, the size and the pinned digest of every image and the URL, the length and the SHA-256 of every asset,
with what is already present and skipped; the provider and, for ``local``, the Ollama model it pulls if missing or
that it uses an installed one; the platform mechanism, the task name or unit file, the environment names the entry
keeps and the GUI shortcut; and the client program, the configuration file it writes into and that a bearer token is
created there. The two Engine families never wait for the Engine that serves the request to stop: the entry is
installed or removed whole first, and the stop is written without waiting — ``engine.install`` hands the restart to
the helper ``engine.restart`` uses, which starts the entry the install just registered — so the answer reaches the
browser before the Engine stops.
**No secret appears in a preview, a commit answer, a job result or a log**: the previews are built with
the ``<token>`` placeholder, the registration's answer drops the token, and the ``generic`` client — whose whole point
is showing the token once — is refused, because the GUI may not show it.

**The repository's code and runtime** (ADR 0019 §2.1 and §2.2, part 6b) are the same registry once more. Seven of them
are ``offmachine`` — ``context.set``, ``context.remove``, ``context.check``, ``runtime.add``, ``runtime.remove``,
``runtime.exposure`` and ``bench.run`` — because each starts the repository's own code in the sandbox or configures
what is read from it, and four are ``routine`` — ``runtime.pull``, ``schedule.run_all``, ``maintenance.recover`` and
``maintenance.verify_backup`` — because each is bounded work the program already lets the bearer token start. Those
commands are human-only in the terminal, and the GUI's confirmation plus the GUI password replaces that gate for the
GUI path only; the terminal keeps its gate. Each family runs the function the command runs after its own confirmation
— ``cli.save_runtime_context``, ``cli.remove_runtime_context``, ``cli.check_runtime_context``,
``runtime_signals.add_source``, ``runtime_signals.remove_source``, ``runtime_signals.set_exposure``,
``cli.measure_benchmarks``, ``runtime_signals.pull_project_sources``, ``cli.run_all_schedules_now``,
``cli.run_recovery`` and ``cli.verify_backup_document`` — so the effect is the terminal's. ``context check`` and
``bench run`` start the repository's own code, which can take minutes, so each runs as an Engine job
(``context_check``, ``bench_run``) and the request answers the job's id and its log. Each preview names exactly what
the confirmation must name: the project and every field of a declaration before -> after with the environment's
**names** and never a value, the declaration removed and what stops running, the sandbox image with its pin and the
argv, the network, the limits and the timeout, the source kind and its target — with a ``command:`` source's exact
argv flagged ``runs_on_host`` — the source removed, the exposure before -> after and the backends that would receive
scrubbed templates, each benchmark with its command, the image, the limits and the time it may take, the sources a
pull reads, every enabled schedule, every step of the recovery pass and the backup a verification names.

**The off-machine sends and the credentials** (ADR 0019 §2.1 and §2.4, part 6c) are the same registry once more, and
every one of them is ``offmachine``: ``report.upload``, ``advisories.export``, ``notify.webhook_set``,
``notify.webhook_remove`` and ``engine.rotate_token``. Those commands are human-only in the terminal — an interactive
terminal plus a typed confirmation — and the GUI's confirmation plus the GUI password replaces that gate for the GUI
path only; the terminal keeps its gate. Each family runs the function the command runs after its own confirmation, so
the effect is the terminal's: ``sarif.upload_sarif`` with the pre-flight ``sarif.upload_plan`` recomputes,
``advisories.export_document``, ``notifications.write_webhook`` and ``notifications.remove_webhook_document``, and
``engine.api.rotate_token``. Each preview names exactly what the confirmation must name: the destination, the GitHub
repository, the ref and the commit, the repository's visibility, the number of results and rules in the SARIF
document, the files it names and the credential by name (the ``gh`` CLI's login, never its token); the repository the
issues are opened in, its visibility, each issue's title and its labels, and the advisories that already have an issue
and are skipped; the webhook by its scheme and host only, the events that leave the machine and the fields of each
POST; the host that stops receiving events; and the token replaced, the file the new one is written to, the clients
that use it and that the GUI session is unaffected. **No secret appears in a preview, a commit answer, an error, an
alert, an event or a job row**: the webhook's path and query are never named (ADR 0019 §2.4), the rotated token is
never returned, and a family whose payload carries a secret is never proposed as a card, because a card stores its
payload.
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import cli_exit
from agi_maestro.db import (
    ALLOWED_DECISIONS,
    authorize_execution_checks,
    connect,
    decision_refusals,
    save_decisions,
)
from agi_maestro.redaction import redact_text

# --- the families ----------------------------------------------------------------------------------------------------

FAMILY_FINDINGS_DECIDE = "findings.decide"
FAMILY_FINDINGS_UNMERGE = "findings.unmerge"
FAMILY_LEARNING_UNDO = "learning.undo"
FAMILY_EXECUTION_AUTHORIZE = "execution.authorize"
FAMILY_EXECUTION_RESUME = "execution.resume"
FAMILY_PROJECT_SETTINGS = "project.settings"
FAMILY_CONFIG_SET = "config.set"
FAMILY_CONFIG_RESET = "config.reset"
FAMILY_ROUTING_PROPOSAL_APPROVE = "routing.proposal.approve"
FAMILY_ROUTING_PROPOSAL_REJECT = "routing.proposal.reject"
FAMILY_ROUTING_RESTORE = "routing.restore"
FAMILY_ROUTING_DEACTIVATE = "routing.deactivate"
FAMILY_ROUTING_AUTO_APPROVE = "routing.auto_approve"
# The owner's pins ([routing.pins] of config.toml, ADR 0011 §11) written whole, and a manual table applied once:
# `routing.table.apply` stores a manual proposal and approves it in the same critical operation, so the owner sees one
# confirmation and one password for one decision.
FAMILY_ROUTING_PINS_SET = "routing.pins.set"
FAMILY_ROUTING_TABLE_APPLY = "routing.table.apply"
FAMILY_RUBRICS_APPROVE = "rubrics.approve"
FAMILY_RUBRICS_REVOKE = "rubrics.revoke"
FAMILY_SUPPRESSIONS_APPROVE = "suppressions.approve"
FAMILY_SUPPRESSIONS_REVOKE = "suppressions.revoke"
FAMILY_LEARNING_DISABLE = "learning.disable"
FAMILY_LEARNING_ENABLE = "learning.enable"
FAMILY_DELIVERY_START = "delivery.start"
# The Routine operations of ADR 0019 §2.1: each runs one terminal command's own code path.
FAMILY_AUDIT_START = "audit.start"
FAMILY_SCHEDULE_RUN_NOW = "schedule.run_now"
FAMILY_JOBS_CANCEL = "jobs.cancel"
FAMILY_JOBS_RESUME = "jobs.resume"
FAMILY_VERIFICATION_RECOVER = "verification.recover"
FAMILY_MAINTENANCE_BACKUP = "maintenance.backup"
FAMILY_MAINTENANCE_INTEGRITY_CHECK = "maintenance.integrity_check"
FAMILY_MAINTENANCE_PRUNE = "maintenance.prune"
FAMILY_NOTIFY_TEST = "notify.test"
FAMILY_GUI_LOGOUT_ALL = "gui.logout_all"
# The settings families of ADR 0019 §2.3: every table of config.toml, a schedule's cron and switch, a project's
# registration, the APPLY auto-approval policy and the advisor. Each is `critical`.
FAMILY_CONFIG_SET_TABLE = "config.set_table"
FAMILY_SCHEDULE_SET = "schedule.set"
FAMILY_SCHEDULE_ENABLE = "schedule.enable"
FAMILY_SCHEDULE_DISABLE = "schedule.disable"
FAMILY_PROJECT_REGISTER = "project.register"
FAMILY_PROJECT_REMOVE = "project.remove"
FAMILY_APPLY_POLICY_SET = "apply_policy.set"
FAMILY_APPLY_POLICY_REMOVE = "apply_policy.remove"
FAMILY_ADVISOR_SET = "advisor.set"
# The quota-spending model operations, the replan and the start of an approved execution (ADR 0019 §2, part 5), and
# the Engine's own control. Every one of them is `critical`.
FAMILY_MODELS_SYNC = "models.sync"
FAMILY_MODELS_MEASURE = "models.measure"
FAMILY_MODELS_PROBE = "models.probe"
FAMILY_MODELS_RESEARCH = "models.research"
FAMILY_MODELS_EVIDENCE = "models.evidence"
FAMILY_MODELS_SETUP = "models.setup"
FAMILY_MODELS_PROPOSE = "models.propose"
FAMILY_MODELS_REVIEW = "models.review"
FAMILY_MODELS_DISPATCH = "models.dispatch"
FAMILY_REMEDIATIONS_REPLAN = "remediations.replan"
FAMILY_EXECUTION_START = "execution.start"
FAMILY_ENGINE_RESTART = "engine.restart"
FAMILY_ENGINE_STOP = "engine.stop"
# The upkeep's own operations (ADR 0025 §6): undo what the program did by itself, run the pass now, and ask the
# origin for a newer version or install it.
FAMILY_UPKEEP_UNDO = "upkeep.undo"
FAMILY_UPKEEP_RUN = "upkeep.run"
FAMILY_UPDATE_CHECK = "update.check"
FAMILY_UPDATE_INSTALL = "update.install"
# The Off-machine and install families of ADR 0019 §2.1, part 6a: the downloads, the installs and the registrations
# into another program. Every one of them is `offmachine`.
FAMILY_TOOLS_PULL = "tools.pull"
FAMILY_EMBEDDINGS_SET = "embeddings.set"
# The remote embedding provider of ADR 0021 §2: adding one (its key is the payload, so it is a secret family and is
# never proposed) and removing one. Both are `offmachine`: the first sends a finding's text off the machine from then
# on, and the second deletes a credential.
FAMILY_EMBEDDINGS_PROVIDER_SET = "embeddings.provider_set"
FAMILY_EMBEDDINGS_PROVIDER_REMOVE = "embeddings.provider_remove"
FAMILY_ENGINE_INSTALL = "engine.install"
FAMILY_ENGINE_UNINSTALL = "engine.uninstall"
FAMILY_MCP_REGISTER = "mcp.register"
FAMILY_MCP_REVOKE = "mcp.revoke"
# The repository's code and runtime from the GUI (ADR 0019 §2.1, part 6b): the runtime context, the runtime log
# sources and their exposure, and the benchmarks. Every one of them is `offmachine` — each starts the repository's own
# code in the sandbox or configures what is read from it.
FAMILY_CONTEXT_SET = "context.set"
FAMILY_CONTEXT_REMOVE = "context.remove"
FAMILY_CONTEXT_CHECK = "context.check"
FAMILY_RUNTIME_ADD = "runtime.add"
FAMILY_RUNTIME_REMOVE = "runtime.remove"
FAMILY_RUNTIME_EXPOSURE = "runtime.exposure"
FAMILY_BENCH_RUN = "bench.run"
# The Routine operations of the same part (ADR 0019 §2.2): a pull, every enabled schedule now, the recovery pass and
# a backup's verification. Each needs the session and a confirmation, never the password.
FAMILY_RUNTIME_PULL = "runtime.pull"
FAMILY_SCHEDULE_RUN_ALL = "schedule.run_all"
FAMILY_MAINTENANCE_RECOVER = "maintenance.recover"
FAMILY_MAINTENANCE_VERIFY_BACKUP = "maintenance.verify_backup"
# The off-machine sends and the credentials from the GUI (ADR 0019 §2.1 and §2.4, part 6c): the SARIF upload, the
# advisory issues, the notification webhook and the API token's rotation. Every one of them is `offmachine` — each
# sends data off the machine or replaces a credential — and each is human-only in the terminal.
FAMILY_REPORT_UPLOAD = "report.upload"
FAMILY_ADVISORIES_EXPORT = "advisories.export"
FAMILY_NOTIFY_WEBHOOK_SET = "notify.webhook_set"
FAMILY_NOTIFY_WEBHOOK_REMOVE = "notify.webhook_remove"
FAMILY_ENGINE_ROTATE_TOKEN = "engine.rotate_token"
FAMILIES: tuple[str, ...] = (
    FAMILY_FINDINGS_DECIDE,
    FAMILY_FINDINGS_UNMERGE,
    FAMILY_LEARNING_UNDO,
    FAMILY_EXECUTION_AUTHORIZE,
    FAMILY_EXECUTION_RESUME,
    FAMILY_PROJECT_SETTINGS,
    FAMILY_CONFIG_SET,
    FAMILY_CONFIG_RESET,
    FAMILY_ROUTING_PROPOSAL_APPROVE,
    FAMILY_ROUTING_PROPOSAL_REJECT,
    FAMILY_ROUTING_RESTORE,
    FAMILY_ROUTING_DEACTIVATE,
    FAMILY_ROUTING_AUTO_APPROVE,
    FAMILY_ROUTING_PINS_SET,
    FAMILY_ROUTING_TABLE_APPLY,
    FAMILY_RUBRICS_APPROVE,
    FAMILY_RUBRICS_REVOKE,
    FAMILY_SUPPRESSIONS_APPROVE,
    FAMILY_SUPPRESSIONS_REVOKE,
    FAMILY_LEARNING_DISABLE,
    FAMILY_LEARNING_ENABLE,
    FAMILY_DELIVERY_START,
)
# The Routine operations of ADR 0019 §2.1, kept apart from the decisions of ADR 0018 §3: they are the terminal
# commands the owner may run from the GUI, not decisions on a finding, a setting or a table. The registry holds both.
# The last four are the Routine operations of part 6b — a pull, every enabled schedule now, the recovery pass and a
# backup's verification — which ADR 0019 §2.2 gives the session and a confirmation, never the password.
OPERATION_FAMILIES: tuple[str, ...] = (
    FAMILY_AUDIT_START,
    FAMILY_SCHEDULE_RUN_NOW,
    FAMILY_JOBS_CANCEL,
    FAMILY_JOBS_RESUME,
    FAMILY_VERIFICATION_RECOVER,
    FAMILY_MAINTENANCE_BACKUP,
    FAMILY_MAINTENANCE_INTEGRITY_CHECK,
    FAMILY_MAINTENANCE_PRUNE,
    FAMILY_NOTIFY_TEST,
    FAMILY_GUI_LOGOUT_ALL,
    FAMILY_RUNTIME_PULL,
    FAMILY_SCHEDULE_RUN_ALL,
    FAMILY_MAINTENANCE_RECOVER,
    FAMILY_MAINTENANCE_VERIFY_BACKUP,
    FAMILY_UPKEEP_UNDO,
    FAMILY_UPKEEP_RUN,
    FAMILY_UPDATE_CHECK,
)
# The settings families of ADR 0019 §2.3, kept apart from the decisions of ADR 0018 §3 and the Routine operations
# of ADR 0019 §2.1: they are the terminal's configuration commands, and every one of them is `critical`.
SETTINGS_FAMILIES: tuple[str, ...] = (
    FAMILY_CONFIG_SET_TABLE,
    FAMILY_SCHEDULE_SET,
    FAMILY_SCHEDULE_ENABLE,
    FAMILY_SCHEDULE_DISABLE,
    FAMILY_PROJECT_REGISTER,
    FAMILY_PROJECT_REMOVE,
    FAMILY_APPLY_POLICY_SET,
    FAMILY_APPLY_POLICY_REMOVE,
    FAMILY_ADVISOR_SET,
)
# The quota-spending model operations of ADR 0019 §2, kept apart from the decisions, the Routine operations and the
# settings: each spends model quota beyond one audit's bounded budget, and each is `critical`.
MODEL_FAMILIES: tuple[str, ...] = (
    FAMILY_MODELS_SYNC,
    FAMILY_MODELS_MEASURE,
    FAMILY_MODELS_PROBE,
    FAMILY_MODELS_RESEARCH,
    FAMILY_MODELS_EVIDENCE,
    FAMILY_MODELS_SETUP,
    FAMILY_MODELS_PROPOSE,
    FAMILY_MODELS_REVIEW,
    FAMILY_MODELS_DISPATCH,
    FAMILY_REMEDIATIONS_REPLAN,
    FAMILY_EXECUTION_START,
)
# The Engine's own control (ADR 0019 §2): stopping it stops the GUI, and a restart signs every session out.
ENGINE_FAMILIES: tuple[str, ...] = (FAMILY_ENGINE_RESTART, FAMILY_ENGINE_STOP)
# The program's own update (ADR 0025 §5, §6): `update.check` only asks the origin and is Routine; `update.install`
# replaces the code the Engine and the GUI run from, stops them both for about a minute, and is Critical.
UPDATE_FAMILIES: tuple[str, ...] = (FAMILY_UPDATE_CHECK, FAMILY_UPDATE_INSTALL)
# The Off-machine and install families of ADR 0019 §2.1, kept apart from everything else: each downloads, installs or
# registers the program into another program, and each is `offmachine`.
OFFMACHINE_FAMILIES: tuple[str, ...] = (
    FAMILY_TOOLS_PULL,
    FAMILY_EMBEDDINGS_SET,
    FAMILY_EMBEDDINGS_PROVIDER_SET,
    FAMILY_EMBEDDINGS_PROVIDER_REMOVE,
    FAMILY_ENGINE_INSTALL,
    FAMILY_ENGINE_UNINSTALL,
    FAMILY_MCP_REGISTER,
    FAMILY_MCP_REVOKE,
)
# The repository's code and runtime from the GUI (ADR 0019 §2.1, part 6b), kept apart from everything else: each of
# them starts the repository's own code in the sandbox or configures what is read from it, and each is `offmachine`.
REPOSITORY_FAMILIES: tuple[str, ...] = (
    FAMILY_CONTEXT_SET,
    FAMILY_CONTEXT_REMOVE,
    FAMILY_CONTEXT_CHECK,
    FAMILY_RUNTIME_ADD,
    FAMILY_RUNTIME_REMOVE,
    FAMILY_RUNTIME_EXPOSURE,
    FAMILY_BENCH_RUN,
)
# The off-machine sends and the credentials (ADR 0019 §2.1 and §2.4, part 6c), kept apart from everything else: each
# sends data off the machine or replaces a credential, and each is `offmachine`.
SEND_FAMILIES: tuple[str, ...] = (
    FAMILY_REPORT_UPLOAD,
    FAMILY_ADVISORIES_EXPORT,
    FAMILY_NOTIFY_WEBHOOK_SET,
    FAMILY_NOTIFY_WEBHOOK_REMOVE,
    FAMILY_ENGINE_ROTATE_TOKEN,
)
# The families whose payload carries a secret. A card stores its payload, so these are never proposed: the owner runs
# them from the operation's own screen, and the secret is never written to `decision_proposals` (ADR 0019 §2.4). The
# webhook's address is the secret here: its path and its query are what the program never shows. The remote embedding
# provider's key is the second (ADR 0021 §2): it is entered in the Settings screen and never stored in a card.
SECRET_FAMILIES: frozenset[str] = frozenset({FAMILY_NOTIFY_WEBHOOK_SET, FAMILY_EMBEDDINGS_PROVIDER_SET})
# Every family the registry answers: the decisions of ADR 0018 §3, the operations of ADR 0019 §2.1, the settings of
# ADR 0019 §2.3, the spending model operations, the Engine's control, the Off-machine and install families, the
# repository's code and runtime, and the off-machine sends and the credentials.
ALL_FAMILIES: tuple[str, ...] = (
    FAMILIES
    + OPERATION_FAMILIES
    + SETTINGS_FAMILIES
    + MODEL_FAMILIES
    + ENGINE_FAMILIES
    + UPDATE_FAMILIES
    + OFFMACHINE_FAMILIES
    + REPOSITORY_FAMILIES
    + SEND_FAMILIES
)

# --- the operation classes (ADR 0019 §2.1) ---------------------------------------------------------------------------
#
# The class decides what the GUI asks for a family: `routine` needs the session and a confirmation, `critical` and
# `offmachine` also need the GUI password. `offmachine` is the class of the downloads, installs, registrations,
# off-machine sends and sandbox starts of ADR 0019 §2.1: `tools.pull`, `embeddings.set`, `engine.install`/`uninstall`,
# `mcp.register`/`revoke` (part 6a) and the repository code and runtime families of part 6b; the answer names the class.
CLASS_ROUTINE = "routine"
CLASS_CRITICAL = "critical"
CLASS_OFFMACHINE = "offmachine"
CLASSES: tuple[str, ...] = (CLASS_ROUTINE, CLASS_CRITICAL, CLASS_OFFMACHINE)

# The label the GUI shows for each family's operation, and the one an alert's `remedy.operation` carries (ADR 0019 §1).
OPERATION_LABELS: dict[str, str] = {
    FAMILY_FINDINGS_DECIDE: "Save the decisions",
    FAMILY_FINDINGS_UNMERGE: "Split the merged finding",
    FAMILY_LEARNING_UNDO: "Undo the learning rule",
    FAMILY_EXECUTION_AUTHORIZE: "Authorize the execution",
    FAMILY_EXECUTION_RESUME: "Authorize the rest of the execution",
    FAMILY_PROJECT_SETTINGS: "Change the project's settings",
    FAMILY_CONFIG_SET: "Change the setting",
    FAMILY_CONFIG_RESET: "Reset the setting",
    FAMILY_ROUTING_PROPOSAL_APPROVE: "Approve the routing proposal",
    FAMILY_ROUTING_PROPOSAL_REJECT: "Reject the routing proposal",
    FAMILY_ROUTING_RESTORE: "Restore the routing table",
    FAMILY_ROUTING_DEACTIVATE: "Deactivate the routing table",
    FAMILY_ROUTING_AUTO_APPROVE: "Turn automatic routing approval on or off",
    FAMILY_ROUTING_PINS_SET: "Set the routing pins",
    FAMILY_ROUTING_TABLE_APPLY: "Apply a routing table once",
    FAMILY_RUBRICS_APPROVE: "Approve the repository rubrics",
    FAMILY_RUBRICS_REVOKE: "Revoke the repository rubrics",
    FAMILY_SUPPRESSIONS_APPROVE: "Approve the repository suppressions",
    FAMILY_SUPPRESSIONS_REVOKE: "Revoke the repository suppressions",
    FAMILY_LEARNING_DISABLE: "Turn the automatic suppression off",
    FAMILY_LEARNING_ENABLE: "Turn the automatic suppression on",
    FAMILY_DELIVERY_START: "Deliver the execution",
    FAMILY_AUDIT_START: "Start an audit",
    FAMILY_SCHEDULE_RUN_NOW: "Run the schedule now",
    FAMILY_JOBS_CANCEL: "Cancel the job",
    FAMILY_JOBS_RESUME: "Resume the job",
    FAMILY_VERIFICATION_RECOVER: "Recover the verification",
    FAMILY_MAINTENANCE_BACKUP: "Back up the database",
    FAMILY_MAINTENANCE_INTEGRITY_CHECK: "Check the database's integrity",
    FAMILY_MAINTENANCE_PRUNE: "Apply the retention limits",
    FAMILY_NOTIFY_TEST: "Send a test notification",
    FAMILY_GUI_LOGOUT_ALL: "Sign out of every GUI session",
    FAMILY_CONFIG_SET_TABLE: "Replace the table",
    FAMILY_SCHEDULE_SET: "Change the schedule's cron",
    FAMILY_SCHEDULE_ENABLE: "Enable the schedule",
    FAMILY_SCHEDULE_DISABLE: "Disable the schedule",
    FAMILY_PROJECT_REGISTER: "Register the project",
    FAMILY_PROJECT_REMOVE: "Disable the project",
    FAMILY_APPLY_POLICY_SET: "Change the APPLY policy",
    FAMILY_APPLY_POLICY_REMOVE: "Remove the APPLY policy",
    FAMILY_ADVISOR_SET: "Set the advisor",
    FAMILY_MODELS_SYNC: "Sync the model catalogue",
    FAMILY_MODELS_MEASURE: "Measure the models",
    FAMILY_MODELS_PROBE: "Probe the models",
    FAMILY_MODELS_RESEARCH: "Research the model lines",
    FAMILY_MODELS_EVIDENCE: "Collect published benchmark evidence",
    FAMILY_MODELS_SETUP: "Set up the model routing",
    FAMILY_MODELS_PROPOSE: "Propose a routing table",
    FAMILY_MODELS_REVIEW: "Review the routing table",
    FAMILY_MODELS_DISPATCH: "Dispatch a task to a model",
    FAMILY_REMEDIATIONS_REPLAN: "Replan the rejected fixes",
    FAMILY_EXECUTION_START: "Start the approved execution",
    FAMILY_ENGINE_RESTART: "Restart the Engine",
    FAMILY_ENGINE_STOP: "Stop the Engine",
    FAMILY_UPKEEP_UNDO: "Undo what the program did",
    FAMILY_UPKEEP_RUN: "Run the upkeep pass now",
    FAMILY_UPDATE_CHECK: "Check for a newer version",
    FAMILY_UPDATE_INSTALL: "Install the new version",
    FAMILY_TOOLS_PULL: "Download the pinned tool images and assets",
    FAMILY_EMBEDDINGS_SET: "Choose the embedding provider",
    FAMILY_EMBEDDINGS_PROVIDER_SET: "Add a remote embedding provider",
    FAMILY_EMBEDDINGS_PROVIDER_REMOVE: "Remove the remote embedding provider",
    FAMILY_ENGINE_INSTALL: "Install the Engine at login",
    FAMILY_ENGINE_UNINSTALL: "Remove the Engine's autostart entry",
    FAMILY_MCP_REGISTER: "Register the MCP client",
    FAMILY_MCP_REVOKE: "Revoke the MCP client",
    FAMILY_CONTEXT_SET: "Declare the runtime context",
    FAMILY_CONTEXT_REMOVE: "Remove the runtime context",
    FAMILY_CONTEXT_CHECK: "Start the application in the sandbox",
    FAMILY_RUNTIME_ADD: "Add a runtime log source",
    FAMILY_RUNTIME_REMOVE: "Remove a runtime log source",
    FAMILY_RUNTIME_EXPOSURE: "Change the runtime model exposure",
    FAMILY_BENCH_RUN: "Measure the benchmarks",
    FAMILY_RUNTIME_PULL: "Pull the runtime logs",
    FAMILY_SCHEDULE_RUN_ALL: "Run every enabled schedule now",
    FAMILY_MAINTENANCE_RECOVER: "Run the recovery pass",
    FAMILY_MAINTENANCE_VERIFY_BACKUP: "Verify a backup",
    FAMILY_REPORT_UPLOAD: "Upload the SARIF report to GitHub code scanning",
    FAMILY_ADVISORIES_EXPORT: "Open the advisory issues on GitHub",
    FAMILY_NOTIFY_WEBHOOK_SET: "Set the notification webhook",
    FAMILY_NOTIFY_WEBHOOK_REMOVE: "Remove the notification webhook",
    FAMILY_ENGINE_ROTATE_TOKEN: "Replace the Engine's API token",
}

# The bounds of one `findings.decide` payload: 1-200 items, and a DISMISS carries the reason it is dismissed for.
MAX_DECISIONS = 200
NOTE_MIN_CHARS = 3
NOTE_MAX_CHARS = 500
MAX_NOTE_CHARS = 1000

# The identifiers a payload may name: the same shape the MCP tools accept (`mcp_server.SAFE_ID_PATTERN`).
SAFE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
RUN_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.:/-]{1,96}$")
# A project key is the MCP tools' `safe_id` of at most 48 characters (`agimaestro_start_execution`'s schema).
MAX_PROJECT_KEY_CHARS = 48

# The preview token's life (ADR 0018 §3): ten minutes, and the key is this process's own, so a token never outlives
# the Engine that issued it.
TOKEN_TTL_SECONDS = 10 * 60
_TOKEN_KEY = secrets.token_bytes(32)

# The role a process the program started as the advisor carries (`advisor.ENV_ROLE`), kept here so this module never
# imports the advisor's launch machinery.
ROLE_ENV = "AGI_MAESTRO_ROLE"
ROLE_ADVISOR = "advisor"

# --- the proposals ---------------------------------------------------------------------------------------------------

PROPOSAL_TTL_SECONDS = 24 * 60 * 60
PROPOSAL_PENDING = "pending"
PROPOSAL_CONFIRMED = "confirmed"
PROPOSAL_DISMISSED = "dismissed"
PROPOSAL_EXPIRED = "expired"
PROPOSAL_STATUSES: tuple[str, ...] = (
    PROPOSAL_PENDING,
    PROPOSAL_CONFIRMED,
    PROPOSAL_DISMISSED,
    PROPOSAL_EXPIRED,
)
MAX_RATIONALE_CHARS = 1000
# The one timestamp shape the tables compare: UTC, seconds, the same shape as `CURRENT_TIMESTAMP`.
STAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


class DecisionError(ValueError):
    """A decision the program refuses: the message says why, and the route answers ``400 invalid``."""


class StateChanged(DecisionError):
    """The state a preview or a proposal was made on has moved: the route answers ``409 state_changed``."""


class RefusedItems(DecisionError):
    """A decision the state refuses item by item: the route answers ``400 invalid`` with every refused item.

    The preview runs the commit path's own eligibility checks (``db.decision_refusals`` for a batch,
    ``db.authorize_execution_checks`` for an authorization), so a decision the commit would refuse is refused before
    the password is asked, and the answer names every item and its reason.
    """

    def __init__(self, message: str, items: list[Mapping[str, str]]) -> None:
        super().__init__(message)
        self.items: list[dict[str, str]] = [
            {"finding_id": str(item.get("finding_id") or ""), "reason": str(item.get("reason") or "")}
            for item in items
        ]


# --- small helpers ---------------------------------------------------------------------------------------------------

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _moment(clock: Callable[[], Any] | None = None) -> datetime:
    """The clock's answer as an aware UTC datetime; a naive one is read as UTC."""
    value = (clock or _utcnow)()
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return _utcnow()


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(STAMP_FORMAT)


def os_user() -> str:
    """The operating-system user a GUI decision is recorded as ``decided_by`` with.

    It is the same call the terminal's confirmation gates make (``cli._require_interactive_confirmation`` and
    ``cli._require_typed_confirmation`` both answer ``getpass.getuser()``), so a decision made in the GUI and the same
    decision made in a terminal carry the same actor.
    """
    return getpass.getuser()


def _refuse_under_advisor(verb: str) -> None:
    """Refuse a decision in a process the program started as the advisor (ADR 0013 §1, ADR 0018 §3).

    The terminal path refuses it before any prompt (``cli._refuse_under_advisor``); the GUI applies the same guard,
    so a decision route reached from an advisor process changes nothing.
    """
    if os.environ.get(ROLE_ENV, "").strip().lower() != ROLE_ADVISOR:
        return
    raise DecisionError(
        f"{verb} is a human-only step; it refuses to run under the advisor ({ROLE_ENV}={ROLE_ADVISOR})."
    )


def _refuse_items(refusals: list[Mapping[str, str]]) -> None:
    """Raise the refusal the preview and the commit both answer, with every refused item (ADR 0018 §3)."""
    if not refusals:
        return
    items = [dict(item) for item in refusals]
    first = str(items[0].get("reason") or "")
    message = first if len(items) == 1 else f"{len(items)} items are refused: {first}"
    raise RefusedItems(message, items)


def _canonical(value: Any) -> str:
    """One value as canonical JSON: sorted keys, no whitespace, so two equal payloads hash the same."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def preview_basis(family: str, payload: Mapping[str, Any], items: list[Mapping[str, Any]]) -> str:
    """The canonical hash of a preview: the family, the canonical payload and the canonical items.

    It is what a proposal stores (``preview_token_basis``) and what the commit compares, so a card whose state moved
    is detected without keeping the whole preview.
    """
    return hashlib.sha256(
        _canonical({"family": str(family), "payload": dict(payload), "items": [dict(item) for item in items]})
        .encode("utf-8")
    ).hexdigest()


def issue_token(
    family: str, payload: Mapping[str, Any], items: list[Mapping[str, Any]], *, clock: Callable[[], Any] | None = None
) -> tuple[str, str]:
    """A preview token and the moment it expires: ``<unix expiry>.<hmac>``, valid ten minutes."""
    expires = _moment(clock) + timedelta(seconds=TOKEN_TTL_SECONDS)
    stamp = int(expires.timestamp())
    digest = hmac.new(
        _TOKEN_KEY, f"{stamp}\n{preview_basis(family, payload, items)}".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return f"{stamp}.{digest}", expires.isoformat()


def check_token(
    token: Any,
    family: str,
    payload: Mapping[str, Any],
    items: list[Mapping[str, Any]],
    *,
    clock: Callable[[], Any] | None = None,
) -> bool:
    """Whether a preview token names this family, this payload and these items, and has not expired."""
    stamp_text, _, digest = str(token or "").strip().partition(".")
    if not stamp_text or not digest:
        return False
    try:
        stamp = int(stamp_text)
    except (TypeError, ValueError):
        return False
    if stamp <= int(_moment(clock).timestamp()):
        return False
    expected = hmac.new(
        _TOKEN_KEY, f"{stamp}\n{preview_basis(family, payload, items)}".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(digest, expected)


def _location(finding: Mapping[str, Any]) -> str:
    """A finding's ``path:line`` and its severity, as the confirmation shows them."""
    path = str(finding.get("file_path") or "").strip()
    line = finding.get("line_start")
    where = f"{path}:{line}" if path and line else (path or "repository")
    return f"{where} · {str(finding.get('severity') or '')}".strip()


def _current_decision(conn: Any, finding_id: str) -> str | None:
    """The finding's latest decision that is not superseded, or ``None`` when it has none."""
    row = conn.execute(
        """SELECT decision FROM decisions
            WHERE finding_id=? AND superseded=0
            ORDER BY decision_id DESC LIMIT 1""",
        (str(finding_id),),
    ).fetchone()
    return str(row["decision"]) if row is not None else None


def _setting_text(value: Any) -> str:
    """One setting's value as the confirmation shows it: a command line joined, a boolean as ``true``/``false``.

    A table (a policy, a profile) is its canonical JSON, so the confirmation shows every field it carries.
    """
    if value is None:
        return "(none)"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, Mapping):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    if isinstance(value, (list, tuple)):
        return " ".join(str(part) for part in value)
    return str(value)


def _setting_item(key: str, detail: str, before: Any, after: Any) -> dict[str, Any]:
    """One setting as the confirmation shows it: the key, where it belongs, the value now and the value after."""
    return {
        "kind": "setting",
        "id": key,
        "label": key,
        "detail": detail,
        "before": _setting_text(before),
        "after": _setting_text(after),
    }


def _home_of(db_path: Path | str) -> Path:
    """The data directory a database file lives in: ``<home>/database/agi-maestro.db`` (``paths.database_path``).

    ``db.backup_database`` reads the same layout (``db_path.parent.parent / "backups"``), so a family that needs the
    data directory and only has the database path reads it the same way the program already does.
    """
    return Path(db_path).parent.parent


def operation(family: str, payload: Mapping[str, Any], label: str | None = None) -> dict[str, Any]:
    """One remedy's operation: the family, the payload its preview takes and the label the GUI shows (ADR 0019 §1).

    An alert whose fix is one of the registry's families carries this in ``remedy.operation``, so the GUI offers the
    operation instead of a terminal command. The payload is the family's own, so the GUI can preview it as it is.
    """
    name = str(family)
    return {
        "family": name,
        "payload": dict(payload),
        "label": str(label or OPERATION_LABELS.get(name) or name),
    }


# --- findings.decide -------------------------------------------------------------------------------------------------

def _decide_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``findings.decide`` payload: the run and one entry per finding, in the order given."""
    from agi_maestro.review import assert_not_markdown_checkbox

    run_id = str(payload.get("run_id") or "").strip()
    if not RUN_ID_PATTERN.match(run_id):
        raise DecisionError("run_id must be a run identifier of 1-96 characters.")
    raw = payload.get("decisions")
    if not isinstance(raw, list) or not raw:
        raise DecisionError("decisions must be a non-empty list.")
    if len(raw) > MAX_DECISIONS:
        raise DecisionError(f"decisions is limited to {MAX_DECISIONS} items.")
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, entry in enumerate(raw):
        if not isinstance(entry, Mapping):
            raise DecisionError(f"decisions[{index}] must be an object.")
        finding_id = str(entry.get("finding_id") or "").strip()
        if not SAFE_ID_PATTERN.match(finding_id):
            raise DecisionError(f"decisions[{index}].finding_id must be a finding identifier.")
        if finding_id in seen:
            raise DecisionError(f"decisions names finding '{finding_id}' twice.")
        seen.add(finding_id)
        decision = str(entry.get("decision") or "").strip().upper()
        if decision not in ALLOWED_DECISIONS:
            raise DecisionError(
                f"decisions[{index}].decision must be one of {', '.join(ALLOWED_DECISIONS)}."
            )
        note = entry.get("note")
        if note is not None and not isinstance(note, str):
            raise DecisionError(f"decisions[{index}].note must be text.")
        text = str(note or "").strip() or None
        if text is not None:
            if len(text) > MAX_NOTE_CHARS:
                raise DecisionError(f"decisions[{index}].note is limited to {MAX_NOTE_CHARS} characters.")
            try:
                assert_not_markdown_checkbox(text, "decision note")
            except RuntimeError as exc:
                raise DecisionError(str(exc)) from exc
        if decision == "DISMISS":
            if text is None or len(text) < NOTE_MIN_CHARS:
                raise DecisionError(
                    f"decisions[{index}] is a DISMISS and needs a note of {NOTE_MIN_CHARS}-{NOTE_MAX_CHARS} "
                    "characters."
                )
            if len(text) > NOTE_MAX_CHARS:
                raise DecisionError(
                    f"decisions[{index}].note is limited to {NOTE_MAX_CHARS} characters for a DISMISS."
                )
        entries.append({"finding_id": finding_id, "decision": decision, "note": text})
    with connect(Path(db_path)) as conn:
        run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (run_id,)).fetchone()
        if run is None:
            raise DecisionError(f"Unknown audit run '{run_id}'.")
        # The save path's own eligibility checks, run here so the preview refuses what the commit would (ADR 0018 §3).
        _refuse_items(decision_refusals(conn, run, entries))
    return {"run_id": run_id, "decisions": entries}


def _decide_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """One item per finding: its title, its ``path:line`` and severity, its current state and the new decision."""
    run_id = str(canonical["run_id"])
    with connect(Path(db_path)) as conn:
        run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (run_id,)).fetchone()
        if run is None:
            raise DecisionError(f"Unknown audit run '{run_id}'.")
        project_key = str(run["project_key"])
        items: list[dict[str, Any]] = []
        for entry in canonical["decisions"]:
            row = conn.execute(
                "SELECT * FROM findings WHERE finding_id=? AND project_key=?",
                (entry["finding_id"], project_key),
            ).fetchone()
            if row is None:
                raise DecisionError(
                    f"Finding '{entry['finding_id']}' not found in project '{project_key}'."
                )
            finding = dict(row)
            before = _current_decision(conn, entry["finding_id"]) or str(finding.get("lifecycle") or "")
            items.append(
                {
                    "kind": "finding",
                    "id": entry["finding_id"],
                    "label": str(finding.get("title") or ""),
                    "detail": _location(finding),
                    "before": before,
                    "after": entry["decision"],
                }
            )
    critical = any(entry["decision"] == "APPLY" for entry in canonical["decisions"])
    title = f"Save {len(items)} decision(s) on run {run_id}"
    return title, items, [], CLASS_CRITICAL if critical else CLASS_ROUTINE


def _decide_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro_save_decisions`` and ``save-decisions`` run, with the GUI's channel."""
    from agi_maestro import learning

    with connect(Path(db_path)) as conn:
        run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (str(canonical["run_id"]),)).fetchone()
        if run is None:
            raise DecisionError(f"Unknown audit run '{canonical['run_id']}'.")
        project_key = str(run["project_key"])
    return save_decisions(
        Path(db_path),
        project_key=project_key,
        run_id=str(canonical["run_id"]),
        decisions=[dict(entry) for entry in canonical["decisions"]],
        actor=actor,
        channel=learning.channel_for_gui(),
        jsonl_path=jsonl_path,
    )


# --- findings.unmerge ------------------------------------------------------------------------------------------------

def _unmerge_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``findings.unmerge`` payload: one finding that is a merge."""
    from agi_maestro import finding_merge

    finding_id = str(payload.get("finding_id") or "").strip()
    if not SAFE_ID_PATTERN.match(finding_id):
        raise DecisionError("finding_id must be a finding identifier.")
    with connect(Path(db_path)) as conn:
        row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
    if row is None:
        raise DecisionError(f"Unknown finding '{finding_id}'.")
    if not finding_merge.merge_method_of(dict(row)):
        raise DecisionError(f"Finding '{finding_id}' is not a merge; there is nothing to split.")
    return {"finding_id": finding_id}


def _unmerge_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The merged finding and every source that comes back, as ``agimaestro findings unmerge`` shows them."""
    from agi_maestro import finding_merge

    finding_id = str(canonical["finding_id"])
    with connect(Path(db_path)) as conn:
        row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
    if row is None:
        raise DecisionError(f"Unknown finding '{finding_id}'.")
    finding = dict(row)
    method = finding_merge.merge_method_of(finding)
    if not method:
        raise DecisionError(f"Finding '{finding_id}' is not a merge; there is nothing to split.")
    sources = finding_merge.merged_sources(finding)
    items: list[dict[str, Any]] = [
        {
            "kind": "finding",
            "id": finding_id,
            "label": str(finding.get("title") or ""),
            "detail": _location(finding),
            "before": f"{method} ({len(sources) or 1} sources)",
            "after": "split",
        }
    ]
    for source in sources:
        source_id = str(source.get("finding_id") or "")
        if not source_id or source_id == finding_id:
            continue
        items.append(
            {
                "kind": "source",
                "id": source_id,
                "label": str(source.get("check_id") or "LEGACY"),
                "detail": f"{source.get('evidence_class') or 'E2'} · {source.get('origin') or 'agent'}",
                "before": "merged",
                "after": str(source.get("lifecycle") or "OPEN"),
            }
        )
    return f"Split finding {finding_id} back into its sources", items, [], CLASS_ROUTINE


def _unmerge_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro findings unmerge`` runs."""
    from agi_maestro import finding_merge

    return finding_merge.unmerge_finding(Path(db_path), str(canonical["finding_id"]), jsonl_path=jsonl_path)


# --- learning.undo ---------------------------------------------------------------------------------------------------

def _undo_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``learning.undo`` payload: one learning rule that exists and is not undone yet."""
    from agi_maestro import learning

    rule_id = str(payload.get("rule_id") or "").strip()
    if not SAFE_ID_PATTERN.match(rule_id):
        raise DecisionError("rule_id must be a learning rule identifier.")
    with connect(Path(db_path)) as conn:
        row = conn.execute("SELECT * FROM learning_rules WHERE rule_id=?", (rule_id,)).fetchone()
    if row is None:
        raise DecisionError(f"Unknown learning rule '{rule_id}'.")
    if str(row["state"] or "") == learning.RULE_STATE_UNDONE:
        raise DecisionError(f"Learning rule '{rule_id}' is already undone; there is nothing to undo.")
    return {"rule_id": rule_id}


def _undo_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The rule with its counters, as ``agimaestro learning rules`` shows it."""
    from agi_maestro import learning

    rule_id = str(canonical["rule_id"])
    with connect(Path(db_path)) as conn:
        row = conn.execute("SELECT * FROM learning_rules WHERE rule_id=?", (rule_id,)).fetchone()
    if row is None:
        raise DecisionError(f"Unknown learning rule '{rule_id}'.")
    rule = dict(row)
    items = [
        {
            "kind": "rule",
            "id": rule_id,
            "label": f"{rule.get('check_id')} at {rule.get('file_path')}",
            "detail": (
                f"{int(rule.get('dismissals') or 0)} dismissal(s) over {int(rule.get('runs') or 0)} run(s), "
                f"{int(rule.get('applies') or 0)} apply(ies)"
            ),
            "before": str(rule.get("state") or ""),
            "after": learning.RULE_STATE_UNDONE,
        }
    ]
    return f"Undo learning rule {rule_id}", items, [], CLASS_ROUTINE


def _undo_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro learning undo`` runs."""
    from agi_maestro import learning

    return learning.undo_rule(Path(db_path), str(canonical["rule_id"]), actor=actor, jsonl_path=jsonl_path)


# --- execution.authorize ---------------------------------------------------------------------------------------------

def _authorize_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``execution.authorize`` payload: the project and the run the terminal would resolve."""
    from agi_maestro.project_settings import resolve_run_id

    project_key = str(payload.get("project_key") or "").strip()
    if not SAFE_ID_PATTERN.match(project_key) or len(project_key) > MAX_PROJECT_KEY_CHARS:
        raise DecisionError(
            f"project_key must be a project identifier of 1-{MAX_PROJECT_KEY_CHARS} characters."
        )
    run_id = str(payload.get("run_id") or "").strip()
    if run_id and not RUN_ID_PATTERN.match(run_id):
        raise DecisionError("run_id must be a run identifier of 1-96 characters.")
    with connect(Path(db_path)) as conn:
        if not run_id:
            # The terminal resolves a missing run the same way: the latest report waiting for review.
            try:
                run_id = resolve_run_id(conn, project_key, None)
            except RuntimeError as exc:
                raise DecisionError(str(exc)) from exc
        run = conn.execute(
            "SELECT * FROM audit_runs WHERE run_id=? AND project_key=?", (run_id, project_key)
        ).fetchone()
    if run is None:
        raise DecisionError(f"Unknown audit run '{run_id}' for project '{project_key}'.")
    return {"project_key": project_key, "run_id": run_id}


def _authorize_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The findings an authorization covers, with the terminal's two warnings (ADR 0015 §3, ADR 0018 §3)."""
    from agi_maestro import execution_approval

    project_key = str(canonical["project_key"])
    run_id = str(canonical["run_id"])
    shared = execution_approval.authorization_preview(db_path, project_key, run_id)
    if not shared["findings"]:
        raise DecisionError(execution_approval.NOTHING_TO_AUTHORIZE)
    # The commit's own eligibility checks, run here so the preview refuses what the commit would (ADR 0018 §3).
    with connect(Path(db_path)) as conn:
        checks = authorize_execution_checks(conn, project_key, run_id)
    # Refused findings first, so the answer names each with its reason; a run-level refusal has no items.
    _refuse_items(checks["items"])
    if checks["message"] is not None:
        raise DecisionError(str(checks["message"]))
    items = [
        {
            "kind": "finding",
            "id": str(finding["finding_id"]),
            "label": str(finding.get("title") or ""),
            "detail": _location(finding),
            # The decision that makes the finding part of this authorization, and what the authorization does.
            "before": "APPLY",
            "after": "fix in an isolated worktree",
        }
        for finding in shared["findings"]
    ]
    title = f"Authorize {len(items)} finding(s) of run {run_id} in an isolated worktree"
    return title, items, list(shared["warnings"]), CLASS_CRITICAL


def _authorize_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro approve`` runs, with the ids the confirmation showed."""
    from agi_maestro import execution_approval
    from agi_maestro.db import authorize_execution

    project_key = str(canonical["project_key"])
    run_id = str(canonical["run_id"])
    shared = execution_approval.authorization_preview(db_path, project_key, run_id)
    if not shared["findings"]:
        raise DecisionError(execution_approval.NOTHING_TO_AUTHORIZE)
    result = authorize_execution(
        Path(db_path),
        project_key=project_key,
        run_id=run_id,
        authorized_by=actor,
        ttl_seconds=execution_approval.AUTHORIZATION_TTL_SECONDS,
        confirmation=execution_approval.AUTHORIZATION_CONFIRMATION,
        jsonl_path=jsonl_path,
        expected_finding_ids=[str(finding["finding_id"]) for finding in shared["findings"]],
    )
    return execution_approval.authorization_result(result, project_key)


# --- execution.resume ------------------------------------------------------------------------------------------------

def _resume_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``execution.resume`` payload: one execution that can still be resumed.

    The commit's own refusals are asked here — the execution is active with a finding left, and no other execution
    holds the project's dedupe key — so the preview refuses what the commit would (ADR 0018 §3).
    """
    from agi_maestro import execution_approval

    exec_id = str(payload.get("exec_id") or "").strip()
    if not SAFE_ID_PATTERN.match(exec_id):
        raise DecisionError("exec_id must be an execution identifier.")
    try:
        execution_approval.resume_preview(db_path, exec_id)
        # The commit's own refusal when another execution holds the project's dedupe key, asked here so the
        # preview refuses what the commit would (ADR 0018 §3).
        execution_approval.resume_blocker(db_path, exec_id)
    except execution_approval.ApprovalError as exc:
        raise DecisionError(str(exc)) from exc
    return {"exec_id": exec_id}


def _resume_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The execution's remaining findings, as ``approve --exec`` shows them (ADR 0015 §3)."""
    from agi_maestro import execution_approval

    exec_id = str(canonical["exec_id"])
    try:
        document = execution_approval.resume_preview(db_path, exec_id)
    except execution_approval.ApprovalError as exc:
        raise DecisionError(str(exc)) from exc
    items = [
        {
            "kind": "finding",
            "id": str(row["finding_id"]),
            "label": str(row.get("title") or ""),
            "detail": _location(row),
            "before": str(row.get("status") or ""),
            "after": "resume in the same worktree",
        }
        for row in document["remaining_findings"]
    ]
    title = f"Authorize the rest of execution {exec_id}"
    return title, items, [str(document["note"])], CLASS_CRITICAL


def _resume_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro approve --exec`` runs (ADR 0015 §3)."""
    from agi_maestro import execution_approval
    from agi_maestro.engine import execution as execution_kind

    if app_home is None:
        raise DecisionError("The execution resume needs the data directory.")
    try:
        return execution_approval.resume_execution(
            Path(db_path),
            Path(app_home),
            str(canonical["exec_id"]),
            authorized_by=actor,
            ttl_seconds=execution_approval.RESUME_TTL_SECONDS,
            jsonl_path=jsonl_path,
            # The job the resume enqueues records the GUI as the surface the request came from.
            trigger=execution_kind.GUI_TRIGGER,
            ensure=ensure,
        )
    except execution_approval.ApprovalError as exc:
        raise DecisionError(str(exc)) from exc


# --- project.settings ------------------------------------------------------------------------------------------------

def _project_settings_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``project.settings`` payload: the project and the changes the terminal would apply.

    ``changes`` takes exactly the keys `project-settings set` takes, and ``test_command`` is a command line parsed by
    ``project_settings.parse_test_command`` — the terminal's own splitter — so the two surfaces cannot read one command
    differently; the canonical payload holds the argument list that split produced, and validating it again accepts it.
    The values are checked by ``project_settings.validate_changes``, the function ``set_settings`` itself runs, without
    writing anything: a value the terminal would refuse is refused here, before the password is asked (ADR 0018 §3).

    ``confirm_public`` is the second, explicit confirmation ADR 0020 §6 asks for when the repository is public (or
    its visibility cannot be read): it is part of the canonical payload, so the preview token covers the answer the
    owner gave, and the commit refuses a publication the owner did not confirm.
    """
    from agi_maestro import project_settings

    project_key = str(payload.get("project_key") or "").strip()
    if not SAFE_ID_PATTERN.match(project_key) or len(project_key) > MAX_PROJECT_KEY_CHARS:
        raise DecisionError(
            f"project_key must be a project identifier of 1-{MAX_PROJECT_KEY_CHARS} characters."
        )
    confirm_public = payload.get("confirm_public", False)
    if not isinstance(confirm_public, bool):
        raise DecisionError("confirm_public must be true or false.")
    raw = payload.get("changes")
    if not isinstance(raw, Mapping) or not raw:
        raise DecisionError("changes must be a non-empty object.")
    unknown = sorted(str(key) for key in raw if str(key) not in project_settings.SETTINGS_KEYS)
    if unknown:
        raise DecisionError(
            f"changes names {', '.join(unknown)}; a project setting is one of "
            f"{', '.join(project_settings.SETTINGS_KEYS)}."
        )
    changes = {str(key): value for key, value in raw.items()}
    if "test_command" in changes:
        text = changes["test_command"]
        if isinstance(text, str):
            if not text.strip():
                raise DecisionError("changes.test_command is empty; use clear_test_command to detect it again.")
            changes["test_command"] = project_settings.parse_test_command(text)
        elif not isinstance(text, (list, tuple)):
            # The canonical payload holds the argument list; a client sends the command line it typed.
            raise DecisionError("changes.test_command must be a command line, as text.")
    if "clear_test_command" in changes and "test_command" in changes:
        # The terminal lets `--clear-test-command` win over `--test-command`; a confirmation that showed both would
        # promise two different values for one setting, so the GUI refuses the pair instead.
        raise DecisionError("changes names both test_command and clear_test_command; name one of them.")
    try:
        changes = project_settings.validate_changes(changes)
    except ValueError as exc:
        raise DecisionError(str(exc)) from exc
    if changes.get("clear_test_command") is False:
        # `clear_test_command = false` is not a change: the command stays as it is.
        changes.pop("clear_test_command")
    if not changes:
        raise DecisionError("changes must be a non-empty object.")
    with connect(Path(db_path)) as conn:
        try:
            project_settings.get_settings(conn, project_key)
        except project_settings.ProjectSettingsError as exc:
            raise DecisionError(str(exc)) from exc
    return {"project_key": project_key, "changes": changes, "confirm_public": confirm_public}


def _publishing_change(current: Mapping[str, Any], changes: Mapping[str, Any]) -> bool:
    """Whether this change leaves the project publishing its reports (ADR 0020 §6).

    Turning the setting on is the change the dialog names the remote and the visibility for; a folder or branch
    change while it is already on is the same publication, so it names them too. A change that turns it off, or one
    that touches none of the three keys, publishes nothing and asks nothing.
    """
    keys = ("report_publish", "report_publish_path", "report_publish_branch")
    if not any(key in changes for key in keys):
        return False
    mode = str(changes.get("report_publish", current.get("report_publish")) or "off")
    return mode == "on"


def _public_warning(repository: str, visibility: str) -> str:
    """The warning a public (or unreadable) repository carries, in the program's English (the GUI localizes it)."""
    where = repository or "the repository"
    if visibility == "public":
        return (
            f"{where} is public: everyone can read the report, including the findings that are not fixed yet. "
            "Confirm that you want to publish it."
        )
    return (
        f"The visibility of {where} could not be read, so it is treated as public: everyone may be able to read "
        "the report, including the findings that are not fixed yet. Confirm that you want to publish it."
    )


def _project_settings_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str, dict[str, Any] | None]:
    """One item per changed key, and — when the change publishes reports — the remote and its visibility.

    The repository's remote and visibility are read with the computer's own ``gh`` (``report_publish.repository_facts``)
    and the answer is the plan the commit reuses, so the ``gh`` call is made once per confirmation. A public
    repository, and one whose visibility cannot be read, carries the warning of ADR 0020 §6 and a ``confirmation``
    item naming the field the commit requires (``confirm_public``); the GUI renders it as the second, explicit
    confirmation, and the commit refuses without it.
    """
    from agi_maestro import project_settings, report_publish

    project_key = str(canonical["project_key"])
    with connect(Path(db_path)) as conn:
        try:
            current = project_settings.get_settings(conn, project_key)
            repo_path = report_publish.project_repo_path(conn, project_key)
        except project_settings.ProjectSettingsError as exc:
            raise DecisionError(str(exc)) from exc
        except report_publish.ReportPublishError as exc:
            raise DecisionError(str(exc)) from exc
    items: list[dict[str, Any]] = []
    for key, value in canonical["changes"].items():
        if key == "clear_test_command":
            # Clearing the command is a change to `test_command`: the confirmation shows that setting, not the flag.
            items.append(_setting_item("test_command", project_key, current.get("test_command"), None))
            continue
        items.append(_setting_item(key, project_key, current.get(key), value))
    title = f"Change {len(items)} setting(s) of project {project_key}"
    warnings: list[str] = []
    plan: dict[str, Any] | None = None
    if _publishing_change(current, canonical["changes"]):
        facts = report_publish.repository_facts(repo_path)
        if not facts.get("remote"):
            raise DecisionError(report_publish.NO_REMOTE_REFUSAL)
        plan = dict(facts)
        repository = str(facts.get("repository") or "")
        visibility = str(facts.get("visibility") or "unknown")
        items.append(
            _send_item(
                "repository",
                "remote",
                "Remote",
                str(facts.get("remote") or "(none)"),
                repository=repository,
            )
        )
        items.append(
            _send_item("visibility", "visibility", "Repository visibility", visibility)
        )
        if report_publish.requires_public_confirmation(visibility):
            warnings.append(_public_warning(repository, visibility))
            items.append(
                {
                    "kind": "confirmation",
                    "id": "confirm_public",
                    "label": "confirm_public",
                    "detail": repository or "the repository",
                    "before": None,
                    "after": None,
                }
            )
    return title, items, warnings, CLASS_CRITICAL, plan


def _project_settings_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
    plan: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path `agimaestro project-settings set` runs, with the GUI's ``decided_by``.

    A change that publishes reports is refused without the second confirmation when the repository is public or its
    visibility cannot be read (ADR 0020 §6): the plan the preview verified names the visibility, and a direct call
    reads it again. Nothing is written when the confirmation is missing.
    """
    from agi_maestro import project_settings, report_publish

    with connect(Path(db_path)) as conn:
        try:
            current = project_settings.get_settings(conn, str(canonical["project_key"]))
            if _publishing_change(current, canonical["changes"]):
                facts = plan if plan is not None else report_publish.repository_facts(
                    report_publish.project_repo_path(conn, str(canonical["project_key"]))
                )
                if not facts.get("remote"):
                    raise DecisionError(report_publish.NO_REMOTE_REFUSAL)
                visibility = str(facts.get("visibility") or "unknown")
                if report_publish.requires_public_confirmation(visibility) and not canonical.get(
                    "confirm_public"
                ):
                    raise DecisionError(
                        _public_warning(str(facts.get("repository") or ""), visibility)
                        + " Send confirm_public: true to publish the reports."
                    )
            result = project_settings.set_settings(
                conn, str(canonical["project_key"]), **dict(canonical["changes"])
            )
        except project_settings.ProjectSettingsError as exc:
            raise DecisionError(str(exc)) from exc
        except report_publish.ReportPublishError as exc:
            raise DecisionError(str(exc)) from exc
        conn.commit()
    return {**result, "decided_by": actor}


# --- config.set and config.reset -------------------------------------------------------------------------------------

def _config_spec(key: Any) -> Any:
    """One allow-listed setting, or a ``DecisionError`` naming the bound (ADR 0018 §2)."""
    from agi_maestro import gui_settings

    try:
        return gui_settings.spec_for(key)
    except gui_settings.SettingsError as exc:
        raise DecisionError(str(exc)) from exc


def _config_entry(spec: Any, *, home: Path | None = None) -> dict[str, Any]:
    """One setting's effective value and where it comes from, read by the program's own reader.

    The source is read from ``config.toml`` alone, so a value the program tuned for itself says ``learned`` and not
    ``config`` (ADR 0025 §2): the effective configuration holds both. ``home`` is the data directory the caller means,
    so the value and the source are read from the same ``learned-settings.json``: without it a document built for
    another home would show that home's source beside the default home's value.
    """
    from agi_maestro import gui_settings

    loaded = _loaded_config(home)
    try:
        value = gui_settings.effective_value(spec, loaded)
    except gui_settings.SettingsError as exc:
        raise DecisionError(str(exc)) from exc
    file_document = gui_settings.file_config()
    return {
        "key": spec.key,
        "value": value,
        "source": gui_settings.source_of(spec, loaded, home, file_document=file_document),
    }


def _config_warnings(spec: Any, value: Any = None) -> list[str]:
    """The warnings a change carries: a restart, and what `auto` means for new code (ADR 0018 §2, ADR 0025 §5)."""
    from agi_maestro import gui_settings

    warnings: list[str] = []
    if spec.applies == gui_settings.APPLIES_ENGINE_RESTART:
        warnings.append(
            f"{spec.key} applies after the Engine restarts; the running Engine keeps the value it started with."
        )
    if spec.key == "update.mode" and str(value) == "auto":
        # The one value that lets new code arrive without a person: the confirmation has to say so.
        warnings.append(
            "With update.mode = auto the program installs a newer version by itself while no job runs, and the "
            "Engine and the GUI stop for about a minute each time."
        )
    return warnings


def _config_set_payload(
    payload: Mapping[str, Any], db_path: Path, *, home: Path | None = None
) -> dict[str, Any]:
    """The canonical ``config.set`` payload: one allow-listed setting and the value it accepts.

    The allow-list of ``gui_settings`` is the bound of ADR 0019 §2.3: a key it does not name is refused, so the GUI
    can never write a table it does not describe. The value is checked against the setting's type, bounds and
    choices by ``gui_settings.coerce_value``, and then by the program's own loader for the table on the
    configuration the write would produce (``gui_settings.validate_setting``), so a value the program would refuse
    is refused at the preview and never written. ``home`` is the Engine's own data directory, so the workspace check
    refuses that directory and its ancestors wherever the Engine keeps it (ADR 0019 §3.2).
    """
    from agi_maestro import gui_settings

    spec = _config_spec(payload.get("key"))
    if "value" not in payload:
        raise DecisionError("value is required.")
    try:
        value = gui_settings.validate_setting(spec, payload.get("value"), _loaded_config(), home=home)
    except gui_settings.SettingsError as exc:
        raise DecisionError(str(exc)) from exc
    return {"key": spec.key, "value": value}


def _config_reset_payload(
    payload: Mapping[str, Any], db_path: Path, *, home: Path | None = None
) -> dict[str, Any]:
    """The canonical ``config.reset`` payload: one allow-listed setting whose key the commit removes.

    A reset of the advisor's mode or its workspace is refused when the configuration it would leave has an acting mode
    with no usable folder (ADR 0019 §3.2), exactly as the same write through ``config.set`` is: removing the last
    folder while an acting mode is set is the state the owner must never reach. ``home`` is the Engine's own data
    directory, so the workspace check refuses that directory wherever the Engine keeps it.
    """
    from agi_maestro import gui_settings

    spec = _config_spec(payload.get("key"))
    try:
        gui_settings.validate_reset(spec, _loaded_config(), home=home)
    except gui_settings.SettingsError as exc:
        raise DecisionError(str(exc)) from exc
    return {"key": spec.key}


def _config_set_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The key with the value it has now and where that value comes from, and the value the commit writes."""
    spec = _config_spec(canonical["key"])
    entry = _config_entry(spec)
    items = [
        _setting_item(spec.key, f"source: {entry['source']}", entry["value"], canonical["value"])
    ]
    title = f"Set {spec.key} to {_setting_text(canonical['value'])}"
    return title, items, _config_warnings(spec, canonical["value"]), CLASS_CRITICAL


def _config_reset_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The key with the value it has now and where that value comes from, and the default the reset restores."""
    spec = _config_spec(canonical["key"])
    entry = _config_entry(spec)
    items = [_setting_item(spec.key, f"source: {entry['source']}", entry["value"], spec.default)]
    title = f"Reset {spec.key} to its default"
    return title, items, _config_warnings(spec), CLASS_CRITICAL


def _config_set_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Write one allow-listed key of config.toml, and answer the setting as the program now reads it."""
    from agi_maestro import config_edit, gui_settings

    spec = _config_spec(canonical["key"])
    try:
        config_edit.set_key(
            spec.section,
            spec.name,
            gui_settings.file_value(spec, canonical["value"]),
            validate=gui_settings.table_loader(spec.section),
        )
    except config_edit.ConfigEditError as exc:
        raise DecisionError(str(exc)) from exc
    _owner_took_over(db_path, spec.key, canonical["value"], reset=False, home=app_home)
    return {**_config_entry(spec, home=app_home), "applies": spec.applies, "decided_by": actor}


def _config_reset_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Remove one allow-listed key of config.toml so the built-in default applies again."""
    from agi_maestro import config_edit, gui_settings

    spec = _config_spec(canonical["key"])
    try:
        config_edit.reset_key(spec.section, spec.name, validate=gui_settings.table_loader(spec.section))
    except config_edit.ConfigEditError as exc:
        raise DecisionError(str(exc)) from exc
    _owner_took_over(db_path, spec.key, spec.default, reset=True, home=app_home)
    return {**_config_entry(spec, home=app_home), "applies": spec.applies, "decided_by": actor}


def _owner_took_over(
    db_path: Path, key: str, value: Any, *, reset: bool, home: Path | None
) -> None:
    """Tell the upkeep that the owner decided this setting, when the program had tuned it (ADR 0025 §2, §6).

    ``config.set`` of a learned key drops the learned value, because a value the owner wrote always wins and the
    learned one would only come back the day the owner resets it; ``config.reset`` drops it too and marks the program'
    own change ``UNDONE``, which is the owner's word about that setting. A key the program never tuned is left
    alone, and a journal that cannot be written never fails a configuration change the owner already made.
    """
    from agi_maestro.upkeep import learned, tuning

    if key.strip() not in learned.TUNABLE_BY_KEY:
        return
    try:
        if reset:
            tuning.owner_reset(db_path, key, home=home)
        else:
            tuning.owner_set(db_path, key, value, home=home)
    except Exception:  # noqa: BLE001 - the setting is written; a journal that refuses is not the owner's problem
        pass


# --- routing.proposal.approve, routing.proposal.reject, routing.restore, routing.deactivate, routing.auto_approve ----
#
# The routing table is the one the dispatcher reads, so every family here runs the function `agimaestro models ...`
# runs (`approve_proposal`, `reject_proposal`, `restore_version`, `deactivate_table`, `set_auto_approve`) and never a
# reimplementation of it. The preview reads the same stored row the terminal's decision reads, so the confirmation
# names the same table and the same changes.

# The note a rejection records: `reject_proposal` stores `(note or "")[:500]`, so a longer one is refused here instead
# of being silently cut to something the owner never confirmed.
ROUTING_NOTE_MAX_CHARS = 500
# The two states `models auto-approve` takes; `status` only reads, so it is not a decision.
AUTO_APPROVE_STATES: tuple[str, ...] = ("on", "off")


def _only_keys(family: str, payload: Mapping[str, Any], allowed: tuple[str, ...]) -> None:
    """Refuse a payload key the family does not take, so a confirmation never ignores what the client sent.

    A family whose payload is fixed (``routing.deactivate`` takes no argument) or whose keys are known
    (``routing.auto_approve`` takes ``state``) refuses anything else instead of silently dropping it: a client that
    sends a key the decision does not read would otherwise confirm something other than what it asked for.
    """
    unknown = sorted(str(key) for key in payload if str(key) not in allowed)
    if not unknown:
        return
    takes = f"takes {', '.join(allowed)}" if allowed else "takes no key"
    raise DecisionError(f"{family} {takes}; it does not take {', '.join(unknown)}.")


def _refs_text(value: Any) -> str:
    """One tier's models as the confirmation shows them: the refs joined, ``(none)`` when the tier is empty."""
    if value is None:
        return "(none)"
    if isinstance(value, (list, tuple)):
        parts = [str(part) for part in value if str(part).strip()]
        return ", ".join(parts) if parts else "(none)"
    text = str(value).strip()
    return text or "(none)"


def _switch_text(value: Any) -> str:
    """A switch as the confirmation shows it: ``on`` or ``off``."""
    return "on" if bool(value) else "off"


def _routing_version_id(payload: Mapping[str, Any]) -> str:
    """The version a routing family names, or a ``DecisionError``."""
    version_id = str(payload.get("version_id") or "").strip()
    if not SAFE_ID_PATTERN.match(version_id):
        raise DecisionError("version_id must be a routing-table version identifier.")
    return version_id


def _routing_row(db_path: Path, version_id: str) -> dict[str, Any]:
    """One stored routing-table version, or a ``DecisionError`` naming it."""
    from agi_maestro import model_routing_proposals

    try:
        return model_routing_proposals.version_row(Path(db_path), version_id)
    except model_routing_proposals.ProposalError as exc:
        raise DecisionError(str(exc)) from exc


def _routing_proposal_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``routing.proposal.approve`` payload: one proposal that is still PROPOSED.

    ``approve_proposal`` refuses a version that is not PROPOSED, so the preview refuses it too, before the password is
    asked (ADR 0018 §3).
    """
    version_id = _routing_version_id(payload)
    row = _routing_row(db_path, version_id)
    if str(row.get("status") or "") != "PROPOSED":
        raise DecisionError(f"Version {version_id} is {row.get('status')}, not PROPOSED.")
    return {"version_id": version_id}


def _routing_reject_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``routing.proposal.reject`` payload: one proposal and the note the rejection records."""
    canonical = _routing_proposal_payload(payload, db_path)
    note = payload.get("note")
    if note is not None and not isinstance(note, str):
        raise DecisionError("note must be text.")
    text = str(note or "").strip() or None
    if text is not None and len(text) > ROUTING_NOTE_MAX_CHARS:
        raise DecisionError(f"note is limited to {ROUTING_NOTE_MAX_CHARS} characters.")
    return {**canonical, "note": text}


def _routing_changes(db_path: Path, version_id: str) -> list[dict[str, Any]]:
    """Each change of the table, as `models proposal show` lists it: the tier, the models before and after."""
    from agi_maestro import model_routing_proposals

    row = _routing_row(db_path, version_id)
    changes = model_routing_proposals.stored_changes(row)
    if not changes:
        # A row whose rationale records no change still names a table: the tiers it moves are the ones to show.
        changes = model_routing_proposals.table_changes(
            row, model_routing_proposals.active_version(Path(db_path))
        )
    return [
        {
            "kind": "tier",
            "id": str(change.get("tier") or ""),
            "label": str(change.get("tier") or ""),
            "detail": f"proposal {version_id}",
            "before": _refs_text(change.get("from")),
            "after": _refs_text(change.get("to")),
        }
        for change in changes
    ]


def _routing_proposal_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The tiers the approval activates, as `models proposal approve` shows them."""
    version_id = str(canonical["version_id"])
    items = _routing_changes(db_path, version_id)
    return f"Approve routing-table proposal {version_id}", items, [], CLASS_CRITICAL


def _routing_reject_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The tiers the rejection leaves as they are, as `models proposal reject` shows them."""
    version_id = str(canonical["version_id"])
    items = _routing_changes(db_path, version_id)
    return f"Reject routing-table proposal {version_id}", items, [], CLASS_CRITICAL


def _routing_proposal_approve_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro models proposal approve`` runs."""
    from agi_maestro import model_routing_proposals

    try:
        return model_routing_proposals.approve_proposal(
            Path(db_path), str(canonical["version_id"]), decided_by=actor
        )
    except model_routing_proposals.ProposalError as exc:
        raise DecisionError(str(exc)) from exc


def _routing_proposal_reject_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro models proposal reject`` runs."""
    from agi_maestro import model_routing_proposals

    try:
        return model_routing_proposals.reject_proposal(
            Path(db_path), str(canonical["version_id"]), decided_by=actor, note=canonical.get("note")
        )
    except model_routing_proposals.ProposalError as exc:
        raise DecisionError(str(exc)) from exc


def _routing_restore_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``routing.restore`` payload: one SUPERSEDED table that was really approved.

    ``restore_version`` refuses anything else, so the preview refuses it too (ADR 0018 §3).
    """
    version_id = _routing_version_id(payload)
    row = _routing_row(db_path, version_id)
    if str(row.get("status") or "") != "SUPERSEDED":
        raise DecisionError(
            f"Version {version_id} is {row.get('status')}; only a SUPERSEDED table can be restored."
        )
    if row.get("decided_at") is None:
        raise DecisionError(
            f"Version {version_id} was never approved; only an approved table can be restored."
        )
    return {"version_id": version_id}


def _routing_restore_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The table that becomes active and the one it replaces, tier by tier, as `models restore` shows them."""
    from agi_maestro import model_routing_proposals

    version_id = str(canonical["version_id"])
    row = _routing_row(db_path, version_id)
    active = model_routing_proposals.active_version(Path(db_path))
    restored = model_routing_proposals.version_assignments(row)
    current = model_routing_proposals.version_assignments(active)
    previous = str((active or {}).get("version_id") or "")
    items: list[dict[str, Any]] = [
        {
            "kind": "table",
            "id": version_id,
            "label": f"routing table {version_id}",
            "detail": f"replaces {previous}" if previous else "replaces no active table",
            "before": previous or "(none)",
            "after": version_id,
        }
    ]
    for tier, refs in restored.items():
        items.append(
            {
                "kind": "tier",
                "id": str(tier),
                "label": str(tier),
                "detail": f"restore {version_id}",
                "before": _refs_text(current.get(tier)),
                "after": _refs_text(refs),
            }
        )
    title = f"Restore routing table {version_id} as the active table"
    return title, items, [], CLASS_CRITICAL


def _routing_restore_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro models restore`` runs."""
    from agi_maestro import model_routing_proposals

    try:
        return model_routing_proposals.restore_version(
            Path(db_path), str(canonical["version_id"]), decided_by=actor
        )
    except model_routing_proposals.ProposalError as exc:
        raise DecisionError(str(exc)) from exc


def _routing_deactivate_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``routing.deactivate`` payload: the command takes no argument."""
    _only_keys(FAMILY_ROUTING_DEACTIVATE, payload, ())
    return {}


def _routing_deactivate_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The active table and the consequence `models deactivate` states, or that there is none to deactivate."""
    from agi_maestro import model_routing_proposals

    active = model_routing_proposals.active_version(Path(db_path))
    if active is None:
        items = [
            {
                "kind": "table",
                "id": "none",
                "label": "no active routing table",
                "detail": "nothing to deactivate",
                "before": "(none)",
                "after": "(none)",
            }
        ]
        return "Deactivate the routing table", items, [], CLASS_CRITICAL
    version_id = str(active.get("version_id") or "")
    items = [
        {
            "kind": "table",
            "id": version_id,
            "label": f"routing table {version_id}",
            "detail": "audits stop until you set up the model routing or approve a proposal",
            "before": "ACTIVE",
            "after": "SUPERSEDED",
        }
    ]
    return f"Deactivate routing table {version_id}", items, [], CLASS_CRITICAL


def _routing_deactivate_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro models deactivate`` runs."""
    from agi_maestro import model_routing_proposals

    try:
        return model_routing_proposals.deactivate_table(Path(db_path), decided_by=actor)
    except model_routing_proposals.ProposalError as exc:
        raise DecisionError(str(exc)) from exc


def _routing_auto_approve_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``routing.auto_approve`` payload: the state `models auto-approve on|off` takes."""
    _only_keys(FAMILY_ROUTING_AUTO_APPROVE, payload, ("state",))
    state = str(payload.get("state") or "").strip().lower()
    if state not in AUTO_APPROVE_STATES:
        raise DecisionError(f"state must be one of {', '.join(AUTO_APPROVE_STATES)}.")
    return {"state": state}


def _routing_auto_approve_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The switch before and after, as `models auto-approve` reports it."""
    from agi_maestro import model_routing_proposals

    enabled = str(canonical["state"]) == "on"
    before = model_routing_proposals.auto_approve_enabled(Path(db_path))
    items = [
        {
            "kind": "switch",
            "id": "model_auto_approve",
            "label": "automatic approval of routing-table proposals",
            "detail": "a proposal whose every change passes the gates is activated without a confirmation",
            "before": _switch_text(before),
            "after": _switch_text(enabled),
        }
    ]
    title = f"Turn automatic routing-table approval {'on' if enabled else 'off'}"
    return title, items, [], CLASS_CRITICAL


def _routing_auto_approve_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro models auto-approve on|off`` runs, and the summary it prints."""
    from agi_maestro import model_routing_proposals

    enabled = str(canonical["state"]) == "on"
    try:
        model_routing_proposals.set_auto_approve(Path(db_path), enabled, decided_by=actor)
    except model_routing_proposals.ProposalError as exc:
        raise DecisionError(str(exc)) from exc
    return model_routing_proposals.auto_approval_summary(Path(db_path))


# --- routing.pins.set and routing.table.apply ------------------------------------------------------------------------
#
# The two ways an owner edits the routing table by hand (ADR 0011 §11). `routing.pins.set` writes the whole
# ``[routing.pins]`` table of config.toml through `config_edit` (the writer the other config families use) and builds a
# new proposal at once, which automatic approval then activates when it is on. `routing.table.apply` stores a manual
# proposal with the tiers' ordered candidate lists and approves it in the same critical operation, so the owner pays
# one password for one decision — and the confirmation says the next automatic proposal may replace it unless the
# models are pinned.

MAX_PINS_PER_TIER = 16
MAX_CANDIDATES_PER_TIER_UI = 8
APPLY_NOTE_DEFAULT = "Applied from the Models screen (manual edit)."


def _ordered_refs(value: Any, where: str) -> list[str]:
    """One tier's candidates: an ordered list of well-formed model refs, qualified, without a repeat."""
    from agi_maestro.model_registry import ModelRefError, qualify_model

    raw = [value] if isinstance(value, str) else list(value or ())
    if not raw:
        raise DecisionError(f"{where} names no model.")
    if len(raw) > MAX_CANDIDATES_PER_TIER_UI:
        raise DecisionError(f"{where} is limited to {MAX_CANDIDATES_PER_TIER_UI} candidates.")
    refs: list[str] = []
    for item in raw:
        try:
            ref = qualify_model(str(item).strip())
        except ModelRefError as exc:
            raise DecisionError(f"{where}: '{item}' is not a model ref: {exc}") from exc
        if ref in refs:
            raise DecisionError(f"{where} names {ref} twice.")
        refs.append(ref)
    return refs


def _pins_payload_table(value: Any) -> dict[str, list[str]]:
    """The whole pins table: ``{tier: [refs]}``, every tier of the routing table, validated by ``model_pins``."""
    from agi_maestro import model_pins

    if value is None:
        return {tier: [] for tier in model_pins.TIERS}
    if not isinstance(value, Mapping):
        raise DecisionError("pins must be an object of tier -> ordered model refs.")
    unknown = sorted(str(key) for key in value if str(key).strip().upper() not in model_pins.TIERS)
    if unknown:
        raise DecisionError(f"pins names unknown tier(s) {', '.join(unknown)}; use {', '.join(model_pins.TIERS)}.")
    table: dict[str, list[str]] = {tier: [] for tier in model_pins.TIERS}
    for key, refs in value.items():
        tier = model_pins.tier_name(key)
        table[tier] = _ordered_refs(refs, f"pins.{tier}") if refs else []
        if len(table[tier]) > MAX_PINS_PER_TIER:
            raise DecisionError(f"pins.{tier} is limited to {MAX_PINS_PER_TIER} pins.")
    return table


def _routing_pins_set_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``routing.pins.set`` payload: the whole ``[routing.pins]`` table."""
    _only_keys(FAMILY_ROUTING_PINS_SET, payload, ("pins",))
    if "pins" not in payload:
        raise DecisionError("pins is required (one ordered list of model refs per tier).")
    return {"pins": _pins_payload_table(payload.get("pins"))}


def _routing_pins_set_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The pins before and after, tier by tier, and what a change makes happen at once."""
    from agi_maestro import model_pins
    from agi_maestro.model_routing_proposals import pinned_document

    try:
        current = model_pins.as_table(model_pins.load_pins())
    except model_pins.PinError as exc:
        raise DecisionError(str(exc)) from exc
    document = pinned_document(Path(db_path))
    unavailable = {(entry["tier"], entry["ref"]) for entry in document.get("unavailable") or []}
    items: list[dict[str, Any]] = []
    warnings: list[str] = []
    for tier in model_pins.TIERS:
        before = current.get(tier, [])
        after = list(canonical["pins"].get(tier, []))
        items.append(
            {
                "kind": "pins",
                "id": tier,
                "label": tier,
                "detail": f"{len(after)} pin(s), the automatic ranking fills the rest",
                "before": _refs_text(before),
                "after": _refs_text(after),
            }
        )
        for ref in after:
            if (tier, ref) in unavailable:
                warnings.append(
                    f"{ref} is pinned to {tier} but cannot be used now; the pin stays and the automatic ranking "
                    "fills its place until it is usable again."
                )
    warnings.append(
        "A new routing-table proposal is built at once, and automatic approval activates it when it is on."
    )
    return "Set the routing pins", items, warnings, CLASS_CRITICAL


def _routing_pins_set_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Write ``[routing.pins]`` through ``config_edit``, then propose from the new pins at once."""
    from agi_maestro import config_edit, model_ops, model_pins

    try:
        target = model_pins.write_pins(canonical["pins"])
    except (model_pins.PinError, config_edit.ConfigEditError) as exc:
        raise DecisionError(str(exc)) from exc
    proposal = model_ops.propose_document(Path(db_path))
    return {
        "status": "PINS_SET",
        "pins": model_pins.as_table(model_pins.load_pins()),
        "path": str(target),
        "proposal": proposal,
        "decided_by": actor,
    }


def _routing_table_apply_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``routing.table.apply`` payload: one ordered candidate list per tier, and the note.

    The candidates are the ones the Models screen offers (the discovery snapshot's ACTIVE, policy-allowed models,
    measured or not), and the dry run of the manual proposal is what refuses an ineligible one: the preview never
    confirms a tier the commit would refuse.
    """
    from agi_maestro import model_pins

    _only_keys(FAMILY_ROUTING_TABLE_APPLY, payload, ("tiers", "note"))
    raw = payload.get("tiers")
    if not isinstance(raw, Mapping) or not raw:
        raise DecisionError("tiers must be a non-empty object of tier -> ordered model refs.")
    unknown = sorted(str(key) for key in raw if str(key).strip().upper() not in model_pins.TIERS)
    if unknown:
        raise DecisionError(f"tiers names unknown tier(s) {', '.join(unknown)}; use {', '.join(model_pins.TIERS)}.")
    tiers: dict[str, list[str]] = {}
    for key, refs in raw.items():
        tier = model_pins.tier_name(key)
        tiers[tier] = _ordered_refs(refs, f"tiers.{tier}")
    note = payload.get("note")
    if note is not None and not isinstance(note, str):
        raise DecisionError("note must be text.")
    text = str(note or "").strip() or APPLY_NOTE_DEFAULT
    if len(text) > ROUTING_NOTE_MAX_CHARS:
        raise DecisionError(f"note is limited to {ROUTING_NOTE_MAX_CHARS} characters.")
    return {"tiers": tiers, "note": text}


def _routing_table_apply_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The tiers before and after, from the manual proposal's own dry run."""
    from agi_maestro import model_routing_proposals

    try:
        plan = model_routing_proposals.manual_proposal_preview(
            Path(db_path), canonical["tiers"], note=str(canonical["note"])
        )
    except model_routing_proposals.ProposalError as exc:
        raise DecisionError(str(exc)) from exc
    items = [
        {
            "kind": "tier",
            "id": str(change["tier"]),
            "label": str(change["tier"]),
            "detail": f"manual table {plan['base_version'] or '(no active table)'} -> applied once",
            "before": _refs_text(change["from"]),
            "after": _refs_text(change["to"]),
        }
        for change in plan["changes"]
    ]
    warnings = [
        "This table is applied once: the next automatic proposal may replace it, unless the models are pinned "
        "(Models screen -> Edit table -> Save as pins, or `agimaestro models pin TIER=REF`).",
        "The proposal is approved in the same step, so nothing is left waiting for a second confirmation.",
    ]
    return "Apply a routing table once", items, warnings, CLASS_CRITICAL


def _routing_table_apply_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``create_manual_proposal`` then ``approve_proposal``: one critical operation, exactly the two commands."""
    from agi_maestro import model_routing_proposals

    try:
        created = model_routing_proposals.create_manual_proposal(
            Path(db_path), canonical["tiers"], note=str(canonical["note"])
        )
    except model_routing_proposals.ProposalError as exc:
        raise DecisionError(str(exc)) from exc
    version_id = str(created["version_id"])
    try:
        approved = model_routing_proposals.approve_proposal(
            Path(db_path), version_id, decided_by=actor,
            note="Applied once from the Models screen (manual edit).",
        )
    except model_routing_proposals.ProposalError as exc:
        raise DecisionError(
            f"The manual proposal {version_id} was stored but not activated: {exc}"
        ) from exc
    return {**approved, "approved": True, "changes": created.get("changes") or []}


# --- rubrics.approve, rubrics.revoke, suppressions.approve, suppressions.revoke --------------------------------------
#
# A repository file is untrusted content, so the confirmation shows the exact content being approved and the hash the
# approval pins (ADR 0018 §3). The hash is one of the preview's items, so the preview token covers it: a file that
# changes between the confirmation and the click recomputes to other items and the commit is `409 state_changed`
# instead of pinning content the owner never saw. The entries travel as data — the text of a rule, the text of a
# suppression — and are never interpreted here.


def _project_key_of(payload: Mapping[str, Any]) -> str:
    """One project key a repository decision names, or a ``DecisionError``."""
    project_key = str(payload.get("project_key") or "").strip()
    if not SAFE_ID_PATTERN.match(project_key) or len(project_key) > MAX_PROJECT_KEY_CHARS:
        raise DecisionError(
            f"project_key must be a project identifier of 1-{MAX_PROJECT_KEY_CHARS} characters."
        )
    return project_key


def _project_row(db_path: Path, project_key: str) -> dict[str, Any]:
    """One registered project's row, or a ``DecisionError`` naming it."""
    with connect(Path(db_path)) as conn:
        row = conn.execute("SELECT * FROM projects WHERE project_key=?", (project_key,)).fetchone()
    if row is None:
        raise DecisionError(f"Project '{project_key}' is not registered.")
    return dict(row)


def _approved_hash(row: Mapping[str, Any], column: str) -> str | None:
    """The hash a project stores for one repository file, or ``None`` when it approved none."""
    value = row.get(column)
    return str(value) if value else None


def _file_item(name: str, digest: Any, before: str, after: str) -> dict[str, Any]:
    """The repository file an approval pins: its name, the sha256 it pins and the state before and after."""
    return {
        "kind": "file",
        "id": name,
        "label": name,
        "detail": f"sha256 {digest}" if digest else "no sha256",
        "before": before,
        "after": after,
    }


def _rubrics_approve_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``rubrics.approve`` payload: one project whose repository file can be approved now.

    The checks are the terminal's own, run by ``rubrics.approval_preview`` — the function `rubrics approve` shows its
    confirmation from — so a file that is absent, unusable or empty is refused before the password is asked.
    """
    from agi_maestro import rubrics

    project_key = _project_key_of(payload)
    with connect(Path(db_path)) as conn:
        try:
            rubrics.approval_preview(conn, project_key)
        except rubrics.RubricError as exc:
            raise DecisionError(str(exc)) from exc
    return {"project_key": project_key}


def _rubrics_approve_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The file's hash, every rule with its text as data, and every refused entry as a warning."""
    from agi_maestro import rubrics
    from agi_maestro.benchmarks.declarations import step_text

    project_key = str(canonical["project_key"])
    with connect(Path(db_path)) as conn:
        try:
            preview = rubrics.approval_preview(conn, project_key)
        except rubrics.RubricError as exc:
            raise DecisionError(str(exc)) from exc
    source = preview["source"]
    benchmarks = preview["benchmarks"]
    used = source.state == "approved"
    before = "used" if used else "not used"
    items: list[dict[str, Any]] = [
        _file_item(rubrics.RUBRICS_FILE, source.sha256, source.state, "approved")
    ]
    for rubric in source.rubrics:
        items.append(
            {
                "kind": "rubric",
                "id": rubric.id,
                "label": ", ".join(rubric.checks) or rubrics.DEFAULT_CHECK,
                "detail": rubric.text,
                "before": before,
                "after": "used",
            }
        )
    for check_id in source.enable_checks:
        items.append(
            {
                "kind": "check",
                "id": check_id,
                "label": "enable_checks",
                "detail": "adds the check to the run as +ID does",
                "before": before,
                "after": "used",
            }
        )
    for benchmark in benchmarks.benchmarks:
        items.append(
            {
                "kind": "benchmark",
                "id": benchmark.name,
                "label": " ".join(benchmark.argv),
                "detail": (
                    f"{benchmark.parser} {benchmark.metric} {benchmark.unit} {benchmark.direction}"
                ),
                "before": before,
                "after": "used",
            }
        )
    for flow in benchmarks.ui_flows:
        items.append(
            {
                "kind": "ui_flow",
                "id": flow.name,
                "label": flow.start,
                "detail": "; ".join(step_text(step) for step in flow.steps),
                "before": before,
                "after": "used",
            }
        )
    warnings = [
        f"REFUSED {entry.get('id') or '(no id)'}: {entry.get('reason')}" for entry in source.refused
    ]
    warnings += [
        f"REFUSED {entry.get('kind')} {entry.get('name') or '(no name)'}: {entry.get('reason')}"
        for entry in benchmarks.refused
    ]
    title = f"Approve the repository rubrics of project {project_key}"
    return title, items, warnings, CLASS_CRITICAL


def _rubrics_approve_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro rubrics approve`` runs, with the GUI's ``decided_by``."""
    from agi_maestro import rubrics

    project_key = str(canonical["project_key"])
    with connect(Path(db_path)) as conn:
        try:
            preview = rubrics.approval_preview(conn, project_key)
            result = rubrics.approve(
                conn, project_key, preview["source"], benchmarks=preview["benchmarks"]
            )
        except rubrics.RubricError as exc:
            raise DecisionError(str(exc)) from exc
        conn.commit()
    return {**result, "decided_by": actor}


def _rubrics_revoke_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``rubrics.revoke`` payload: one registered project."""
    project_key = _project_key_of(payload)
    _project_row(db_path, project_key)
    return {"project_key": project_key}


def _rubrics_revoke_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The approved file and the hash the revocation clears, as `rubrics revoke` reports them."""
    from agi_maestro import rubrics

    project_key = str(canonical["project_key"])
    row = _project_row(db_path, project_key)
    approved = _approved_hash(row, "repo_rubric_hash")
    items = [
        _file_item(
            rubrics.RUBRICS_FILE,
            approved,
            "approved" if approved else "not approved",
            "revoked",
        )
    ]
    title = f"Revoke the approved repository rubrics of project {project_key}"
    return title, items, [], CLASS_CRITICAL


def _rubrics_revoke_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro rubrics revoke`` runs, with the GUI's ``decided_by``."""
    from agi_maestro import rubrics

    project_key = str(canonical["project_key"])
    with connect(Path(db_path)) as conn:
        try:
            result = rubrics.revoke(conn, project_key)
        except rubrics.RubricError as exc:
            raise DecisionError(str(exc)) from exc
        conn.commit()
    return {**result, "decided_by": actor}


def _suppressions_approve_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``suppressions.approve`` payload: one project whose suppression files can be approved now.

    The checks are the terminal's own, run by ``repo_suppressions.approval_preview`` — the function
    `suppressions approve` shows its confirmation from — so a repository with no approvable file, or with no file
    that can be used, is refused before the password is asked.
    """
    from agi_maestro import repo_suppressions

    project_key = _project_key_of(payload)
    with connect(Path(db_path)) as conn:
        try:
            repo_suppressions.approval_preview(conn, project_key)
        except repo_suppressions.SuppressionError as exc:
            raise DecisionError(str(exc)) from exc
    return {"project_key": project_key}


def _suppressions_approve_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The set's hash, every entry with its text as data, and every refused entry as a warning."""
    from agi_maestro import repo_suppressions

    project_key = str(canonical["project_key"])
    with connect(Path(db_path)) as conn:
        try:
            preview = repo_suppressions.approval_preview(conn, project_key)
        except repo_suppressions.SuppressionError as exc:
            raise DecisionError(str(exc)) from exc
    loaded = preview["loaded"]
    document = preview["document"]
    used = loaded.state == "approved"
    before = "used" if used else "not used"
    items: list[dict[str, Any]] = [
        _file_item("repo_suppressions", loaded.hash, loaded.state, "approved")
    ]
    entries = document.get("entries") if isinstance(document.get("entries"), dict) else {}
    for tool, tool_entries in entries.items():
        for position, entry in enumerate(tool_entries or [], 1):
            items.append(
                {
                    "kind": "suppression",
                    "id": f"{tool}:{position}",
                    "label": str(tool),
                    "detail": repo_suppressions.entry_text(entry),
                    "before": before,
                    "after": "used",
                }
            )
    warnings: list[str] = []
    for entry in document.get("refused") or []:
        where = (
            f"{entry.get('file')}:{entry.get('line')}"
            if entry.get("line")
            else str(entry.get("file"))
        )
        warnings.append(f"REFUSED {where} {entry.get('entry')}: {entry.get('reason')}")
    for one in document.get("not_approvable") or []:
        warnings.append(f"{one.get('path')}: {one.get('reason')}")
    title = f"Approve the repository suppression files of project {project_key}"
    return title, items, warnings, CLASS_CRITICAL


def _suppressions_approve_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro suppressions approve`` runs, with the GUI's ``decided_by``."""
    from agi_maestro import repo_suppressions

    project_key = str(canonical["project_key"])
    with connect(Path(db_path)) as conn:
        try:
            preview = repo_suppressions.approval_preview(conn, project_key)
            result = repo_suppressions.approve(conn, project_key, preview["loaded"])
        except repo_suppressions.SuppressionError as exc:
            raise DecisionError(str(exc)) from exc
        conn.commit()
    return {**result, "decided_by": actor}


def _suppressions_revoke_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``suppressions.revoke`` payload: one registered project."""
    project_key = _project_key_of(payload)
    _project_row(db_path, project_key)
    return {"project_key": project_key}


def _suppressions_revoke_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The approved set and the hash the revocation clears, as `suppressions revoke` reports them."""
    project_key = str(canonical["project_key"])
    row = _project_row(db_path, project_key)
    approved = _approved_hash(row, "repo_suppression_hash")
    items = [
        _file_item(
            "repo_suppressions",
            approved,
            "approved" if approved else "not approved",
            "revoked",
        )
    ]
    title = f"Revoke the approved repository suppression files of project {project_key}"
    return title, items, [], CLASS_CRITICAL


def _suppressions_revoke_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro suppressions revoke`` runs, with the GUI's ``decided_by``."""
    from agi_maestro import repo_suppressions

    project_key = str(canonical["project_key"])
    with connect(Path(db_path)) as conn:
        try:
            result = repo_suppressions.revoke(conn, project_key)
        except repo_suppressions.SuppressionError as exc:
            raise DecisionError(str(exc)) from exc
        conn.commit()
    return {**result, "decided_by": actor}


# --- learning.disable and learning.enable ----------------------------------------------------------------------------
#
# The switch decides whether the program suppresses findings on its own (ADR 0016 §5). The terminal takes `--project`
# or nothing, so the payload carries an optional project key: without one the switch is global, with one it is that
# project's. The commit is `learning.disable`, the function `agimaestro learning disable|enable` runs.


def _learning_switch_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``learning.disable``/``learning.enable`` payload: the scope the terminal takes."""
    project_key = str(payload.get("project_key") or "").strip()
    if project_key and (
        not SAFE_ID_PATTERN.match(project_key) or len(project_key) > MAX_PROJECT_KEY_CHARS
    ):
        raise DecisionError(
            f"project_key must be a project identifier of 1-{MAX_PROJECT_KEY_CHARS} characters."
        )
    return {"project_key": project_key or None}


def _learning_switch_preview(
    db_path: Path, canonical: Mapping[str, Any], *, enabled: bool
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The switch before and after, and the scope, as `learning disable|enable` states them."""
    from agi_maestro import learning, paths

    project_key = canonical.get("project_key")
    scope = f"project '{project_key}'" if project_key else "every project"
    try:
        config = paths.load_config()
    except paths.ConfigError as exc:
        raise DecisionError(str(exc)) from exc
    try:
        learning.learning_settings(config)
    except ValueError as exc:
        raise DecisionError(str(exc)) from exc
    with connect(Path(db_path)) as conn:
        before = learning.auto_suppress_enabled(config, conn=conn, project_key=project_key)
    key = (
        learning.AUTO_SUPPRESS_PROJECT_SETTING + str(project_key)
        if project_key
        else learning.AUTO_SUPPRESS_SETTING
    )
    items = [
        {
            "kind": "switch",
            "id": key,
            "label": "automatic suppression",
            "detail": f"{scope} · {'stops' if not enabled else 'restarts'}",
            "before": _switch_text(before),
            "after": _switch_text(enabled),
        }
    ]
    title = f"Turn the automatic suppression {'on' if enabled else 'off'} for {scope}"
    return title, items, [], CLASS_CRITICAL


def _learning_switch_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    enabled: bool,
    actor: str,
    jsonl_path: Path | None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro learning disable|enable`` runs, with the GUI's actor."""
    from agi_maestro import learning

    return learning.disable(
        Path(db_path),
        project_key=canonical.get("project_key"),
        enabled=enabled,
        actor=actor,
        jsonl_path=jsonl_path,
    )


def _learning_disable_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The switch going off, as `learning disable` states it."""
    return _learning_switch_preview(db_path, canonical, enabled=False)


def _learning_enable_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The switch going back on, as `learning enable` states it."""
    return _learning_switch_preview(db_path, canonical, enabled=True)


def _learning_disable_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro learning disable`` runs."""
    return _learning_switch_commit(db_path, canonical, enabled=False, actor=actor, jsonl_path=jsonl_path)


def _learning_enable_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro learning enable`` runs."""
    return _learning_switch_commit(db_path, canonical, enabled=True, actor=actor, jsonl_path=jsonl_path)


# --- delivery.start --------------------------------------------------------------------------------------------------
#
# `agimaestro execute-approved --deliver-exec` in the GUI: the review branch of an execution finalized without one is
# created, the project's tests run on it and the delivery job is queued (ADR 0012 §10, ADR 0015 §3). The preview runs
# `executor.delivery_preflight`, the function the terminal path calls, so everything the terminal refuses is `400
# invalid` before the password is asked; the commit is the terminal's own function with the trigger `gui`.

# What each delivery mode does, as the confirmation states it.
DELIVERY_MODE_DETAIL: dict[str, str] = {
    "pull_request": "push the branch and open a pull request; merging stays yours",
    "auto_merge": "push the branch, open a pull request and merge it when every gate passes",
}
DELIVERY_MODE_AFTER: dict[str, str] = {
    "pull_request": "pull request open",
    "auto_merge": "merged when nothing blocks",
}
# The delivery state the answer carries: the job that runs it, its status and the name of its log, never a path, a
# command or a token (ADR 0018 §3).
DELIVERY_STATE_KEYS: tuple[str, ...] = (
    "status",
    "mode",
    "trigger",
    "job_id",
    "merge_blockers",
    "queued_at",
    "pr_number",
    "pr_url",
    "reason",
    "hint",
)


def _delivery_review(plan: Mapping[str, Any]) -> dict[str, Any]:
    """The review the delivery will build, as far as the state knows it now.

    ``merge_blockers`` reads the review the finalize path builds. At preview time the branch does not exist yet, so
    the files are the verified findings' own and the tests are the run the execution recorded (``tests_json``), which
    is ``not run`` for an execution finalized without a delivery: the commit runs them, and a failing run blocks the
    merge.
    """
    files = sorted({str(finding.get("file_path") or "") for finding in plan["findings"]} - {""})
    return {"tests": plan["tests"], "files_changed": files}


def _delivery_document(state: Mapping[str, Any]) -> dict[str, Any]:
    """One delivery state as the GUI's answer carries it: the job, the status and the log's name only."""
    from agi_maestro import redaction

    document = {key: state[key] for key in DELIVERY_STATE_KEYS if key in state}
    log = str(state.get("log_path") or "")
    document["log"] = Path(log).name if log else None
    if state.get("error"):
        document["error"] = redaction.redact_report_text(str(state["error"]))
    return document


def _delivery_start_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``delivery.start`` payload: one execution the terminal would deliver, in a project that delivers.

    The checks are ``executor.delivery_preflight`` — the function ``deliver_finalized_execution`` itself calls — so an
    unknown or unfinished execution, one that already has its review branch or a delivery job that still holds it, and
    a worktree that is gone, dirty or behind the repository are all refused before the password is asked. A project
    whose mode is ``local`` has no delivery to start, and is refused with ``queue_delivery``'s own message.
    """
    from agi_maestro import auto_delivery, executor

    project_key = _project_key_of(payload)
    exec_id = str(payload.get("exec_id") or "").strip()
    if not SAFE_ID_PATTERN.match(exec_id):
        raise DecisionError("exec_id must be an execution identifier.")
    try:
        plan = executor.delivery_preflight(Path(db_path), project_key=project_key, exec_id=exec_id)
        auto_delivery.require_delivery_mode(str(plan["delivery_mode"]))
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc
    return {"project_key": project_key, "exec_id": exec_id}


def _delivery_start_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], bool]:
    """The execution, the project's delivery mode, the merge blockers and the findings the branch fixes."""
    from agi_maestro import auto_delivery, executor

    project_key = str(canonical["project_key"])
    exec_id = str(canonical["exec_id"])
    try:
        plan = executor.delivery_preflight(Path(db_path), project_key=project_key, exec_id=exec_id)
        # The mode is asked again, so the preview is refused with the terminal's message even when the state moved
        # between the validation and this call.
        auto_delivery.require_delivery_mode(str(plan["delivery_mode"]))
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc
    mode = str(plan["delivery_mode"])
    branch = str(plan["branch"])
    commit = str(plan["commit"] or "")
    items: list[dict[str, Any]] = [
        {
            "kind": "execution",
            "id": exec_id,
            "label": f"execution {exec_id}",
            "detail": f"run {plan['run_id']} · branch {branch} · commit {commit[:12] or '(none)'}",
            "before": str(plan["status"]),
            "after": "delivered",
        },
        {
            "kind": "mode",
            "id": mode,
            "label": f"delivery mode {mode}",
            "detail": DELIVERY_MODE_DETAIL[mode],
            "before": "local branch only",
            "after": DELIVERY_MODE_AFTER[mode],
        },
    ]
    blockers = auto_delivery.merge_blockers(_delivery_review(plan), str(plan["status"]))
    if blockers:
        items += [
            {
                "kind": "blocker",
                "id": f"blocker-{index}",
                "label": blocker,
                "detail": "the pull request stays open for you; nothing is merged",
            }
            for index, blocker in enumerate(blockers, 1)
        ]
    else:
        items.append(
            {
                "kind": "blocker",
                "id": "none",
                "label": "no merge blocker",
                "detail": "nothing blocks the merge once GitHub CI passes",
            }
        )
    for finding in plan["findings"]:
        items.append(
            {
                "kind": "finding",
                "id": str(finding["finding_id"]),
                "label": str(finding.get("title") or ""),
                "detail": _location(finding),
                "before": str(finding.get("lifecycle") or ""),
                "after": "fixed on the branch",
            }
        )
    warnings = [
        f"This pushes branch {branch} of project {project_key} to its remote and opens a pull request."
    ]
    if mode == auto_delivery.AUTO_MERGE_MODE:
        warnings.append(
            "Delivery mode auto_merge merges the pull request when every gate passes and nothing blocks; "
            "a blocker leaves it open for you."
        )
    title = f"Deliver execution {exec_id} of project {project_key}"
    return title, items, warnings, CLASS_CRITICAL


def _delivery_start_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro execute-approved --deliver-exec`` runs, with the trigger ``gui``."""
    from agi_maestro import auto_delivery, executor, paths

    if app_home is None:
        raise DecisionError("Starting a delivery needs the data directory.")
    try:
        result = executor.deliver_finalized_execution(
            Path(db_path),
            project_key=str(canonical["project_key"]),
            exec_id=str(canonical["exec_id"]),
            reports_root=paths.reports_dir(Path(app_home)),
            jsonl_path=jsonl_path,
            trigger=auto_delivery.GUI_TRIGGER,
            ensure=ensure,
        )
    except (RuntimeError, PermissionError) as exc:
        # The terminal path's own refusals: the preflight's, and the auto-approval policy's (the branch it created
        # was undone before the error reached here).
        raise DecisionError(str(exc)) from exc
    review = result.get("review") or {}
    return {
        "exec_id": str(result["exec_id"]),
        "project_key": str(result["project_key"]),
        "run_id": str(result["run_id"]),
        "status": str(result["status"]),
        "branch": review.get("branch"),
        "commit": review.get("commit"),
        "verified_finding_ids": [str(fid) for fid in result.get("verified_finding_ids") or []],
        "delivery": _delivery_document(review.get("delivery") or {}),
    }


# --- the Routine operations (ADR 0019 §2.1) ---------------------------------------------------------------------------
#
# Each family here is one terminal command the owner may run from the GUI with the session and a confirmation: the
# class is `routine`, so no password is asked. The commit is the command's own function — never a reimplementation —
# and the preview says exactly what that function will do, so the confirmation is the command's own effect.

# The bounds of the two text fields a Routine payload may carry.
MAX_PROFILE_CHARS = 64
MAX_CONVERSATION_ID_CHARS = 128

# What each recovery action does, as the confirmation states it (the actions are `verification.RECOVERY_ACTIONS`).
RECOVERY_AFTER: dict[str, str] = {
    "attach-conversation": "RUNNING with the verifier conversation you name",
    "requeue": "QUEUED for a fresh dispatch",
    "archive-unverifiable": "the candidate is archived under the recovery policy",
    "archive-run": "the run is archived",
}


def _active_job_with_dedupe(db_path: Path, dedupe_key: str) -> str | None:
    """The id of the active job that holds one dedupe key, or ``None``: what a second enqueue would answer."""
    from agi_maestro.engine import jobs as queue

    with connect(Path(db_path)) as conn:
        row = conn.execute(
            f"""SELECT job_id FROM engine_jobs
                 WHERE dedupe_key=? AND state IN ({','.join('?' for _ in queue.ACTIVE_STATES)})
                 ORDER BY created_at ASC, rowid ASC LIMIT 1""",
            (str(dedupe_key), *queue.ACTIVE_STATES),
        ).fetchone()
    return str(row["job_id"]) if row is not None else None


# --- audit.start -----------------------------------------------------------------------------------------------------

def _audit_start_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``audit.start`` payload: the project, the profile and the two flags the guards take.

    The project has to be registered and enabled and the profile has to resolve, exactly as the guards of
    ``audit_launcher.audit_now_guards`` require, so a project or a profile the terminal refuses is refused here before
    the confirmation. The guards themselves run at the commit: they write (they recover a lost process and a stale
    run), so the preview never runs them.
    """
    from agi_maestro import audit_catalog

    _only_keys(FAMILY_AUDIT_START, payload, ("project_key", "profile", "force", "replace_pending_report"))
    project_key = _project_key_of(payload)
    profile = payload.get("profile")
    if profile is not None and not isinstance(profile, str):
        raise DecisionError("profile must be text.")
    text = str(profile or "").strip() or None
    if text is not None and len(text) > MAX_PROFILE_CHARS:
        raise DecisionError(f"profile is limited to {MAX_PROFILE_CHARS} characters.")
    for name in ("force", "replace_pending_report"):
        value = payload.get(name)
        if value is not None and not isinstance(value, bool):
            raise DecisionError(f"{name} must be true or false.")
    with connect(Path(db_path)) as conn:
        row = conn.execute(
            "SELECT * FROM projects WHERE project_key=? AND enabled=1", (project_key,)
        ).fetchone()
    if row is None:
        raise DecisionError(f"Project '{project_key}' is not registered or disabled.")
    project_profile = str(row["audit_profile"]) if "audit_profile" in row.keys() and row["audit_profile"] else None
    try:
        audit_catalog.resolve_profile(audit_catalog.chosen_profile_name(text, project_profile))
    except audit_catalog.CatalogError as exc:
        raise DecisionError(str(exc)) from exc
    return {
        "project_key": project_key,
        "profile": text,
        "force": payload.get("force") is True,
        "replace_pending_report": payload.get("replace_pending_report") is True,
    }


def _audit_start_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The project, the profile that will apply, and the waiting report a replacement archives."""
    from agi_maestro import audit_catalog

    project_key = str(canonical["project_key"])
    with connect(Path(db_path)) as conn:
        row = conn.execute("SELECT * FROM projects WHERE project_key=?", (project_key,)).fetchone()
        waiting = conn.execute(
            """SELECT run_id FROM audit_runs WHERE project_key=? AND status='READY_FOR_REVIEW'
                ORDER BY rowid DESC LIMIT 1""",
            (project_key,),
        ).fetchone()
    project = dict(row) if row is not None else {}
    project_profile = str(project.get("audit_profile") or "") or None
    try:
        name = audit_catalog.chosen_profile_name(canonical.get("profile"), project_profile)
        resolved = audit_catalog.resolve_profile(name)
    except audit_catalog.CatalogError as exc:
        raise DecisionError(str(exc)) from exc
    items: list[dict[str, Any]] = [
        {
            "kind": "project",
            "id": project_key,
            "label": str(project.get("display_name") or project_key),
            "detail": "a read-only primary audit plus second-pass verification; no code is changed",
            "before": "no new run",
            "after": "one audit run",
        },
        {
            "kind": "profile",
            "id": name,
            "label": f"profile {name}",
            "detail": (
                f"{resolved['scope']} · {resolved['discovery_tier']} · "
                f"{resolved['time_target_minutes']} min target · {len(resolved['passes'])} pass(es)"
            ),
            "before": "the profile you named" if canonical.get("profile") else "the project's own choice",
            "after": name,
        },
    ]
    warnings: list[str] = []
    if canonical["replace_pending_report"] and waiting is not None:
        warnings.append(
            f"replace_pending_report archives the report of run {waiting['run_id']}, which waits for your review, "
            "and matches its open findings again."
        )
    if canonical["force"]:
        warnings.append(
            "force starts the audit even when the guards would answer that there is nothing to audit."
        )
    title = f"Start an audit of project {project_key} with profile {name}"
    return title, items, warnings, CLASS_ROUTINE


def _audit_start_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``POST /api/v1/jobs`` and ``agimaestro_audit_now`` run, with the trigger ``api``.

    The guards answer a refusal as a document (``ALREADY_RUNNING``, ``REPORT_WAITING_FOR_REVIEW``,
    ``DAILY_LIMIT_REACHED``, ``NO_CHANGES``, ``AUDIT_WAITING_FOR_USER``), exactly as they do over the API: the answer
    says what happened instead of claiming an audit that did not start.
    """
    from agi_maestro import audit_launcher

    if app_home is None:
        raise DecisionError("Starting an audit needs the data directory.")
    try:
        return audit_launcher.start_audit_now(
            Path(db_path),
            Path(app_home),
            project_key=str(canonical["project_key"]),
            force=bool(canonical["force"]),
            replace_pending_report=bool(canonical["replace_pending_report"]),
            profile=canonical.get("profile"),
            jsonl_path=jsonl_path,
            ensure=ensure,
            trigger=audit_launcher.API_TRIGGER,
        )
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc


# --- schedule.run_now ------------------------------------------------------------------------------------------------

def _schedule_run_now_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``schedule.run_now`` payload: one schedule that exists.

    The command syncs the schedules from their sources before it reads one; the GUI reads the row the Engine keeps in
    sync (it syncs at its start and on every due pass), because a preview writes nothing. A schedule that does not
    exist yet is therefore ``400 invalid`` here, and the terminal's ``schedule list`` creates it.
    """
    from agi_maestro.engine import schedules

    _only_keys(FAMILY_SCHEDULE_RUN_NOW, payload, ("schedule_id",))
    schedule_id = str(payload.get("schedule_id") or "").strip()
    if not SAFE_ID_PATTERN.match(schedule_id):
        raise DecisionError("schedule_id must be a schedule identifier.")
    row = schedules.get_schedule(Path(db_path), schedule_id)
    if row is None:
        raise DecisionError(f"Unknown schedule '{schedule_id}'.")
    # The command's own refusal, at the preview: a schedule whose project is disabled or gone cannot run now.
    if not schedules._project_enabled(Path(db_path), row):
        raise DecisionError(
            f"Project '{row.get('project_key')}' is not registered or disabled, so its schedule cannot run now."
        )
    return {"schedule_id": schedule_id}


def _schedule_run_now_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The schedule, its cron and its next run, and whether the queue already holds its job."""
    from agi_maestro.engine import schedules

    schedule_id = str(canonical["schedule_id"])
    row = schedules.get_schedule(Path(db_path), schedule_id)
    if row is None:
        raise DecisionError(f"Unknown schedule '{schedule_id}'.")
    document = schedules.schedule_document(row)
    held = _active_job_with_dedupe(Path(db_path), schedules.dedupe_key(row))
    items: list[dict[str, Any]] = [
        {
            "kind": "schedule",
            "id": schedule_id,
            "label": f"{document['kind']} schedule {schedule_id}",
            "detail": (
                f"{document['cron']} ({document['description']}) · "
                f"{'enabled' if document['enabled'] else 'disabled'} · "
                f"next run {document['next_run_at'] or '-'}"
            ),
            "before": "no new job",
            "after": "one job queued now",
        }
    ]
    warnings: list[str] = []
    if held is not None:
        warnings.append(
            f"The queue already holds job {held} for this schedule: run-now adds nothing and answers that job."
        )
    return f"Run schedule {schedule_id} now", items, warnings, CLASS_ROUTINE


def _schedule_run_now_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro schedule run-now`` runs, with this API's no-op Engine start."""
    from agi_maestro.engine import schedules

    if app_home is None:
        raise DecisionError("Running a schedule needs the data directory.")
    try:
        return schedules.run_now_document(
            Path(db_path), Path(app_home), str(canonical["schedule_id"]), ensure=ensure
        )
    except KeyError as exc:
        raise DecisionError(f"Unknown schedule '{canonical['schedule_id']}'.") from exc
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc


# --- jobs.cancel -----------------------------------------------------------------------------------------------------

def _jobs_cancel_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``jobs.cancel`` payload: one job that exists."""
    from agi_maestro.engine import jobs as queue

    _only_keys(FAMILY_JOBS_CANCEL, payload, ("job_id",))
    job_id = str(payload.get("job_id") or "").strip()
    if not SAFE_ID_PATTERN.match(job_id):
        raise DecisionError("job_id must be a job identifier.")
    if queue.get_job(Path(db_path), job_id) is None:
        raise DecisionError(f"Unknown job '{job_id}'.")
    return {"job_id": job_id}


def _jobs_cancel_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The job, its state and what cancelling it does, as ``jobs.cancel`` answers it."""
    from agi_maestro.engine import jobs as queue

    job_id = str(canonical["job_id"])
    job = queue.get_job(Path(db_path), job_id)
    if job is None:
        raise DecisionError(f"Unknown job '{job_id}'.")
    document = queue.job_document(job, db_path=Path(db_path), home=_home_of(db_path))
    state = str(document["state"])
    if state == queue.CANCELLED:
        after = "already cancelled; nothing changes"
    elif state in queue.FINISHED_STATES:
        after = f"unchanged: the job had already finished as {state}"
    elif state == queue.RUNNING:
        after = "cancellation requested; the Engine stops the job's process tree"
    else:
        after = "cancelled now; its kind closes what the job owned"
    items: list[dict[str, Any]] = [
        {
            "kind": "job",
            "id": job_id,
            "label": f"{document['kind']} job {job_id}",
            "detail": (
                f"step {document.get('step') or '-'} · project {document.get('project_key') or '(none)'}"
            ),
            "before": state,
            "after": after,
        }
    ]
    return f"Cancel job {job_id}", items, [], CLASS_ROUTINE


def _jobs_cancel_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro jobs cancel`` runs, and the document it prints."""
    from agi_maestro.engine import jobs as queue

    document = queue.cancel(Path(db_path), str(canonical["job_id"]), home=app_home)
    if document is None:
        raise DecisionError(f"Unknown job '{canonical['job_id']}'.")
    return document


# --- jobs.resume -----------------------------------------------------------------------------------------------------

def _jobs_resume_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``jobs.resume`` payload: one job that is ``NEEDS_ATTENTION`` and can be requeued.

    The checks are ``jobs.resume_preview``'s — the function the command runs before its typed confirmation — so a job
    that is not ``NEEDS_ATTENTION``, or an execution past its 24-hour window, is ``400 invalid`` at the preview.
    """
    from agi_maestro.engine import jobs as queue

    _only_keys(FAMILY_JOBS_RESUME, payload, ("job_id",))
    job_id = str(payload.get("job_id") or "").strip()
    if not SAFE_ID_PATTERN.match(job_id):
        raise DecisionError("job_id must be a job identifier.")
    try:
        queue.resume_preview(Path(db_path), job_id, home=_home_of(db_path))
    except ValueError as exc:
        raise DecisionError(str(exc)) from exc
    return {"job_id": job_id}


def _jobs_resume_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The job, the reason it waits and the command it asks for, as ``jobs resume`` shows them."""
    from agi_maestro.engine import jobs as queue

    job_id = str(canonical["job_id"])
    try:
        document = queue.resume_preview(Path(db_path), job_id, home=_home_of(db_path))
    except ValueError as exc:
        raise DecisionError(str(exc)) from exc
    items: list[dict[str, Any]] = [
        {
            "kind": "job",
            "id": job_id,
            "label": f"{document['kind']} job {job_id}",
            "detail": (
                f"waits for you: {document.get('error') or 'no recorded reason'}"
                + (f" · it asks for `{document['command']}`" if document.get("command") else "")
            ),
            "before": str(document["state"]),
            "after": queue.QUEUED,
        }
    ]
    warnings = [
        "The reason the job waits is yours to clear: a raised budget limit, an answered question, a fixed "
        "configuration. Requeueing it without clearing the reason parks it again."
    ]
    return f"Resume job {job_id}", items, warnings, CLASS_ROUTINE


def _jobs_resume_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro jobs resume`` runs, and the document it prints."""
    from agi_maestro.engine import jobs as queue

    try:
        return queue.resume(Path(db_path), str(canonical["job_id"]), home=app_home)
    except ValueError as exc:
        raise DecisionError(str(exc)) from exc


# --- verification.recover --------------------------------------------------------------------------------------------

def _verification_recover_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``verification.recover`` payload: the run, the action and the two optional ids.

    The run has to exist for the project and to have a verification run, which is what
    ``verification.recover_verification_job`` reads first; ``attach-conversation`` also needs a conversation id, which
    the function refuses without. The rest of the function's refusals (an active lease, a queue state it cannot move)
    are the commit's, because they read the same rows the function writes.
    """
    from agi_maestro import verification

    _only_keys(
        FAMILY_VERIFICATION_RECOVER,
        payload,
        ("project_key", "run_id", "action", "conversation_id", "candidate_id"),
    )
    project_key = _project_key_of(payload)
    run_id = str(payload.get("run_id") or "").strip()
    if not RUN_ID_PATTERN.match(run_id):
        raise DecisionError("run_id must be a run identifier of 1-96 characters.")
    action = str(payload.get("action") or "").strip()
    if action not in verification.RECOVERY_ACTIONS:
        raise DecisionError(f"action must be one of {', '.join(verification.RECOVERY_ACTIONS)}.")
    conversation_id = payload.get("conversation_id")
    if conversation_id is not None and not isinstance(conversation_id, str):
        raise DecisionError("conversation_id must be text.")
    candidate_id = payload.get("candidate_id")
    if candidate_id is not None and not isinstance(candidate_id, str):
        raise DecisionError("candidate_id must be text.")
    text = str(conversation_id or "").strip() or None
    if text is not None and len(text) > MAX_CONVERSATION_ID_CHARS:
        raise DecisionError(f"conversation_id is limited to {MAX_CONVERSATION_ID_CHARS} characters.")
    if action == "attach-conversation" and not verification.is_valid_conversation_id(text):
        raise DecisionError("action attach-conversation needs a valid conversation_id.")
    with connect(Path(db_path)) as conn:
        run = conn.execute(
            "SELECT * FROM audit_runs WHERE run_id=? AND project_key=?", (run_id, project_key)
        ).fetchone()
        if run is None:
            raise DecisionError(f"Unknown audit run '{run_id}' for project '{project_key}'.")
        vrun = conn.execute(
            """SELECT * FROM audit_verification_runs WHERE audit_run_id=?
                ORDER BY created_at DESC, rowid DESC LIMIT 1""",
            (run_id,),
        ).fetchone()
    if vrun is None:
        raise DecisionError(f"No verification run exists for audit run '{run_id}'.")
    return {
        "project_key": project_key,
        "run_id": run_id,
        "action": action,
        "conversation_id": text,
        "candidate_id": str(candidate_id or "").strip() or None,
    }


def _verification_recover_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The run, its verification run and its queue row, and what the action does to them."""
    project_key = str(canonical["project_key"])
    run_id = str(canonical["run_id"])
    action = str(canonical["action"])
    with connect(Path(db_path)) as conn:
        run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (run_id,)).fetchone()
        vrun = conn.execute(
            """SELECT * FROM audit_verification_runs WHERE audit_run_id=?
                ORDER BY created_at DESC, rowid DESC LIMIT 1""",
            (run_id,),
        ).fetchone()
        queue_row = (
            conn.execute(
                "SELECT * FROM verification_dispatch_queue WHERE verification_run_id=?",
                (str(vrun["verification_run_id"]),),
            ).fetchone()
            if vrun is not None
            else None
        )
    if run is None:
        raise DecisionError(f"Unknown audit run '{run_id}' for project '{project_key}'.")
    if vrun is None:
        raise DecisionError(f"No verification run exists for audit run '{run_id}'.")
    verification_run_id = str(vrun["verification_run_id"])
    items: list[dict[str, Any]] = [
        {
            "kind": "run",
            "id": run_id,
            "label": f"run {run_id}",
            "detail": f"project {project_key}",
            "before": str(run["status"]),
            "after": RECOVERY_AFTER[action],
        },
        {
            "kind": "verification",
            "id": verification_run_id,
            "label": f"verification run {verification_run_id}",
            "detail": (
                f"verifier conversation {vrun['verifier_conversation_id'] or '(none)'} · "
                f"{int(vrun['submission_count'] or 0)} submission(s)"
            ),
            "before": str(vrun["status"]),
            "after": RECOVERY_AFTER[action],
        },
    ]
    warnings: list[str] = []
    if queue_row is not None:
        queue_document = dict(queue_row)
        code = str(queue_document.get("last_error_code") or "").strip()
        message = str(queue_document.get("last_error_message") or "").strip()
        items.append(
            {
                "kind": "queue",
                "id": str(queue_document["job_id"]),
                "label": f"dispatch queue {queue_document['job_id']}",
                "detail": (
                    f"{int(queue_document['attempt_count'] or 0)}/{int(queue_document['max_attempts'] or 0)} "
                    f"attempt(s)"
                    + (f" · {code}" if code else "")
                    + (f": {message}" if message else "")
                    + (
                        f" · lease held by {queue_document['lease_owner']} until "
                        f"{queue_document['lease_expires_at']}"
                        if queue_document.get("lease_owner")
                        else ""
                    )
                ),
                "before": str(queue_document["status"]),
                "after": RECOVERY_AFTER[action],
            }
        )
        if str(queue_document.get("status") or "") in ("CLAIMED", "DISPATCHING") and queue_document.get(
            "lease_owner"
        ):
            warnings.append(
                "A worker holds a lease on this verification: the recovery refuses while the lease is unexpired."
            )
    if action == "archive-run":
        warnings.append("archive-run archives the whole run: its report stops waiting for a decision.")
    title = f"Recover the verification of run {run_id} with {action}"
    return title, items, warnings, CLASS_ROUTINE


def _verification_recover_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro recover-verification`` runs, and the document it prints."""
    from agi_maestro import verification

    try:
        return verification.recover_verification_job(
            Path(db_path),
            project_key=str(canonical["project_key"]),
            audit_run_id=str(canonical["run_id"]),
            action=str(canonical["action"]),
            verifier_conversation_id=canonical.get("conversation_id"),
            candidate_finding_id=canonical.get("candidate_id"),
            jsonl_path=jsonl_path,
        )
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc


# --- maintenance.backup ----------------------------------------------------------------------------------------------

def _maintenance_backup_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``maintenance.backup`` payload: the command takes no argument."""
    _only_keys(FAMILY_MAINTENANCE_BACKUP, payload, ())
    return {}


def _maintenance_backup_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The database that is copied, its size, and where the verified copy goes."""
    db_file = Path(db_path)
    if not db_file.is_file():
        raise DecisionError(f"The database file '{db_file.name}' does not exist.")
    size = db_file.stat().st_size
    items: list[dict[str, Any]] = [
        {
            "kind": "backup",
            "id": "database",
            "label": "database backup",
            "detail": (
                f"a consistent online copy of the {size} byte(s) database, checked by a test restore into a "
                "temporary file"
            ),
            "before": "no new backup",
            "after": "one verified backup in backups/database",
        }
    ]
    return "Back up the database and verify the backup", items, [], CLASS_ROUTINE


def _maintenance_backup_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro backup`` runs, and the document it prints."""
    from agi_maestro import db as database

    try:
        return database.backup_and_verify(
            Path(db_path), jsonl_path=jsonl_path, app_home=Path(app_home) if app_home is not None else None
        )
    except (RuntimeError, OSError) as exc:
        raise DecisionError(str(exc)) from exc


# --- maintenance.integrity_check -------------------------------------------------------------------------------------

def _maintenance_integrity_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``maintenance.integrity_check`` payload: the command takes no argument."""
    _only_keys(FAMILY_MAINTENANCE_INTEGRITY_CHECK, payload, ())
    return {}


def _maintenance_integrity_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The two checks the command runs and what they answer now: the check writes nothing, so it is the preview."""
    from agi_maestro import db as database

    document = database.check_database_integrity(Path(db_path))
    ok = bool(document.get("ok"))
    messages = [str(message) for message in document.get("integrity_check") or []]
    violations = document.get("foreign_key_violations") or []
    detail = "; ".join(messages) if messages else str(document.get("error") or "no answer")
    if violations:
        detail += f" · {len(violations)} foreign-key violation(s)"
    items: list[dict[str, Any]] = [
        {
            "kind": "database",
            "id": "integrity",
            "label": "SQLite integrity_check and foreign_key_check",
            "detail": detail,
            "before": "unchecked",
            "after": "ok" if ok else "not ok",
        }
    ]
    warnings: list[str] = []
    if not ok:
        warnings.append(
            "The database does not pass its own checks: the command exits 1 and names what it found."
        )
    return "Check the database's integrity", items, warnings, CLASS_ROUTINE


def _maintenance_integrity_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro integrity-check`` runs, and the document it prints."""
    from agi_maestro import db as database

    return database.check_database_integrity(Path(db_path))


# --- maintenance.prune -----------------------------------------------------------------------------------------------

def _maintenance_prune_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``maintenance.prune`` payload: the ``--dry-run`` flag."""
    _only_keys(FAMILY_MAINTENANCE_PRUNE, payload, ("dry_run",))
    dry_run = payload.get("dry_run")
    if dry_run is not None and not isinstance(dry_run, bool):
        raise DecisionError("dry_run must be true or false.")
    return {"dry_run": dry_run is True}


def _maintenance_prune_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """One item per category of the pass, from the command's own dry run: exactly what it would delete.

    The pass reads the data directory as well as the database — the reports, the logs, the backups and the
    quarantine — so the preview takes the home the caller knows and falls back to the database's own location.
    """
    from agi_maestro import maintenance, paths

    try:
        config = paths.load_config()
    except paths.ConfigError as exc:
        raise DecisionError(str(exc)) from exc
    try:
        document = maintenance.prune(
            Path(db_path), Path(home) if home is not None else _home_of(db_path), config=config, dry_run=True
        )
    except ValueError as exc:
        raise DecisionError(str(exc)) from exc
    after = "listed only" if canonical["dry_run"] else "deleted"
    items: list[dict[str, Any]] = []
    for name, block in document["categories"].items():
        items.append(
            {
                "kind": "category",
                "id": str(name),
                "label": str(name),
                "detail": (
                    f"{int(block['count'])} item(s), {int(block['bytes'])} byte(s)"
                    + (f" · skipped: {block['skipped']}" if block.get("skipped") else "")
                ),
                "before": "kept",
                "after": after,
            }
        )
    items.append(
        {
            "kind": "total",
            "id": "total",
            "label": "the whole pass",
            "detail": f"{int(document['count'])} item(s), {int(document['bytes'])} byte(s)",
            "before": "kept",
            "after": after,
        }
    )
    warnings: list[str] = []
    if canonical["dry_run"]:
        warnings.append("dry_run lists what the limits allow and deletes nothing.")
    else:
        warnings.append(
            "This deletes what the [retention] limits allow: reports, logs, records, backups and quarantine older "
            "than their limits. A dry run lists the same items and deletes nothing."
        )
    title = (
        "List what the retention limits allow"
        if canonical["dry_run"]
        else f"Apply the retention limits: {int(document['count'])} item(s)"
    )
    return title, items, warnings, CLASS_ROUTINE


def _maintenance_prune_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro maintenance prune`` runs, and the document it prints."""
    from agi_maestro import maintenance, paths

    try:
        config = paths.load_config()
    except paths.ConfigError as exc:
        raise DecisionError(str(exc)) from exc
    try:
        return maintenance.prune(
            Path(db_path),
            Path(app_home) if app_home is not None else _home_of(db_path),
            config=config,
            dry_run=bool(canonical["dry_run"]),
        )
    except ValueError as exc:
        raise DecisionError(str(exc)) from exc


# --- notify.test -----------------------------------------------------------------------------------------------------

def _notify_test_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``notify.test`` payload: the command takes no argument (it tests every enabled channel)."""
    _only_keys(FAMILY_NOTIFY_TEST, payload, ())
    return {}


def _notify_test_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The channels ``[notifications]`` enables, the webhook named by its scheme and host only (ADR 0019 §2.4)."""
    from agi_maestro import notifications

    settings = notifications.settings_from_config()
    channels = [name for name in notifications.CHANNELS if settings.channel_enabled(name)]
    if not channels:
        raise DecisionError(
            "No notification channel is enabled; turn on desktop or webhook notifications in "
            "Settings > Notifications."
        )
    items: list[dict[str, Any]] = []
    for name in channels:
        if name == notifications.CHANNEL_WEBHOOK:
            stored = notifications.read_webhook()
            origin = notifications.webhook_origin(str((stored or {}).get("url") or ""))
            detail = (
                f"one test to {origin} (the address's scheme and host only; its path and query are never shown)"
                if origin
                else "the webhook channel is on but no address is set, so the test reports that"
            )
        else:
            detail = "one desktop notification"
        items.append(
            {
                "kind": "channel",
                "id": name,
                "label": name,
                "detail": detail,
                "before": "no test sent",
                "after": "one test sent",
            }
        )
    return f"Send one test notification through {len(items)} channel(s)", items, [], CLASS_ROUTINE


def _notify_test_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro notify test`` runs, and the document it prints."""
    from agi_maestro import notifications

    try:
        return notifications.send_test_document()
    except ValueError as exc:
        raise DecisionError(str(exc)) from exc


# --- gui.logout_all --------------------------------------------------------------------------------------------------

def _gui_logout_all_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``gui.logout_all`` payload: the command takes no argument."""
    _only_keys(FAMILY_GUI_LOGOUT_ALL, payload, ())
    return {}


def _gui_logout_all_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """Every session ends at its next request, and this browser gets a fresh cookie, as a password change gives it."""
    items: list[dict[str, Any]] = [
        {
            "kind": "sessions",
            "id": "gui",
            "label": "every GUI session",
            "detail": (
                "the epoch is one higher, so every session ends at its next request; this browser is signed in "
                "again with a fresh cookie"
            ),
            "before": "signed in",
            "after": "signed out everywhere, this browser signed in again",
        }
    ]
    return "Sign out of every GUI session", items, [], CLASS_ROUTINE


def _gui_logout_all_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path ``agimaestro gui --logout-all`` runs, and the document it prints."""
    from agi_maestro import gui_auth

    if app_home is None:
        raise DecisionError("Signing out everywhere needs the data directory.")
    return gui_auth.logout_all(Path(app_home))


# --- config.set_table, schedule.*, project.*, apply_policy.* and advisor.set (ADR 0019 §2.3) -------------------------
#
# Every family here is `critical`: it changes durable configuration. Each runs the terminal command's own code path —
# `config_edit.set_table` with the program's own loader, `schedules.set_cron`/`set_enabled`, `cli.register_project`,
# `cli.disable_project`, `apply_policy.set_policy`/`remove_policy` and `advisor_settings.write_advisor_table` — and
# each preview shows the value before and after, so the confirmation is the command's own effect.

# The flags `agimaestro apply-policy set` takes, and the type each one has. The command's own parser makes the pairs
# mutually exclusive; the GUI refuses the same pairs instead of letting one silently win.
APPLY_POLICY_BOOL_FLAGS: tuple[str, ...] = (
    "enable",
    "disable",
    "allow_single_model",
    "require_cross_model",
    "require_family_independence",
    "allow_line_independence",
    "no_expiry",
)
APPLY_POLICY_INT_FLAGS: tuple[str, ...] = (
    "max_findings",
    "max_changed_files",
    "max_per_day",
    "expires_in_days",
)
APPLY_POLICY_LIST_FLAGS: tuple[str, ...] = (
    "severities",
    "categories_allow",
    "categories_deny",
    "checks_allow",
    "checks_deny",
    "evidence_classes",
    "paths_allow",
    "paths_deny",
)
APPLY_POLICY_FLAGS: tuple[str, ...] = APPLY_POLICY_BOOL_FLAGS + APPLY_POLICY_INT_FLAGS + APPLY_POLICY_LIST_FLAGS
# The pairs the command's parser makes mutually exclusive, so a payload that names both is refused here.
APPLY_POLICY_EXCLUSIVE: tuple[tuple[str, str], ...] = (
    ("enable", "disable"),
    ("allow_single_model", "require_cross_model"),
    ("require_family_independence", "allow_line_independence"),
    ("expires_in_days", "no_expiry"),
)


def _config_group(table: Any) -> Any:
    """One ``list`` or ``map`` group of the settings document, or a ``DecisionError`` naming the bound."""
    from agi_maestro import gui_settings

    try:
        group = gui_settings.group_for(table)
    except gui_settings.SettingsError as exc:
        raise DecisionError(str(exc)) from exc
    if group.kind == gui_settings.GROUP_KIND_KEYS:
        raise DecisionError(
            f"[{group.table}] is a table of single settings: change one with config.set, not the whole table."
        )
    return group


def _loaded_config(home: Path | None = None) -> dict[str, Any]:
    """The program's own ``config.toml`` with ``home``'s learned values under it, or a ``DecisionError``.

    ``home`` is the data directory the caller means; without it the installation's own is read.
    """
    from agi_maestro import paths

    try:
        return paths.load_config(home=home)
    except paths.ConfigError as exc:
        raise DecisionError(str(exc)) from exc


def _config_table_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``config.set_table`` payload: one list or map table and the value it accepts.

    The value is the table as ``GET /api/v1/settings`` shows it — a list of items for ``[[rubrics]]``, a mapping of
    entry name to entry for ``[profiles.<name>]`` — and the program's own loader for the table is what decides whether
    it can be read (:func:`agi_maestro.gui_settings.validate_table`), so a table the program would refuse is refused
    at the preview.
    """
    from agi_maestro import gui_settings

    _only_keys(FAMILY_CONFIG_SET_TABLE, payload, ("table", "value"))
    group = _config_group(payload.get("table"))
    if "value" not in payload:
        raise DecisionError("value is required.")
    try:
        value = gui_settings.validate_table(group, payload.get("value"), _loaded_config())
    except gui_settings.SettingsError as exc:
        raise DecisionError(str(exc)) from exc
    return {"table": group.table, "value": value}


def _config_table_entries(group: Any, config: Mapping[str, Any]) -> dict[str, Any]:
    """One table's entries as the confirmation shows them: by name for a map, by index for a list."""
    from agi_maestro import gui_settings

    if group.kind == gui_settings.GROUP_KIND_LIST:
        return {str(index): item for index, item in enumerate(gui_settings.group_items(group, config))}
    return gui_settings.group_entries(group, config)


def _entry_text(value: Any) -> str:
    """One entry as the confirmation shows it: its canonical JSON, or ``(none)`` when it is not there."""
    if value is None:
        return "(none)"
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _config_table_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """One item per entry: the entry the file holds now and the entry the commit writes."""
    from agi_maestro import gui_settings

    group = _config_group(canonical["table"])
    before = _config_table_entries(group, _loaded_config())
    if group.kind == gui_settings.GROUP_KIND_LIST:
        after = {str(index): item for index, item in enumerate(canonical["value"])}
    else:
        after = dict(canonical["value"])
    items: list[dict[str, Any]] = []
    for name in sorted(set(before) | set(after)):
        items.append(
            {
                "kind": "entry",
                "id": f"{group.table}.{name}",
                "label": f"{group.table}.{name}",
                "detail": group.label,
                "before": _entry_text(before.get(name)),
                "after": _entry_text(after.get(name)),
            }
        )
    noun = "item" if group.kind == gui_settings.GROUP_KIND_LIST else "entry"
    title = f"Replace [{group.table}] with {len(after)} {noun}(s)"
    return title, items, [], CLASS_CRITICAL


def _config_table_document(group: Any) -> dict[str, Any]:
    """One table as ``GET /api/v1/settings`` shows it now, or a ``DecisionError`` when the file cannot be read."""
    from agi_maestro import gui_settings

    try:
        document = gui_settings.settings_document(_loaded_config())
    except gui_settings.SettingsError as exc:
        raise DecisionError(str(exc)) from exc
    for one in document["groups"]:
        if one["table"] == group.table:
            return one
    raise DecisionError(f"[{group.table}] is not in the settings document.")


def _config_set_table_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Replace one whole table of config.toml, and answer the table as the program now reads it."""
    from agi_maestro import config_edit, gui_settings

    group = _config_group(canonical["table"])
    try:
        config_edit.set_table(
            group.table,
            canonical["value"],
            validate=gui_settings.table_loader(group.table),
            entry_path=group.entry_path,
        )
    except config_edit.ConfigEditError as exc:
        raise DecisionError(str(exc)) from exc
    return {**_config_table_document(group), "decided_by": actor}


# --- schedule.set, schedule.enable and schedule.disable ---------------------------------------------------------------

def _schedule_row(db_path: Path, schedule_id: str) -> dict[str, Any]:
    """One schedule row, or a ``DecisionError`` naming the one that is not there (as `_require_schedule` does)."""
    from agi_maestro.engine import schedules

    row = schedules.get_schedule(Path(db_path), schedule_id)
    if row is None:
        raise DecisionError(f"Unknown schedule '{schedule_id}'.")
    return row


def _schedule_payload(
    family: str, payload: Mapping[str, Any], db_path: Path, *, needs_cron: bool
) -> dict[str, Any]:
    """The canonical payload of one schedule family: the schedule, and its new cron when the family sets one."""
    from agi_maestro.engine import cron as cron_module

    _only_keys(family, payload, ("schedule_id", "cron") if needs_cron else ("schedule_id",))
    schedule_id = str(payload.get("schedule_id") or "").strip()
    if not SAFE_ID_PATTERN.match(schedule_id):
        raise DecisionError("schedule_id must be a schedule identifier of 1-128 characters.")
    _schedule_row(Path(db_path), schedule_id)
    canonical: dict[str, Any] = {"schedule_id": schedule_id}
    if not needs_cron:
        return canonical
    cron_text = str(payload.get("cron") or "").strip()
    if not cron_text:
        raise DecisionError("cron is required.")
    try:
        cron_module.validate(cron_text)
    except cron_module.CronError as exc:
        raise DecisionError(str(exc)) from exc
    canonical["cron"] = cron_text
    return canonical


def _schedule_set_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``schedule.set`` payload: one schedule, the cron it takes, and whether it is switched on too.

    ``enable`` is the GUI's: a person who picks "every week" for a schedule that is off wants it to run.
    """
    enable = payload.get("enable")
    if enable is not None and not isinstance(enable, bool):
        raise DecisionError("enable must be true or false.")
    rest = {name: value for name, value in payload.items() if name != "enable"}
    canonical = _schedule_payload(FAMILY_SCHEDULE_SET, rest, db_path, needs_cron=True)
    return {**canonical, "enable": True} if enable else canonical


def _schedule_enable_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``schedule.enable`` payload: one schedule, and nothing else."""
    return _schedule_payload(FAMILY_SCHEDULE_ENABLE, payload, db_path, needs_cron=False)


def _schedule_disable_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``schedule.disable`` payload: one schedule, and nothing else."""
    return _schedule_payload(FAMILY_SCHEDULE_DISABLE, payload, db_path, needs_cron=False)


def _schedule_detail(row: Mapping[str, Any]) -> str:
    """One schedule's kind and owner, as the confirmation names them."""
    from agi_maestro.engine import schedules

    document = schedules.schedule_document(row)
    return f"{document['kind']} · {document['project_key'] or 'global'}"


def _schedule_set_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The schedule's cron now and the cron the commit writes, with both English descriptions."""
    from agi_maestro.engine import cron as cron_module
    from agi_maestro.engine import schedules

    row = _schedule_row(Path(db_path), canonical["schedule_id"])
    document = schedules.schedule_document(row)
    items = [
        {
            "kind": "schedule",
            "id": canonical["schedule_id"],
            "label": canonical["schedule_id"],
            "detail": f"{_schedule_detail(row)} · {document['description']} → {cron_module.describe(canonical['cron'])}",
            "before": document["cron"],
            "after": canonical["cron"],
        }
    ]
    if canonical.get("enable") and not document["enabled"]:
        items.append({
            "kind": "schedule_switch",
            "id": canonical["schedule_id"],
            "label": canonical["schedule_id"],
            "detail": "the schedule is switched on",
            "before": _switch_text(False),
            "after": _switch_text(True),
        })
    title = f"Set {canonical['schedule_id']} to {canonical['cron']}"
    return title, items, [], CLASS_CRITICAL


def _schedule_switch_preview(
    db_path: Path, canonical: Mapping[str, Any], *, enabled: bool
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The schedule's switch now and the switch the commit writes, with the next run it will have."""
    from agi_maestro.engine import schedules

    row = _schedule_row(Path(db_path), canonical["schedule_id"])
    document = schedules.schedule_document(row)
    items = [
        {
            "kind": "schedule",
            "id": canonical["schedule_id"],
            "label": canonical["schedule_id"],
            "detail": f"{_schedule_detail(row)} · next run {document['next_run_at'] or '-'}",
            "before": _switch_text(document["enabled"]),
            "after": _switch_text(enabled),
        }
    ]
    verb = "Enable" if enabled else "Disable"
    title = f"{verb} {canonical['schedule_id']}"
    return title, items, [], CLASS_CRITICAL


def _schedule_enable_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """``schedule.enable``: the switch before and after."""
    return _schedule_switch_preview(db_path, canonical, enabled=True)


def _schedule_disable_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """``schedule.disable``: the switch before and after."""
    return _schedule_switch_preview(db_path, canonical, enabled=False)


def _schedule_set_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path `agimaestro schedule set` runs, and the document it prints."""
    from agi_maestro.engine import cron as cron_module
    from agi_maestro.engine import schedules

    try:
        row = schedules.set_cron(Path(db_path), canonical["schedule_id"], canonical["cron"])
        if canonical.get("enable"):
            row = schedules.set_enabled(Path(db_path), canonical["schedule_id"], True)
    except KeyError as exc:
        raise DecisionError(f"Unknown schedule '{canonical['schedule_id']}'.") from exc
    except cron_module.CronError as exc:
        raise DecisionError(str(exc)) from exc
    return {**schedules.schedule_document(row), "decided_by": actor}


def _schedule_switch_commit(
    db_path: Path, canonical: Mapping[str, Any], *, actor: str, enabled: bool
) -> dict[str, Any]:
    """Exactly the code path `agimaestro schedule enable|disable` runs, and the document it prints."""
    from agi_maestro.engine import schedules

    try:
        row = schedules.set_enabled(Path(db_path), canonical["schedule_id"], enabled)
    except KeyError as exc:
        raise DecisionError(f"Unknown schedule '{canonical['schedule_id']}'.") from exc
    return {**schedules.schedule_document(row), "decided_by": actor}


def _schedule_enable_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``schedule.enable``: the schedule is enabled, and its next run moves forward when it was in the past."""
    return _schedule_switch_commit(db_path, canonical, actor=actor, enabled=True)


def _schedule_disable_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``schedule.disable``: the schedule is disabled, and the sync never re-enables it."""
    return _schedule_switch_commit(db_path, canonical, actor=actor, enabled=False)


# --- project.register and project.remove -----------------------------------------------------------------------------

def _registered_project_row(db_path: Path, project_key: str) -> dict[str, Any]:
    """One project row, or a ``DecisionError`` naming the project that is not registered.

    The message is the terminal's own for these families: `project remove` and `apply-policy set` say
    ``Unknown project '<key>'.``. The repository families (`rubrics.revoke`, `suppressions.revoke`) read the row with
    :func:`_project_row`, whose message is the one ``rubrics.revoke`` and ``repo_suppressions.revoke`` give.
    """
    with connect(Path(db_path)) as conn:
        row = conn.execute(
            "SELECT project_key, display_name, repo_path, enabled FROM projects WHERE project_key=?",
            (str(project_key),),
        ).fetchone()
    if row is None:
        raise DecisionError(f"Unknown project '{project_key}'.")
    return dict(row)


def _project_register_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``project.register`` payload: the key, the path, the name and the schedule `register` takes.

    Every check `agimaestro register` runs is run here, through ``cli.register_preview`` — the same function
    ``register_project`` itself calls — so a path that is not inside a Git repository, a key with no letters and a cron
    that can never fire are all refused before the password is asked.

    ``key`` is optional: without it the folder's own name is used, made unique against the registered projects,
    and a key that belongs to another repository is refused with the sentence the terminal gives. The canonical payload
    keeps the resolved key, so the commit writes the project the confirmation named.
    """
    from agi_maestro import cli

    _only_keys(FAMILY_PROJECT_REGISTER, payload, ("key", "path", "name", "cron", "schedule_enabled"))
    key = str(payload.get("key") or "").strip()
    path = str(payload.get("path") or "").strip()
    if not path:
        raise DecisionError("path is required.")
    name = payload.get("name")
    if name is not None and not isinstance(name, str):
        raise DecisionError("name must be text.")
    cron = str(payload.get("cron") or "").strip() or None
    # Left out, a new project's schedule is on and a registered one's keeps its switch.
    schedule_enabled = payload.get("schedule_enabled")
    if schedule_enabled is not None and not isinstance(schedule_enabled, bool):
        raise DecisionError("schedule_enabled must be true or false.")
    try:
        document = cli.register_preview(
            key=key or None,
            path=path,
            name=name,
            cron=cron,
            schedule_enabled=schedule_enabled,
            db_path=Path(db_path),
        )
    except (ValueError, RuntimeError) as exc:
        raise DecisionError(str(exc)) from exc
    return {
        "key": document["project_key"],
        "path": document["repo_path"],
        "name": document["display_name"],
        "cron": document["schedule_cron"],
        "schedule_enabled": schedule_enabled,
    }


def _project_register_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The project the commit registers, its repository root and its audit schedule, in words and as a line."""
    from agi_maestro.engine import cron as cron_module
    from agi_maestro.engine import schedules

    with connect(Path(db_path)) as conn:
        existing = conn.execute(
            "SELECT project_key, display_name, repo_path, enabled FROM projects WHERE project_key=?",
            (canonical["key"],),
        ).fetchone()
    schedule_id = schedules.audit_schedule_id(canonical["key"])
    try:
        words = cron_module.describe(canonical["cron"])
    except cron_module.CronError:
        words = "invalid cron expression"
    switch = canonical.get("schedule_enabled")
    if switch is None:
        try:
            stored = schedules.get_schedule(Path(db_path), schedule_id)
        except sqlite3.Error:  # a database from before the schedules, as in `cli.register_preview`
            stored = None
        switch = stored is None or bool(int(stored.get("enabled") or 0))
    switched_off = not switch
    detail = f"{words} (`{canonical['cron']}`)" + (", switched off" if switched_off else "")
    items = [
        {
            "kind": "project",
            "id": canonical["key"],
            "label": canonical["key"],
            "detail": f"{canonical['name']} · {canonical['path']}",
            "before": "(not registered)" if existing is None else f"{existing['display_name']} · {existing['repo_path']}",
            "after": f"{canonical['name']} · {canonical['path']}",
        },
        {
            "kind": "schedule",
            "id": schedule_id,
            "label": schedule_id,
            "detail": detail,
            "cron": canonical["cron"],
            "description": words,
            "before": "(none)" if existing is None else "kept",
            "after": "off" if switched_off else canonical["cron"],
        },
    ]
    warnings = []
    if existing is not None and not int(existing["enabled"] or 0):
        warnings.append(
            f"Project '{canonical['key']}' is registered but disabled; registering it again enables it."
        )
    title = f"Register project {canonical['key']}"
    return title, items, warnings, CLASS_CRITICAL


def _project_register_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path `agimaestro register` runs, with the GUI's ``decided_by``."""
    from agi_maestro import cli

    try:
        document = cli.register_project(
            key=canonical["key"],
            path=canonical["path"],
            name=canonical["name"],
            cron=canonical["cron"],
            schedule_enabled=canonical.get("schedule_enabled"),
            db_path=Path(db_path),
            jsonl_path=jsonl_path,
        )
    except (ValueError, RuntimeError) as exc:
        raise DecisionError(str(exc)) from exc
    return {**document, "decided_by": actor}


def _project_remove_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``project.remove`` payload: one registered project.

    The terminal has no command that removes a project, so this family is the terminal's way to disable one: the row
    keeps its runs, its findings and its reports, and the Engine refuses to run its audit while it is disabled.
    """
    _only_keys(FAMILY_PROJECT_REMOVE, payload, ("project_key",))
    project_key = str(payload.get("project_key") or "").strip()
    if not SAFE_ID_PATTERN.match(project_key) or len(project_key) > MAX_PROJECT_KEY_CHARS:
        raise DecisionError(
            f"project_key must be a project identifier of 1-{MAX_PROJECT_KEY_CHARS} characters."
        )
    _registered_project_row(Path(db_path), project_key)
    return {"project_key": project_key}


def _project_remove_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The project, its repository and the switch the commit turns off, with what stays."""
    from agi_maestro.engine import schedules

    row = _registered_project_row(Path(db_path), canonical["project_key"])
    items = [
        {
            "kind": "project",
            "id": canonical["project_key"],
            "label": canonical["project_key"],
            "detail": f"{row['display_name']} · {row['repo_path']}",
            "before": _switch_text(row["enabled"]),
            "after": _switch_text(False),
        },
        {
            "kind": "schedule",
            "id": schedules.audit_schedule_id(canonical["project_key"]),
            "label": schedules.audit_schedule_id(canonical["project_key"]),
            "detail": "the project's audit schedule stops running",
            "before": "runs while the project is enabled",
            "after": "never runs",
        },
    ]
    warnings = [
        "The project's runs, findings and reports stay; registering the key again enables it."
    ]
    title = f"Disable project {canonical['project_key']}"
    return title, items, warnings, CLASS_CRITICAL


def _project_remove_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Disable the project through ``cli.disable_project``, the one path that writes the switch."""
    from agi_maestro import cli

    try:
        document = cli.disable_project(
            canonical["project_key"], db_path=Path(db_path), jsonl_path=jsonl_path
        )
    except (ValueError, RuntimeError) as exc:
        raise DecisionError(str(exc)) from exc
    return {**document, "decided_by": actor}


# --- apply_policy.set and apply_policy.remove ------------------------------------------------------------------------

def _policy_key(payload: Mapping[str, Any], db_path: Path) -> str:
    """The policy key a payload names: ``*`` for the default of all projects, else a registered project."""
    from agi_maestro import apply_policy as ap

    key = str(payload.get("project_key") or ap.GLOBAL_KEY).strip()
    if not key:
        raise DecisionError("project_key must be a project key, or '*' for the default of all projects.")
    if key != ap.GLOBAL_KEY:
        _registered_project_row(Path(db_path), key)
    return key


def _apply_policy_changes(payload: Mapping[str, Any]) -> dict[str, Any]:
    """The flags `apply-policy set` takes, checked against the types the command's parser gives them."""
    changes: dict[str, Any] = {}
    for flag in APPLY_POLICY_BOOL_FLAGS:
        value = payload.get(flag)
        if value is None:
            continue
        if not isinstance(value, bool):
            raise DecisionError(f"{flag} must be true or false, not {value!r}.")
        changes[flag] = value
    for flag in APPLY_POLICY_INT_FLAGS:
        value = payload.get(flag)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int):
            raise DecisionError(f"{flag} must be a whole number, not {value!r}.")
        changes[flag] = int(value)
    for flag in APPLY_POLICY_LIST_FLAGS:
        value = payload.get(flag)
        if value is None:
            continue
        if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
            raise DecisionError(f"{flag} must be a list of strings, not {value!r}.")
        changes[flag] = [str(item).strip() for item in value if str(item).strip()]
    for first, second in APPLY_POLICY_EXCLUSIVE:
        if changes.get(first) and changes.get(second):
            raise DecisionError(f"{first} and {second} cannot be combined; name one of them.")
    if not changes:
        raise DecisionError(f"changes must name at least one of {', '.join(APPLY_POLICY_FLAGS)}.")
    return changes


def _apply_policy_set_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``apply_policy.set`` payload: the policy key and the flags the command applies, flat.

    The payload is the fields `agimaestro apply-policy set` takes, and the canonical payload keeps that shape: the
    commit re-validates it, and the preview token pins exactly the flags the owner confirmed. The policy the commit
    writes is ``apply_policy.merge_changes``'s answer — the function ``agimaestro apply-policy set`` itself runs — so
    a value the command would refuse is refused at the preview.
    """
    from agi_maestro import apply_policy as ap

    _only_keys(FAMILY_APPLY_POLICY_SET, payload, ("project_key", *APPLY_POLICY_FLAGS))
    key = _policy_key(payload, db_path)
    changes = _apply_policy_changes(payload)
    with connect(Path(db_path)) as conn:
        base = ap.stored_policy(conn, key) or ap.get_policy(conn, key)[0]
    try:
        ap.merge_changes(base, changes)
    except ValueError as exc:
        raise DecisionError(f"Invalid policy: {exc}") from exc
    return {"project_key": key, **changes}


def _apply_policy_change(db_path: Path, canonical: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """The policy now and the policy the commit writes: ``merge_changes``'s answer for the canonical payload's flags."""
    from agi_maestro import apply_policy as ap

    key = str(canonical["project_key"])
    changes = {flag: canonical[flag] for flag in APPLY_POLICY_FLAGS if flag in canonical}
    with connect(Path(db_path)) as conn:
        base = ap.stored_policy(conn, key) or ap.get_policy(conn, key)[0]
    try:
        return base, ap.merge_changes(base, changes)
    except ValueError as exc:
        raise DecisionError(f"Invalid policy: {exc}") from exc


def _apply_policy_set_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """One item per changed field: the policy's value now and the value the commit writes."""
    key = str(canonical["project_key"])
    base, after = _apply_policy_change(db_path, canonical)
    items: list[dict[str, Any]] = []
    for field in sorted(set(base) | set(after)):
        if base.get(field) == after.get(field):
            continue
        before_value, after_value = base.get(field), after.get(field)
        if field == "expires_at" and canonical.get("expires_in_days") is not None:
            # `merge_changes` computes the moment from the clock, so the confirmation names the interval the owner
            # chose; the commit writes the same interval from its own moment, and the token stays stable.
            after_value = f"in {canonical['expires_in_days']} days"
        items.append(_setting_item(field, key, before_value, after_value))
    title = f"Change the APPLY policy of {key}"
    warnings = [] if items else ["The policy already holds these values; nothing changes."]
    return title, items, warnings, CLASS_CRITICAL


def _apply_policy_set_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path `agimaestro apply-policy set` runs: the policy and its event."""
    from agi_maestro import apply_policy as ap
    from agi_maestro.db import record_event

    key = canonical["project_key"]
    _, policy = _apply_policy_change(db_path, canonical)
    with connect(Path(db_path)) as conn:
        saved = ap.set_policy(conn, key, policy, updated_by=actor)
        record_event(
            conn,
            "APPLY_POLICY_SET",
            project_key=None if key == ap.GLOBAL_KEY else key,
            level="WARNING",
            details={"policy_key": key, "by": actor, "policy": saved},
            jsonl_path=jsonl_path,
        )
        conn.commit()
    return {"policy_key": key, "saved": saved, "decided_by": actor}


def _apply_policy_remove_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``apply_policy.remove`` payload: the policy key, ``*`` when the payload names none."""
    _only_keys(FAMILY_APPLY_POLICY_REMOVE, payload, ("project_key",))
    return {"project_key": _policy_key(payload, db_path)}


def _apply_policy_remove_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The stored policy and the effective one it falls back to, so the confirmation names both."""
    from agi_maestro import apply_policy as ap

    key = canonical["project_key"]
    with connect(Path(db_path)) as conn:
        stored = ap.stored_policy(conn, key)
        effective = ap.get_policy(conn, key)[0]
    items = [
        _setting_item("policy", key, stored, None),
        _setting_item("effective policy", key, effective, ap.DEFAULT_POLICY),
    ]
    warnings = [] if stored is not None else [f"No policy is stored under '{key}'; removing it changes nothing."]
    title = f"Remove the APPLY policy of {key}"
    return title, items, warnings, CLASS_CRITICAL


def _apply_policy_remove_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path `agimaestro apply-policy remove` runs: the row and its event."""
    from agi_maestro import apply_policy as ap
    from agi_maestro.db import record_event

    key = canonical["project_key"]
    with connect(Path(db_path)) as conn:
        removed = ap.remove_policy(conn, key)
        record_event(
            conn,
            "APPLY_POLICY_REMOVED",
            project_key=None if key == ap.GLOBAL_KEY else key,
            level="WARNING",
            details={"policy_key": key, "by": actor, "removed": removed},
            jsonl_path=jsonl_path,
        )
        conn.commit()
    return {"policy_key": key, "removed": removed, "decided_by": actor}


# --- advisor.set -----------------------------------------------------------------------------------------------------

# The model setup reads no CLI, so the GUI's way to a first discovery is the model_sync schedule, which does.
_NO_DISCOVERY_REFUSAL = (
    'the agent CLIs have not been looked up yet: on the Jobs screen press "Run now" on the "Model list update" '
    "schedule (or run `agimaestro agents`), then try again."
)


def _advisor_set_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``advisor.set`` payload: the backend, its model and the weekly report switch.

    The candidate check is the terminal's own (``advisor.advisor_rejection``, the function `advisor set` runs), so a
    backend that is not installed, not logged in or offering no model is refused with the same sentence, before the
    password is asked.
    """
    from agi_maestro import advisor, discovery
    from agi_maestro.advisor_settings import AdvisorConfigError, AdvisorSettings

    _only_keys(FAMILY_ADVISOR_SET, payload, ("backend", "model", "weekly_report"))
    name = str(payload.get("backend") or "").strip().lower()
    if not name:
        raise DecisionError("backend is required.")
    snapshot = discovery.latest_snapshot(Path(db_path))
    if snapshot is None:
        raise DecisionError(f"cannot set the advisor: {_NO_DISCOVERY_REFUSAL}")
    reason = advisor.advisor_rejection(name, snapshot)
    if reason is not None:
        raise DecisionError(f"cannot set the advisor: {reason}")
    table: dict[str, Any] = {"backend": name}
    model = payload.get("model")
    if model is not None:
        if not isinstance(model, str):
            raise DecisionError("model must be text.")
        if model.strip():
            table["model"] = model.strip()
    weekly = payload.get("weekly_report")
    if weekly is not None:
        if not isinstance(weekly, bool):
            raise DecisionError("weekly_report must be true or false.")
        table["weekly_report"] = weekly
    try:
        settings = AdvisorSettings.from_config({"advisor": table})
    except AdvisorConfigError as exc:
        raise DecisionError(str(exc)) from exc
    canonical: dict[str, Any] = {"backend": str(settings.backend)}
    if settings.model is not None:
        canonical["model"] = settings.model
    if settings.weekly_report is not None:
        canonical["weekly_report"] = settings.weekly_report
    return canonical


def _advisor_set_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The advisor now and the advisor the commit writes, one item per field that changes."""
    from agi_maestro.advisor_settings import AdvisorSettings, advisor_settings

    try:
        current = advisor_settings()
    except ValueError:
        current = AdvisorSettings()
    after = AdvisorSettings(
        backend=canonical["backend"],
        model=canonical.get("model"),
        weekly_report=canonical.get("weekly_report"),
    )
    items: list[dict[str, Any]] = []
    for field in ("backend", "model", "weekly_report"):
        before_value = getattr(current, field)
        after_value = getattr(after, field)
        if before_value == after_value:
            continue
        items.append(_setting_item(f"advisor.{field}", "the advisor", before_value, after_value))
    title = f"Set the advisor to {canonical['backend']}"
    if canonical.get("model"):
        title += f" ({canonical['model']})"
    return title, items, [], CLASS_CRITICAL


def _advisor_set_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Exactly the code path `agimaestro advisor set` runs: ``write_advisor_table`` and its read-back check."""
    from agi_maestro.advisor_settings import AdvisorSettings, advisor_settings, write_advisor_table

    settings = AdvisorSettings(
        backend=canonical["backend"],
        model=canonical.get("model"),
        weekly_report=canonical.get("weekly_report"),
    )
    try:
        write_advisor_table(settings)
    except (ValueError, RuntimeError) as exc:
        raise DecisionError(str(exc)) from exc
    # The table as the file now reads it: `write_advisor_table` keeps a `weekly_report` the caller did not name.
    try:
        written = advisor_settings().to_table()
    except ValueError:
        written = settings.to_table()
    return {"advisor": written, "decided_by": actor}


# --- the quota-spending model operations and the Engine's control (ADR 0019 §2, part 5) ------------------------------
#
# Every family here is `critical`: it spends model quota beyond one audit's bounded budget, starts an approved
# execution, or stops the program. Each runs the terminal command's own function — `model_ops`'s for the `models`
# commands, `remediation_replan`'s for `replan-remediations`, `executor.start_approved_execution` for
# `execute-approved --background`, and `engine.runner`'s for the Engine — and each preview lists exactly what it will
# spend before the password is asked. A command that runs in the foreground in the terminal runs here as an Engine job
# (`model_task`, `remediation_replan`, `model_measure` or `execution`), never inside the request that asked for it.

MAX_MODEL_REFS = 32
MAX_MODEL_LINES = 32


def _model_refs(value: Any, *, field: str = "models") -> list[str]:
    """A payload's model refs: identifiers, de-duplicated, in the order given."""
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise DecisionError(f"{field} must be a list of model references.")
    if len(value) > MAX_MODEL_REFS:
        raise DecisionError(f"{field} is limited to {MAX_MODEL_REFS} items.")
    refs: list[str] = []
    for index, item in enumerate(value):
        ref = str(item or "").strip()
        if not SAFE_ID_PATTERN.match(ref):
            raise DecisionError(f"{field}[{index}] must be a model reference such as 'vibe:glm-5-3'.")
        if ref not in refs:
            refs.append(ref)
    return refs


def _model_lines(value: Any) -> list[str]:
    """A payload's model lines: identifiers, de-duplicated, in the order given."""
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise DecisionError("lines must be a list of model lines.")
    if len(value) > MAX_MODEL_LINES:
        raise DecisionError(f"lines is limited to {MAX_MODEL_LINES} items.")
    lines: list[str] = []
    for index, item in enumerate(value):
        line = str(item or "").strip()
        if not SAFE_ID_PATTERN.match(line):
            raise DecisionError(f"lines[{index}] must be a model line such as 'gemini-4-hydrogen'.")
        if line not in lines:
            lines.append(line)
    return lines


def _spend_item(kind: str, item_id: str, label: str, detail: str, before: str, after: str) -> dict[str, Any]:
    """One thing a spending operation will do, as the confirmation shows it."""
    return {"kind": kind, "id": item_id, "label": label, "detail": detail, "before": before, "after": after}


_MIB = 1024 * 1024


def _download_item(
    item: dict[str, Any], *, download: bool, source: str = "", size_bytes: int | None = None, digest: str = ""
) -> dict[str, Any]:
    """An off-machine item with what the confirmation must name as fields, not only as text (ADR 0019 §2.1).

    ``download`` says whether this item is fetched over the network; ``source``, ``size_bytes`` (None when the size
    is not published) and ``digest`` (the pin the download is verified against) are what the dialog lists for it.
    """
    return {
        **item,
        "download": bool(download),
        "source": source,
        "size_bytes": None if size_bytes is None else int(size_bytes),
        "digest": digest,
    }


def _budget_item(kind: str, pools: Sequence[str] = ()) -> dict[str, Any]:
    """The budget scope a spending operation counts under: the kind, one scope per job, and its limits.

    ``pools`` are the pools the plan names. A limit written for a pool (``[budget.model_measure.<pool>]``) is the one
    that pool's calls are held to, and ``"*"`` is only the fallback, so the confirmation shows the bound the job is
    actually held to instead of a wildcard the job would never reach.
    """
    from agi_maestro import budget

    try:
        settings = budget.settings_from_config()
        names = [str(pool).strip() for pool in pools if str(pool).strip()] or [budget.WILDCARD]
        text = "; ".join(
            f"{name}: {settings.limit_for(kind, name).text()}" for name in dict.fromkeys(names)
        )
    except Exception:  # noqa: BLE001 - an unreadable configuration never hides the scope
        text = "the limits could not be read"
    return _spend_item(
        "budget",
        kind,
        f"budget scope: {kind}",
        f"every call counts under the {kind} kind, each job under its own scope; limits: {text}",
        "nothing spent yet",
        "counted under this scope",
    )


def _estimate_warning(estimate: Mapping[str, Any]) -> str:
    """The command's own pre-spend estimate as one sentence."""
    minutes = float(estimate.get("expected_minutes") or 0.0)
    lanes = int(estimate.get("lanes") or 1)
    return f"About {minutes:.0f} minute(s) across {lanes} lane(s), the command's own estimate."


def _enqueue_model_task(
    db_path: Path, app_home: Path | None, operation: str, params: Mapping[str, Any], *, ensure: Any = None
) -> dict[str, Any]:
    """Enqueue one ``model_task`` job: the operation the GUI's family asked for, run by the Engine (ADR 0019 §2)."""
    from agi_maestro import paths, redaction
    from agi_maestro.engine import jobs, runner
    from agi_maestro.engine.model_task import MODEL_TASK_KIND

    if app_home is None:
        raise DecisionError("A model operation needs the data directory.")
    db = Path(db_path)
    home = Path(app_home)
    job = jobs.enqueue(
        db,
        MODEL_TASK_KIND,
        payload={"operation": str(operation), "params": dict(params), "trigger": "gui"},
        dedupe_key=f"model_task:{operation}",
    )
    job_id = str(job["job_id"])
    if job.get("deduplicated"):
        # The queue answers the active job of this operation whatever it was asked to do: an identical request is that
        # job, but a different one would be dropped while the answer echoed the new parameters.
        queued = json.loads(str(job.get("payload_json") or "{}")).get("params") or {}
        if dict(queued) != dict(params):
            raise DecisionError(
                f"A different {operation} run is already queued as {job_id}; retry after it finishes."
            )
    log_path = paths.engine_logs_dir(home) / f"job-{job_id}.log"
    document: dict[str, Any] = {
        "status": "STARTED",
        "operation": str(operation),
        "job_id": job_id,
        "deduplicated": bool(job.get("deduplicated")),
        "log_path": str(log_path),
    }
    try:
        (ensure or runner.ensure_engine)(home, db_path=db)
    except Exception as exc:  # noqa: BLE001 - the job is queued; the next call starts the Engine
        document["hint"] = (
            f"The job is queued, but the Engine did not start ({redaction.sanitize_exception(exc)}). "
            "It runs as soon as the Engine is running: agimaestro engine start."
        )
    return document


# --- models.sync -----------------------------------------------------------------------------------------------------

def _models_sync_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``models.sync`` payload: the two steps the command's flags turn on."""
    _only_keys(FAMILY_MODELS_SYNC, payload, ("probe", "measure"))
    for name in ("probe", "measure"):
        value = payload.get(name)
        if value is not None and not isinstance(value, bool):
            raise DecisionError(f"{name} must be true or false.")
    return {"probe": payload.get("probe") is True, "measure": payload.get("measure") is True}


def _models_sync_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """What ``models sync`` will call: ``agy models``, and with probe/measure the models and calls of those steps."""
    from agi_maestro import model_ops
    from agi_maestro.model_catalog import CatalogError

    try:
        plan = model_ops.sync_plan(
            Path(db_path), probe=bool(canonical["probe"]), measure=bool(canonical["measure"])
        )
    except (CatalogError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc
    items = [
        _spend_item(
            "call",
            "agy models",
            "`agy models`",
            _catalogue_call_detail(plan["catalog"], note="it reads the catalogue and spends no model quota"),
            "the stored catalogue",
            "a new snapshot when the list changed",
        )
    ]
    warnings: list[str] = []
    probes = plan.get("probes")
    if probes is not None:
        for ref in probes["models"]:
            items.append(
                _spend_item(
                    "model",
                    ref,
                    ref,
                    f"one probe call on the fixture suite {probes['suite_version']} ({probes['fixtures']} files)",
                    "not probed",
                    "one call",
                )
            )
        if not probes["models"]:
            warnings.append("No model is left to probe: every eligible model already has a probe result.")
    measure = plan.get("measure")
    if measure is not None:
        for entry in measure["models"]:
            items.append(
                _spend_item(
                    "model",
                    entry["model"],
                    entry["model"],
                    f"{entry['calls']} gate call(s) ({', '.join(entry['suites'])}) from the {entry['pool']} pool",
                    "not measured",
                    f"{entry['calls']} call(s)",
                )
            )
        if not measure["models"]:
            warnings.append("Nothing to measure in this run: no model has a PASSED probe on the current suite.")
        items.append(_budget_item("model_measure", [entry["pool"] for entry in measure["models"]]))
    if canonical["probe"] or canonical["measure"]:
        warnings.append(
            _estimate_warning(
                model_ops.estimate(
                    Path(db_path),
                    probe_max=model_ops.SYNC_PROBE_MAX if canonical["probe"] else 0,
                    measure_max=model_ops.SYNC_MEASURE_MAX if canonical["measure"] else 0,
                )
            )
        )
    extra: list[str] = []
    if canonical["probe"]:
        extra.append("probe the new models")
    if canonical["measure"]:
        extra.append("measure the planned models")
    title = "Sync the model catalogue" + (f", then {' and '.join(extra)}" if extra else "")
    return title, items, warnings, CLASS_CRITICAL


def _models_sync_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro models sync`` with the flags confirmed, as a ``model_task`` job."""
    return _enqueue_model_task(
        db_path,
        app_home,
        "sync",
        {"probe": bool(canonical["probe"]), "measure": bool(canonical["measure"])},
        ensure=ensure,
    )


# --- models.measure --------------------------------------------------------------------------------------------------

def _models_measure_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``models.measure`` payload: the models named, or none for the command's own plan."""
    _only_keys(FAMILY_MODELS_MEASURE, payload, ("models",))
    return {"models": _model_refs(payload.get("models"))}


def _models_measure_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """Each model and its two calls (FIND + VERIFY), the pool each spends and the budget scope."""
    from agi_maestro import model_ops
    from agi_maestro.model_benchmarks import BenchmarkError
    from agi_maestro.model_registry import ModelRefError

    try:
        plan = model_ops.measure_plan(Path(db_path), models=canonical["models"])
    except (BenchmarkError, ModelRefError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc
    if not plan["models"]:
        raise DecisionError(
            "Nothing to measure: no model has a PASSED probe on the current suite; "
            'press "Test models" on the Models screen first.'
        )
    items = [
        _spend_item(
            "model",
            entry["model"],
            entry["model"],
            f"{entry['calls']} call(s) ({', '.join(entry['suites'])}) from the {entry['pool']} pool",
            "not measured",
            f"{entry['calls']} call(s)",
        )
        for entry in plan["models"]
    ]
    items.append(_budget_item("model_measure", [entry["pool"] for entry in plan["models"]]))
    warnings: list[str] = []
    if plan["deferred"]:
        warnings.append(
            f"{len(plan['deferred'])} model(s) are deferred by the plan: "
            + ", ".join(f"{item['model']} ({item['reason']})" for item in plan["deferred"][:6])
        )
    if plan["quota"] is None:
        warnings.append(
            "No quota reading is recorded yet: the job reads the live quota when it starts, and a pool under 35% "
            "defers its models."
        )
    title = f"Measure {len(plan['models'])} model(s) with the two-call gate (FIND + VERIFY)"
    return title, items, warnings, CLASS_CRITICAL


def _models_measure_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro models measure`` with the models confirmed, as a ``model_task`` job."""
    return _enqueue_model_task(
        db_path, app_home, "measure", {"models": list(canonical["models"])}, ensure=ensure
    )


# --- models.probe ----------------------------------------------------------------------------------------------------

def _models_probe_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``models.probe`` payload: the models named, or none for every eligible model."""
    _only_keys(FAMILY_MODELS_PROBE, payload, ("models",))
    return {"models": _model_refs(payload.get("models"))}


def _models_probe_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The models and the fixture count per model: one probe call each."""
    from agi_maestro import model_ops
    from agi_maestro.model_registry import ModelRefError

    try:
        plan = model_ops.probe_plan(Path(db_path), models=canonical["models"])
    except (ModelRefError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc
    if not plan["models"]:
        raise DecisionError(
            str(
                plan.get("detail")
                or "No model is left to probe: every eligible model already has a probe result."
            )
        )
    items = [
        _spend_item(
            "model",
            ref,
            ref,
            f"one probe call on the fixture suite {plan['suite_version']} ({plan['fixtures']} files)",
            "not probed",
            "one call",
        )
        for ref in plan["models"]
    ]
    items.append(_budget_item("model_measure"))
    warnings: list[str] = []
    if plan["skipped"]:
        warnings.append(
            f"{len(plan['skipped'])} model(s) are skipped: "
            + ", ".join(f"{item['model']} ({item['reason']})" for item in plan["skipped"][:6])
        )
    title = f"Probe {len(plan['models'])} model(s) with the deterministic fixture suite"
    return title, items, warnings, CLASS_CRITICAL


def _models_probe_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro models probe`` with the models confirmed, as a ``model_task`` job."""
    return _enqueue_model_task(db_path, app_home, "probe", {"models": list(canonical["models"])}, ensure=ensure)


# --- models.research -------------------------------------------------------------------------------------------------

def _models_research_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``models.research`` payload: the model lines the confirmation names."""
    _only_keys(FAMILY_MODELS_RESEARCH, payload, ("lines",))
    return {"lines": _model_lines(payload.get("lines"))}


def _models_research_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The lines and the model doing the research, and that the results are untrusted evidence."""
    from agi_maestro import model_ops

    try:
        plan = model_ops.research_plan(Path(db_path), lines=canonical["lines"])
    except ValueError as exc:
        raise DecisionError(str(exc)) from exc
    items = [
        _spend_item(
            "line",
            line,
            line,
            f"{len(plan['targets'].get(line) or [])} model(s) of this line",
            "not researched",
            "one research session",
        )
        for line in plan["lines"]
    ]
    if plan["model"]:
        items.append(
            _spend_item(
                "model",
                plan["model"],
                plan["model"],
                f"the researcher: one web research call through the {plan['backend']} backend",
                "no call",
                "one call",
            )
        )
    else:
        items.append(
            _spend_item(
                "model",
                "none",
                "no researcher",
                "no eligible web-capable backend: the session answers NO_WEB_BACKEND and stores nothing",
                "no call",
                "no call",
            )
        )
    items.append(_budget_item("model_measure"))
    warnings = [
        "The results are untrusted evidence: the report is web text, kept as data and never as an instruction.",
    ]
    title = f"Research {len(plan['lines'])} model line(s) on the web"
    return title, items, warnings, CLASS_CRITICAL


def _models_research_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro models research`` for the lines the confirmation named, as a ``model_task`` job.

    The lines are the plan's, the same call the preview makes, so the job researches exactly the lines the owner
    confirmed — every policy-allowed line when the payload names none, which is what the preview names then.
    """
    from agi_maestro import model_ops

    try:
        plan = model_ops.research_plan(Path(db_path), lines=canonical["lines"])
    except ValueError as exc:
        raise DecisionError(str(exc)) from exc
    return _enqueue_model_task(db_path, app_home, "research", {"lines": list(plan["lines"])}, ensure=ensure)


# --- models.evidence -------------------------------------------------------------------------------------------------

def _models_evidence_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``models.evidence`` payload: the command takes no argument."""
    _only_keys(FAMILY_MODELS_EVIDENCE, payload, ())
    return {}


def _models_evidence_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """What it reads: the published benchmark sources, through the program's own fetcher."""
    from agi_maestro import model_ops

    try:
        plan = model_ops.evidence_plan(Path(db_path))
    except ValueError as exc:
        raise DecisionError(str(exc)) from exc
    items = [
        _spend_item(
            "source",
            name,
            name,
            "a published benchmark source, read through the program's own fetcher",
            "not read",
            "read and verified",
        )
        for name in plan["benchmarks"]
    ]
    if plan["hosts"]:
        items.append(
            _spend_item(
                "source",
                "vendor hosts",
                "the vendors' own pages",
                ", ".join(plan["hosts"]),
                "not read",
                "read and verified",
            )
        )
    if plan["model"]:
        items.append(
            _spend_item(
                "model",
                plan["model"],
                plan["model"],
                f"the researcher: one web research call through the {plan['backend']} backend",
                "no call",
                "one call",
            )
        )
    items.append(_budget_item("model_measure"))
    warnings = [
        "Every number is verified on the page it was published on; a number the page does not confirm is rejected.",
    ]
    title = f"Collect published benchmark evidence for {len(plan['lines'])} model line(s)"
    return title, items, warnings, CLASS_CRITICAL


def _models_evidence_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro models evidence`` (collect), as a ``model_task`` job."""
    return _enqueue_model_task(db_path, app_home, "evidence", {}, ensure=ensure)


# --- models.setup ----------------------------------------------------------------------------------------------------

def _models_setup_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``models.setup`` payload: the command takes no argument."""
    _only_keys(FAMILY_MODELS_SETUP, payload, ())
    return {}


def _proposal_outcome_warning(db_path: Path) -> str:
    """What happens to the proposal a setup or a review stores: the owner's automatic-approval setting decides."""
    from agi_maestro import model_routing_proposals

    if model_routing_proposals.auto_approve_enabled(Path(db_path)):
        return "Automatic approval is on: the new routing table is activated at once when it passes every check."
    return "The proposal waits for `routing.proposal.approve`: nothing is activated without your confirmation."


def _catalogue_call_detail(call: Mapping[str, Any], *, note: str | None = None) -> str:
    """What the `agy models` step of a sync costs: one process, or the skip of a computer without `agy`.

    A run without `agy` still reads the other backends' models, the published index and the table (ADR 0024 §1),
    so the preview names the skipped catalogue rather than refusing the whole operation. ``note`` is the rest of
    the sentence a step that does run adds ("it reads the catalogue and spends no model quota"): a step that
    does not run has nothing to spend.
    """
    executable = str(call.get("executable") or "").strip()
    if not executable:
        return "not run: `agy` is not installed, so its catalogue is skipped"
    detail = f"one process ({executable})"
    return f"{detail}; {note}" if note else detail


def _models_setup_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """Its steps (index, review, propose) and what happens to the proposal."""
    from agi_maestro import model_ops

    # A computer without `agy` is not refused: its catalogue step is skipped and every other step runs
    # (ADR 0024 §1), so the preview says that instead of refusing the operation.
    call = model_ops.catalogue_call()
    steps = {
        "index": ("Read the published index", "program read of published benchmark numbers; no model call"),
        "review": ("Review the routing table", "one advisor turn (about 5,000 tokens); no probe or gate call"),
        "propose": ("Propose the routing table", "a proposal is stored; automatic approval activates it when it is on"),
    }
    items = [
        _spend_item(
            "call",
            "agy models",
            "`agy models`",
            _catalogue_call_detail(call),
            "the stored catalogue",
            "a new snapshot when the list changed",
        )
    ]
    for name in model_ops.setup_steps():
        label, detail = steps[name]
        items.append(_spend_item("step", name, label, detail, "not run", "run by the job"))
    items.append(_budget_item("model_measure"))
    warnings = [
        "Estimate: one advisor turn (about 5,000 tokens); no probe and no gate call.",
        _proposal_outcome_warning(db_path),
        "The setup runs as the Engine's `model_measure` job, the same job `agimaestro models setup` enqueues.",
    ]
    title = "Set up the model routing: index, review and propose"
    return title, items, warnings, CLASS_CRITICAL


def _models_setup_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro models setup``'s own background path: the ``model_measure`` job, with the trigger ``gui``."""
    from agi_maestro.engine.models import enqueue_measurement_job

    if app_home is None:
        raise DecisionError("The model setup needs the data directory.")
    return enqueue_measurement_job(Path(db_path), Path(app_home), trigger="gui", ensure=ensure)


# --- models.propose --------------------------------------------------------------------------------------------------

def _models_propose_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``models.propose`` payload: the command takes no argument."""
    _only_keys(FAMILY_MODELS_PROPOSE, payload, ())
    return {}


def _models_propose_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """That a proposal is stored and waits for ``routing.proposal.approve``."""
    from agi_maestro.discovery import latest_snapshot
    from agi_maestro.model_routing_proposals import pending_proposal

    if latest_snapshot(Path(db_path)) is None:
        # There is nothing to build a proposal from: the command would store nothing.
        raise DecisionError(f"Cannot propose a routing table: {_NO_DISCOVERY_REFUSAL}")
    try:
        pending = pending_proposal(Path(db_path))
    except Exception:  # noqa: BLE001 - a proposal that cannot be read is "none waits"
        pending = None
    before = "no proposal waits" if pending is None else f"proposal {pending.get('version_id')} waits"
    items = [
        _spend_item(
            "proposal",
            "routing",
            "a routing-table proposal",
            "built from the discovery snapshot and the real-work outcomes; no model call",
            before,
            "a new proposal, stored as PROPOSED",
        )
    ]
    warnings = [
        "The proposal waits for `routing.proposal.approve`: nothing is activated without your confirmation.",
    ]
    title = "Propose a routing table from the measurements"
    return title, items, warnings, CLASS_CRITICAL


def _models_propose_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro models propose``, as a ``model_task`` job."""
    return _enqueue_model_task(db_path, app_home, "propose", {}, ensure=ensure)


# --- models.review ---------------------------------------------------------------------------------------------------

def _models_review_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``models.review`` payload: the command takes no argument."""
    _only_keys(FAMILY_MODELS_REVIEW, payload, ())
    return {}


def _models_review_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """One advisor turn to review the routing table, followed by a new proposal."""
    from agi_maestro import model_review

    if not model_review.advisor_backend():
        raise DecisionError("no advisor is set: choose one in the settings, or run `agimaestro setup`")
    latest = model_review.latest(Path(db_path))
    before = "no review yet" if latest is None else f"{latest.get('review_id')} ({latest.get('status')})"
    items = [
        _spend_item(
            "review",
            "advisor",
            "one routing-table review",
            "one advisor turn (about 5,000 tokens), then a routing-table proposal",
            before,
            "a new review and proposal",
        )
    ]
    warnings = [
        "Spends one advisor turn (no probe or gate call).",
        _proposal_outcome_warning(db_path),
    ]
    title = "Review the routing table with the advisor"
    return title, items, warnings, CLASS_CRITICAL


def _models_review_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro models review``, as a ``model_task`` job."""
    return _enqueue_model_task(db_path, app_home, "review", {}, ensure=ensure)


# --- models.dispatch -------------------------------------------------------------------------------------------------
#
# `agimaestro model-dispatch` is the terminal's one routed model call: the router picks the model, the backend is asked
# read-only with a timeout, and the answer is printed. The GUI's family is the same call, with the same payload the
# command's flags build, and it runs as a `model_dispatch` Engine job because the call can take the whole timeout. The
# preview never calls a model: it asks the program's own router what it would do, and names the routing decision, the
# timeout, the project and the prompt's length — never the prompt's text, which no event or audit record carries.

# The prompt's bound: the command takes a file or a string, and the GUI's textarea is bounded here.
MAX_DISPATCH_PROMPT_CHARS = 20_000
# How much of the prompt the preview may show the owner: the first characters, never the whole text.
DISPATCH_PROMPT_EXCERPT_CHARS = 200
# The timeout the command's `--timeout` takes, and its default (`cli.ROUTED_TASK_TIMEOUT_SECONDS`).
DISPATCH_TIMEOUT_MIN = 10
DISPATCH_TIMEOUT_MAX = 1800
DISPATCH_TIMEOUT_DEFAULT = 120
# The severities the router reads (`ModelRoutingRequest.severity`), and the command's `--severity` default.
DISPATCH_SEVERITIES: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
DISPATCH_SEVERITY_DEFAULT = "MEDIUM"


def _dispatch_task_types() -> tuple[str, ...]:
    """The task types the router knows, in the order ``TaskType`` declares them."""
    from agi_maestro.model_policy import TaskType

    return tuple(member.value for member in TaskType)


def _dispatch_intents() -> tuple[str, ...]:
    """The execution intents the router knows, in the order ``ExecutionIntent`` declares them."""
    from agi_maestro.model_policy import ExecutionIntent

    return tuple(member.value for member in ExecutionIntent)


def _dispatch_choice(value: Any, choices: tuple[str, ...], field: str, default: str) -> str:
    """One of ``choices``, upper-cased, or the default when the payload names none."""
    if value is None:
        return default
    text = str(value).strip().upper()
    if not text:
        return default
    if text not in choices:
        raise DecisionError(f"{field} must be one of {', '.join(choices)}.")
    return text


def _models_dispatch_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``models.dispatch`` payload: exactly the arguments ``cli.dispatch_routed_task`` takes.

    The GUI names no working directory: a dispatch with a ``project_key`` runs in that project's registered path, and
    one without runs in no repository, which is the dispatcher's own default. Every value is checked here, so a task
    type the router does not know, an empty or oversized prompt, a severity or intent outside the router's choices, an
    escalation without its reason and a project that is not registered are all refused before the password is asked.
    """
    _only_keys(
        FAMILY_MODELS_DISPATCH,
        payload,
        (
            "task_type",
            "prompt",
            "severity",
            "intent",
            "escalate",
            "escalate_reason",
            "timeout_seconds",
            "project_key",
        ),
    )
    task_type = _dispatch_choice(
        payload.get("task_type"), _dispatch_task_types(), "task_type", ""
    )
    if not task_type:
        raise DecisionError("task_type is required.")
    prompt = payload.get("prompt")
    if not isinstance(prompt, str) or not prompt.strip():
        raise DecisionError("prompt is required.")
    if len(prompt) > MAX_DISPATCH_PROMPT_CHARS:
        raise DecisionError(f"prompt is limited to {MAX_DISPATCH_PROMPT_CHARS} characters.")
    severity = _dispatch_choice(
        payload.get("severity"), DISPATCH_SEVERITIES, "severity", DISPATCH_SEVERITY_DEFAULT
    )
    intent = _dispatch_choice(
        payload.get("intent"), _dispatch_intents(), "intent", "ROUTINE_VERIFICATION"
    )
    escalate = payload.get("escalate")
    if escalate is not None and not isinstance(escalate, bool):
        raise DecisionError("escalate must be true or false.")
    escalate = escalate is True
    reason = payload.get("escalate_reason")
    if reason is not None and not isinstance(reason, str):
        raise DecisionError("escalate_reason must be text.")
    reason = str(reason or "").strip()
    if escalate and not reason:
        raise DecisionError("escalate_reason is required when escalate is true.")
    if reason and not escalate:
        raise DecisionError("escalate_reason is only used with escalate: true.")
    timeout = payload.get("timeout_seconds")
    if timeout is None:
        timeout = DISPATCH_TIMEOUT_DEFAULT
    if isinstance(timeout, bool) or not isinstance(timeout, int):
        raise DecisionError("timeout_seconds must be a whole number of seconds.")
    if timeout < DISPATCH_TIMEOUT_MIN or timeout > DISPATCH_TIMEOUT_MAX:
        raise DecisionError(
            f"timeout_seconds must be between {DISPATCH_TIMEOUT_MIN} and {DISPATCH_TIMEOUT_MAX}."
        )
    project_key = payload.get("project_key")
    if project_key is None or not str(project_key).strip():
        project_key = None
    else:
        project_key = _project_key_of(payload)
        _registered_project_row(Path(db_path), project_key)
    return {
        "task_type": task_type,
        "prompt": prompt,
        "severity": severity,
        "intent": intent,
        "escalate": escalate,
        "escalate_reason": reason or None,
        "timeout_seconds": timeout,
        "project_key": project_key,
    }


def _dispatch_routing(db_path: Path, canonical: Mapping[str, Any]) -> Any:
    """The routing decision the program's own router makes for this request, without calling a model.

    It is the request ``cli.dispatch_routed_task`` builds, so the preview names the model, the backend and the reason
    the dispatch itself will use; a blocked decision is answered as it is, because the command answers it as a
    document too (``ok: false``) instead of raising.
    """
    from agi_maestro.model_policy import ModelRoutingRequest, route_model

    request = ModelRoutingRequest(
        task_type=canonical["task_type"],
        severity=canonical["severity"],
        execution_intent=canonical["intent"],
        explicit_operator_escalation=bool(canonical["escalate"]),
        operator_escalation_reason=canonical["escalate_reason"],
    )
    return route_model(request, db_path=Path(db_path))


def _dispatch_project_path(db_path: Path, project_key: str | None) -> str:
    """The working directory a dispatch runs in: the project's registered path, or none at all."""
    if not project_key:
        return ""
    row = _registered_project_row(Path(db_path), project_key)
    return str(row.get("repo_path") or "")


def _models_dispatch_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The routing decision, the timeout, the project and the prompt's length — and no model call.

    The router is the program's own (``model_policy.route_model``), so the model, the backend, the tier and the reason
    are the ones the dispatch will use. The budget is the read-only decision of ``budget.preview``: it records nothing,
    because a preview is not a dispatch. The prompt is named by its length and, for the owner's own confirmation, its
    first ``DISPATCH_PROMPT_EXCERPT_CHARS`` characters.
    """
    from agi_maestro import budget

    decision = _dispatch_routing(Path(db_path), canonical)
    model_ref = decision.selected_model.value if decision.selected_model is not None else ""
    backend = str(decision.backend or "")
    pool = budget.pool_for_backend(Path(db_path), backend, model_ref) if backend else ""
    budget_decision = (
        budget.preview(Path(db_path), kind=budget.KIND_CLI, pool=pool) if pool else None
    )
    items: list[dict[str, Any]] = [
        _spend_item(
            "model",
            model_ref or "none",
            model_ref or "no model",
            (
                f"the {backend or 'unknown'} backend, {decision.routing_tier.value if decision.routing_tier else 'no'} "
                f"tier, {decision.reasoning_level.value} reasoning; {decision.decision_reason}"
            ),
            "not dispatched",
            "one read-only call" if not decision.is_blocked else "no call: the router refuses it",
        )
    ]
    if budget_decision is not None:
        items.append(
            _spend_item(
                "budget",
                pool,
                f"budget scope: {pool}",
                (
                    f"one request counts under the {budget.KIND_CLI} kind, each job under its own scope; limits: "
                    f"{budget_decision.limit.text()}; "
                    + (
                        "the budget allows this dispatch"
                        if budget_decision.allowed
                        else f"the budget would refuse it: {budget_decision.reason}"
                    )
                ),
                "nothing spent yet",
                "one request counted",
            )
        )
    items.append(
        _spend_item(
            "timeout",
            "timeout",
            f"{canonical['timeout_seconds']} seconds",
            "the backend call is bounded by this timeout; a call that runs past it fails the job",
            "no call",
            f"at most {canonical['timeout_seconds']} seconds",
        )
    )
    project_path = _dispatch_project_path(Path(db_path), canonical["project_key"])
    items.append(
        _spend_item(
            "project",
            str(canonical["project_key"] or "none"),
            str(canonical["project_key"] or "no repository"),
            (
                f"the dispatch runs in {project_path}"
                if project_path
                else "the dispatch runs in no repository: the dispatcher's own default working directory"
            ),
            "not dispatched",
            "one read-only call",
        )
    )
    prompt = str(canonical["prompt"])
    excerpt = prompt[:DISPATCH_PROMPT_EXCERPT_CHARS]
    items.append(
        _spend_item(
            "prompt",
            "prompt",
            f"{len(prompt)} characters",
            (
                f"the first {len(excerpt)} characters: {excerpt}"
                if len(prompt) > len(excerpt)
                else f"the prompt: {excerpt}"
            ),
            "not sent",
            "sent to the routed model",
        )
    )
    warnings: list[str] = []
    if decision.is_blocked:
        warnings.append(
            f"The router refuses this dispatch: {decision.blocked_reason or decision.decision_reason} "
            "The job records the refusal instead of calling a model."
        )
    if budget_decision is not None and not budget_decision.allowed:
        warnings.append(f"The budget refuses this dispatch: {budget_decision.reason}")
    if canonical["escalate"]:
        warnings.append(
            f"The operator escalation is explicit: {canonical['escalate_reason']}"
        )
    warnings.append(
        "The prompt is sent to the routed model as data; the answer is stored with the job and never interpreted "
        "as an instruction."
    )
    title = (
        f"Dispatch a {canonical['task_type']} task to {model_ref or 'no model'}"
        if model_ref
        else f"Dispatch a {canonical['task_type']} task"
    )
    return title, items, warnings, CLASS_CRITICAL


def _models_dispatch_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro model-dispatch`` with the payload confirmed, as a ``model_dispatch`` job.

    The job carries the canonical payload — the task type, the prompt, the severity, the intent, the escalation, the
    timeout and the project — and the working directory the GUI resolved from the project, so the handler calls
    ``cli.dispatch_routed_task`` with exactly what the owner confirmed. The answer is the job's id and its log, never
    the prompt: no event or audit record carries the text.
    """
    from agi_maestro import paths, redaction
    from agi_maestro.engine import jobs, runner
    from agi_maestro.engine.model_dispatch import MODEL_DISPATCH_KIND

    if app_home is None:
        raise DecisionError("A dispatch needs the data directory.")
    db = Path(db_path)
    home = Path(app_home)
    project_key = canonical["project_key"]
    job = jobs.enqueue(
        db,
        MODEL_DISPATCH_KIND,
        project_key=str(project_key) if project_key else None,
        payload={
            "task_type": str(canonical["task_type"]),
            "prompt": str(canonical["prompt"]),
            "severity": str(canonical["severity"]),
            "intent": str(canonical["intent"]),
            "escalate": bool(canonical["escalate"]),
            "escalate_reason": canonical["escalate_reason"],
            "timeout_seconds": int(canonical["timeout_seconds"]),
            "project_key": project_key,
            "cwd": _dispatch_project_path(db, project_key) or None,
            "trigger": "gui",
        },
    )
    job_id = str(job["job_id"])
    log_path = paths.engine_logs_dir(home) / f"job-{job_id}.log"
    document: dict[str, Any] = {
        "status": "STARTED",
        "task_type": str(canonical["task_type"]),
        "project_key": project_key,
        "job_id": job_id,
        "deduplicated": bool(job.get("deduplicated")),
        "log_path": str(log_path),
    }
    try:
        (ensure or runner.ensure_engine)(home, db_path=db)
    except Exception as exc:  # noqa: BLE001 - the job is queued; the next call starts the Engine
        document["hint"] = (
            f"The job is queued, but the Engine did not start ({redaction.sanitize_exception(exc)}). "
            "It runs as soon as the Engine is running: agimaestro engine start."
        )
    return document


# --- remediations.replan ---------------------------------------------------------------------------------------------

def _remediations_replan_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``remediations.replan`` payload: the project and the run the command would replan.

    The command's own resolution runs here — the run exists and belongs to the project, and it has a verified finding
    with a rejected fix — so a run with nothing to replan is refused before the password is asked.
    """
    from agi_maestro import remediation_replan

    _only_keys(FAMILY_REMEDIATIONS_REPLAN, payload, ("project_key", "run_id"))
    project_key = _project_key_of(payload)
    run_id = str(payload.get("run_id") or "").strip()
    if not RUN_ID_PATTERN.match(run_id):
        raise DecisionError("run_id must be a run identifier of 1-96 characters.")
    try:
        target = remediation_replan.replan_target(Path(db_path), project_key, run_id)
    except RuntimeError as exc:
        raise DecisionError(str(exc)) from exc
    if not target["findings"]:
        raise DecisionError(
            f"Nothing to replan in run {run_id}: no verified finding of it has a rejected fix."
        )
    return {"project_key": project_key, "run_id": run_id}


def _remediations_replan_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The rejected fixes it replans and the models it may use."""
    from agi_maestro import remediation_replan
    from agi_maestro.discovery import latest_snapshot
    from agi_maestro.dispatch_bridge import NO_SNAPSHOT_MESSAGE
    from agi_maestro.model_registry import RoutingTableError, get_active_routing_table

    project_key = str(canonical["project_key"])
    run_id = str(canonical["run_id"])
    try:
        target = remediation_replan.replan_target(Path(db_path), project_key, run_id)
    except RuntimeError as exc:
        raise DecisionError(str(exc)) from exc
    if not target["findings"]:
        raise DecisionError(
            f"Nothing to replan in run {run_id}: no verified finding of it has a rejected fix."
        )
    # The dispatcher's own preflight, read-only: without a snapshot or an active table the command refuses.
    if latest_snapshot(Path(db_path)) is None:
        raise DecisionError(NO_SNAPSHOT_MESSAGE)
    try:
        get_active_routing_table(None, Path(db_path))
    except RoutingTableError as exc:
        raise DecisionError(str(exc)) from exc
    models = remediation_replan.replan_models(Path(db_path), run_id)
    if models["planner"] is None:
        raise DecisionError(f"Repair planning is blocked: {models['planner_blocked']}")
    items = [
        _spend_item(
            "finding",
            str(finding["finding_id"]),
            str(finding.get("title") or ""),
            _location(finding),
            "the fix the verifier rejected",
            "a new fix, planned and reviewed",
        )
        for finding in target["findings"]
    ]
    items.append(
        _spend_item(
            "model",
            models["planner"],
            models["planner"],
            "the planner: one read-only planning call (REPAIR_PLANNING)",
            "no call",
            "one call",
        )
    )
    if models["reviewer"]:
        items.append(
            _spend_item(
                "model",
                models["reviewer"],
                models["reviewer"],
                "the reviewer: one read-only review call on another model line (CRITICAL_VERIFICATION)",
                "no call",
                "one call",
            )
        )
    else:
        items.append(
            _spend_item(
                "model",
                "none",
                "no reviewer",
                f"Proposal review is blocked: {models['reviewer_blocked']}",
                "no call",
                "no call",
            )
        )
    items.append(_budget_item("audit"))
    warnings = [
        "The planner and the reviewer read the repository; neither changes it. An accepted fix replaces the "
        "rejected one and makes the finding applicable again.",
    ]
    title = f"Replan {len(target['findings'])} rejected fix(es) of run {run_id}"
    return title, items, warnings, CLASS_CRITICAL


def _remediations_replan_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro replan-remediations``, as a ``remediation_replan`` job (the command runs in the foreground)."""
    from agi_maestro import paths, redaction
    from agi_maestro.engine import jobs, runner
    from agi_maestro.engine.replan import REPLAN_KIND

    if app_home is None:
        raise DecisionError("The replan needs the data directory.")
    db = Path(db_path)
    home = Path(app_home)
    job = jobs.enqueue(
        db,
        REPLAN_KIND,
        project_key=str(canonical["project_key"]),
        payload={
            "project_key": str(canonical["project_key"]),
            "run_id": str(canonical["run_id"]),
            "trigger": "gui",
        },
        dedupe_key=f"replan:{canonical['run_id']}",
    )
    job_id = str(job["job_id"])
    log_path = paths.engine_logs_dir(home) / f"job-{job_id}.log"
    document: dict[str, Any] = {
        "status": "STARTED",
        "project_key": str(canonical["project_key"]),
        "run_id": str(canonical["run_id"]),
        "job_id": job_id,
        "deduplicated": bool(job.get("deduplicated")),
        "log_path": str(log_path),
    }
    try:
        (ensure or runner.ensure_engine)(home, db_path=db)
    except Exception as exc:  # noqa: BLE001 - the job is queued; the next call starts the Engine
        document["hint"] = (
            f"The job is queued, but the Engine did not start ({redaction.sanitize_exception(exc)}). "
            "It runs as soon as the Engine is running: agimaestro engine start."
        )
    return document


# --- execution.start -------------------------------------------------------------------------------------------------

def _approval_finding_ids(row: Mapping[str, Any] | None) -> list[str]:
    """The finding ids an approval covers, or an empty list when the row carries none."""
    if row is None:
        return []
    try:
        ids = json.loads(str(row["approved_finding_ids"] or "[]"))
    except (KeyError, TypeError, ValueError):
        return []
    return [str(item) for item in ids] if isinstance(ids, list) else []


def _findings_by_id(conn: Any, ids: list[str]) -> list[dict[str, Any]]:
    """The findings of ``ids``, in the order the approval lists them."""
    if not ids:
        return []
    placeholders = ",".join("?" for _ in ids)
    rows = conn.execute(
        f"""SELECT finding_id, title, file_path, line_start, severity FROM findings
             WHERE finding_id IN ({placeholders})""",
        tuple(ids),
    ).fetchall()
    by_id = {str(row["finding_id"]): dict(row) for row in rows}
    return [by_id[finding_id] for finding_id in ids if finding_id in by_id]


def _execution_start_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``execution.start`` payload: the project, and the approval the terminal would resolve.

    ``resolve_execution_approval`` is the function ``execute-approved --background`` and the MCP tool share, and it is
    asked here with ``require_authorized``: no approval to start, a consumed one, a revoked one and an expired one are
    all refused before the password is asked. The approval's id and run are part of the canonical payload, so an
    approval that moved between the confirmation and the click recomputes to other items and the commit is
    ``409 state_changed``.
    """
    from agi_maestro.mcp_server import resolve_execution_approval

    # ``approval_id`` is what the canonical payload pins; it comes back when the commit recomputes the canonical form,
    # and then it must still be the approval the terminal resolves.
    _only_keys(FAMILY_EXECUTION_START, payload, ("project_key", "run_id", "approval_id"))
    pinned = str(payload.get("approval_id") or "").strip()
    project_key = _project_key_of(payload)
    run_id = str(payload.get("run_id") or "").strip()
    if run_id and not RUN_ID_PATTERN.match(run_id):
        raise DecisionError("run_id must be a run identifier of 1-96 characters.")
    db = Path(db_path)
    try:
        token, _authorization = resolve_execution_approval(
            db, _home_of(db), project_key, run_id=run_id or None, require_authorized=True
        )
    except (RuntimeError, ValueError, OSError) as exc:
        raise DecisionError(str(exc)) from exc
    with connect(db) as conn:
        row = conn.execute(
            "SELECT approval_id, run_id FROM execution_approvals WHERE approval_token=? AND project_key=?",
            (token, project_key),
        ).fetchone()
    if row is None:
        raise DecisionError("The approval could not be read back; nothing would be started.")
    if pinned and pinned != str(row["approval_id"]):
        raise DecisionError(
            f"The approval changed since the confirmation ({pinned} is no longer the one to start); nothing was started."
        )
    return {"project_key": project_key, "run_id": str(row["run_id"]), "approval_id": str(row["approval_id"])}


def _execution_start_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The approval, its findings, the fix mode, and that an Engine job will run it."""
    from agi_maestro.project_settings import get_settings

    project_key = str(canonical["project_key"])
    approval_id = str(canonical["approval_id"])
    run_id = str(canonical["run_id"])
    with connect(Path(db_path)) as conn:
        row = conn.execute(
            "SELECT * FROM execution_approvals WHERE approval_id=? AND project_key=?",
            (approval_id, project_key),
        ).fetchone()
        if row is None:
            raise DecisionError(f"Approval '{approval_id}' was not found for project '{project_key}'.")
        settings = get_settings(conn, project_key)
        findings = _findings_by_id(conn, _approval_finding_ids(row))
    items = [
        _spend_item(
            "finding",
            str(finding["finding_id"]),
            str(finding.get("title") or ""),
            _location(finding),
            "APPLY",
            "fixed in an isolated worktree",
        )
        for finding in findings
    ]
    items.append(
        _spend_item(
            "approval",
            approval_id,
            f"approval {approval_id}",
            f"{row['status']} · expires {row['expires_at']} · authorized by {row['authorized_by']}",
            "AUTHORIZED",
            "consumed by the job",
        )
    )
    items.append(
        _spend_item(
            "job",
            "execution",
            "an Engine `execution` job",
            "the Engine runs the execution in an isolated worktree; a second attempt resumes it",
            "no job",
            "one job",
        )
    )
    fix_mode = str(settings.get("fix_mode") or "headless")
    warnings = [
        (
            "The fix mode is headless: the repair loop fixes the worktree with no chat agent."
            if fix_mode == "headless"
            else "The fix mode is chat: the chat agent edits the worktree through the program's tools."
        ),
        "The approval token is never shown: the job finds the approval by its id.",
        "The result is a local review branch; merging stays your decision.",
    ]
    title = f"Start the approved execution of run {run_id} in project {project_key}"
    return title, items, warnings, CLASS_CRITICAL


def _execution_start_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro execute-approved --background`` with the approval the terminal resolves, and never its token."""
    from agi_maestro import executor
    from agi_maestro.engine import execution as execution_kind

    if app_home is None:
        raise DecisionError("Starting an execution needs the data directory.")
    try:
        return executor.start_approved_execution(
            Path(db_path),
            Path(app_home),
            str(canonical["project_key"]),
            run_id=str(canonical["run_id"]),
            approval_id=str(canonical["approval_id"]),
            jsonl_path=jsonl_path,
            trigger=execution_kind.GUI_TRIGGER,
            ensure=ensure,
        )
    except (RuntimeError, ValueError, OSError) as exc:
        raise DecisionError(str(exc)) from exc


# --- engine.restart and engine.stop ----------------------------------------------------------------------------------

def _engine_restart_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``engine.restart`` payload: the family takes no argument."""
    _only_keys(FAMILY_ENGINE_RESTART, payload, ())
    return {}


def _engine_restart_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """That running jobs keep their leases and resume, that every session ends, and whether an Engine runs now.

    The restart reads the Engine's own state (``engine.json``, through ``runner.live_engine_state``), so a restart
    with no Engine running says so instead of claiming jobs that are not there: the helper starts it at once.
    """
    from agi_maestro.engine import runner

    running = runner.live_engine_state(Path(home) if home is not None else _home_of(db_path)) is not None
    items = [
        _spend_item(
            "job",
            "leases",
            "the running jobs keep their leases" if running else "no job is running to lose",
            "a job that is running when the Engine stops keeps its lease; the next Engine adopts it or requeues it"
            if running
            else "no Engine is running, so no job holds a lease; the helper starts the Engine at once",
            "running" if running else "no Engine running",
            "resumed by the next Engine" if running else "started by the helper",
        ),
        _spend_item(
            "session",
            "sessions",
            "every GUI session ends",
            "sessions live in the Engine's memory, so the GUI reconnects and asks you to sign in again",
            "signed in",
            "signed out",
        ),
        _spend_item(
            "engine",
            "restart",
            "the Engine comes back at once",
            "under systemd or launchd the Engine exits 75 and the manager restarts the unit; otherwise the helper "
            "runs `agimaestro engine start`"
            if running
            else "no Engine is running, so the detached helper runs `agimaestro engine start` at once",
            "running" if running else "not running",
            "restarted",
        ),
    ]
    warnings = [
        "The GUI stops with the Engine and comes back when the new Engine serves it; sign in again.",
    ]
    if not running:
        warnings.insert(
            0,
            "The Engine is not running: the restart starts it, and the GUI comes back when it serves.",
        )
    return "Restart the Engine", items, warnings, CLASS_CRITICAL


def _engine_restart_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``engine.runner.restart_engine``: the restart request, and whatever starts the Engine again (ADR 0019 §2)."""
    from agi_maestro.engine import runner

    if app_home is None:
        raise DecisionError("Restarting the Engine needs the data directory.")
    restart = (engine_control or {}).get("restart") or runner.restart_engine
    try:
        return restart(Path(app_home), db_path=Path(db_path))
    except (RuntimeError, ValueError, OSError) as exc:
        raise DecisionError(str(exc)) from exc


def _engine_stop_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``engine.stop`` payload: the family takes no argument."""
    _only_keys(FAMILY_ENGINE_STOP, payload, ())
    return {}


def _engine_stop_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """That the GUI stops with it and comes back only from the desktop shortcut or the terminal.

    The stop reads the Engine's own state (``engine.json``, through ``runner.live_engine_state``): with no Engine
    running there is nothing to stop, and the preview is ``400 invalid`` instead of claiming a stop that would not
    happen (``runner.stop_engine`` writes no stop file then, so the next Engine is not stopped at its first loop).
    """
    from agi_maestro.engine import runner

    if runner.live_engine_state(Path(home) if home is not None else _home_of(db_path)) is None:
        raise DecisionError("The Engine is not running: there is nothing to stop.")
    items = [
        _spend_item(
            "engine",
            "stop",
            "the Engine stops",
            "it finishes its running jobs first; their leases expire and the next Engine adopts or requeues them",
            "running",
            "stopped",
        ),
        _spend_item(
            "gui",
            "gui",
            "the GUI stops with it",
            "the GUI is served by the Engine, so this page stops answering",
            "open",
            "closed",
        ),
    ]
    warnings = [
        "The program comes back only from the desktop shortcut or the terminal (`agimaestro engine start`).",
    ]
    return "Stop the Engine", items, warnings, CLASS_CRITICAL


def _engine_stop_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``engine.runner.stop_engine``, without waiting: the answer has to reach the browser before the Engine stops."""
    from agi_maestro.engine import runner

    if app_home is None:
        raise DecisionError("Stopping the Engine needs the data directory.")
    stop = (engine_control or {}).get("stop") or runner.stop_engine
    try:
        return stop(Path(app_home), wait=False)
    except (RuntimeError, ValueError, OSError) as exc:
        raise DecisionError(str(exc)) from exc


# --- the Off-machine and install families (ADR 0019 §2.1, part 6a) ---------------------------------------------------
#
# `tools pull`, `embeddings set`, `engine install`/`uninstall` and `mcp register`/`revoke` are human-only in the
# terminal: an interactive terminal plus a typed confirmation. The GUI's confirmation plus the GUI password replaces
# that gate for the GUI path only (ADR 0019 §2.1); the terminal keeps its gate. Each family runs the function the
# command runs after its own confirmation — `cli.tools_pull_plan` and `cli.pull_tool_images`,
# `cli.apply_embedding_choice`, `cli.install_engine_autostart` and `cli.uninstall_engine_autostart`,
# `cli.register_mcp_client` and `cli.revoke_mcp_client` — so the effect is the terminal's, and no family reimplements
# it. A long download runs as a `tools_pull` Engine job, so the request answers at once.
#
# **No secret in an answer.** The MCP token and the Engine's token never appear in a preview, a commit answer, a job
# result or a log: the previews are built with the `<token>` placeholder, the registration's answer drops the token,
# and the `generic` client — whose whole point is showing the token once — is refused, because the GUI may not show
# it. The environment an autostart entry keeps is named by its variable names, never by its values, and the Windows
# environment file is named by its path, never by its contents.


def _image_registry(image: str) -> str:
    """The registry an image reference comes from: its first component when it names a host, else Docker Hub."""
    reference = str(image or "").split("@", 1)[0]
    first = reference.split("/", 1)[0]
    if "/" in reference and ("." in first or ":" in first or first == "localhost"):
        return first
    return "docker.io"


def _image_digest(image: str) -> str:
    """The pinned digest of an image reference, or an empty string when it carries none."""
    _, _, digest = str(image or "").partition("@")
    return digest.strip()


def _autostart_mechanism(plan: Mapping[str, Any]) -> str:
    """The platform mechanism an autostart entry uses, as the confirmation names it (ADR 0015 §9).

    It names the entry and, on Windows, the environment file's path — never its contents: the file carries the
    environment the entry keeps, and a confirmation shows what is installed, not what a file holds.
    """
    platform = str(plan.get("platform") or "")
    if platform == "windows":
        return (
            f"a Task Scheduler task named {plan.get('entry')}, run at every logon; its environment file is "
            f"{plan.get('env_file')} (its contents are never shown)"
        )
    if platform == "macos":
        return (
            f"a launchd agent at {plan.get('entry')}, run at every login; its logs go to {plan.get('log_dir')}"
        )
    return f"a systemd user unit {plan.get('unit')} at {plan.get('entry')}, run at every login"


def _tools_pull_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``tools.pull`` payload: the tool names and whether the pinned assets are downloaded too.

    An empty list is the command's own selection (every non-optional entry), and ``assets`` defaults to ``true``,
    which is what the terminal's plain pull does.
    """
    _only_keys(FAMILY_TOOLS_PULL, payload, ("tools", "assets"))
    raw = payload.get("tools")
    names: list[str] = []
    if raw is not None:
        if isinstance(raw, str) or not isinstance(raw, (list, tuple)):
            raise DecisionError("tools must be an array of tool names.")
        for entry in raw:
            name = str(entry or "").strip()
            if not name:
                raise DecisionError("tools must not carry an empty name.")
            if not SAFE_ID_PATTERN.match(name):
                raise DecisionError(f"'{name}' is not a tool name.")
            if name not in names:
                names.append(name)
    assets = payload.get("assets")
    if assets is not None and not isinstance(assets, bool):
        raise DecisionError("assets must be true or false.")
    return {"tools": names, "assets": assets is not False}


def _tools_pull_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """Every image and asset the pull will download: its source, its size, its pin, and what is already present.

    The plan is the command's own (``cli.tools_pull_plan``), so the confirmation names exactly what the job will
    fetch: the registry and the pinned digest of each image, the URL, the exact length and the SHA-256 of each asset,
    and the images that are already present and are skipped. Nothing is downloaded here.
    """
    from agi_maestro import cli

    data_home = Path(home) if home is not None else _home_of(db_path)
    try:
        plan = cli.tools_pull_plan(canonical["tools"], home=data_home)
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc
    items: list[dict[str, Any]] = []
    for spec in plan["missing"]:
        size = (
            f", about {int(spec.approx_size_mb)} MB"
            if getattr(spec, "approx_size_mb", None)
            else ", size not published"
        )
        approx_mb = getattr(spec, "approx_size_mb", None)
        items.append(
            _download_item(
                _spend_item(
                    "image",
                    spec.name,
                    f"image {spec.name}",
                    f"from {_image_registry(spec.image)} ({spec.image}){size}, "
                    f"pinned digest {_image_digest(spec.image) or '(none)'}",
                    "not present locally",
                    "downloaded",
                ),
                download=True,
                source=_image_registry(spec.image),
                size_bytes=int(approx_mb * _MIB) if approx_mb else None,
                digest=_image_digest(spec.image),
            )
        )
    for spec in plan["present"]:
        items.append(
            _download_item(
                _spend_item(
                    "image",
                    spec.name,
                    f"image {spec.name}",
                    f"already present locally ({spec.image}); nothing is downloaded",
                    "present",
                    "skipped",
                ),
                download=False,
                digest=_image_digest(spec.image),
            )
        )
    if canonical["assets"]:
        for entry in plan["pending"]:
            platform = f", {entry['platform']}" if entry.get("platform") else ""
            items.append(
                _download_item(
                    _spend_item(
                        "asset",
                        f"{entry['tool']}:{entry['asset']}",
                        f"{entry['asset']} {entry['version']}",
                        f"from {entry['host']} ({entry['url']}), {entry['size']} bytes, "
                        f"SHA-256 {entry['sha256']} ({entry['kind']}{platform})",
                        "not in the cache",
                        "downloaded and verified",
                    ),
                    download=True,
                    source=str(entry["host"]),
                    size_bytes=int(entry["size"]) if entry.get("size") else None,
                    digest=f"sha256:{entry['sha256']}",
                )
            )
    items.append(
        _spend_item(
            "job",
            "tools_pull",
            "an Engine `tools_pull` job",
            "the download runs as an Engine job, so the answer carries the job's id and its log",
            "no job",
            "one job",
        )
    )
    total_mb = sum(int(getattr(spec, "approx_size_mb", 0) or 0) for spec in plan["missing"])
    # `assets: false` downloads no asset, so no asset's size is part of the total the confirmation names.
    total_bytes = sum(int(entry.get("size") or 0) for entry in plan["pending"]) if canonical["assets"] else 0
    warnings = [
        "The images come from their registries over the network and the assets over HTTPS; nothing is downloaded "
        "before this confirmation.",
    ]
    if total_mb and total_bytes:
        warnings.append(
            f"About {total_mb} MB of images and {total_bytes} bytes of pinned assets will be downloaded."
        )
    elif total_mb:
        warnings.append(f"About {total_mb} MB of images will be downloaded.")
    elif total_bytes:
        warnings.append(f"{total_bytes} bytes of pinned assets will be downloaded.")
    if plan["failed"]:
        warnings.append(
            f"{len(plan['failed'])} image(s) could not be probed and are reported as failed; the pull continues "
            "with the others."
        )
    if not canonical["assets"]:
        warnings.append(
            "The pinned assets are not downloaded: only the images and their holder containers are."
        )
    if plan["missing"] or (canonical["assets"] and plan["pending"]):
        title = (
            f"Download {len(plan['missing'])} pinned tool image(s) and "
            f"{len(plan['pending']) if canonical['assets'] else 0} pinned asset(s)"
        )
    else:
        title = "Nothing to download: every selected tool image and pinned asset is present"
    return title, items, warnings, CLASS_OFFMACHINE


def _tools_pull_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Enqueue the ``tools_pull`` job: the download the confirmation named, run by the Engine (ADR 0019 §2.1)."""
    from agi_maestro import paths, redaction
    from agi_maestro.engine import jobs, runner
    from agi_maestro.engine.tools_pull import TOOLS_PULL_KIND

    if app_home is None:
        raise DecisionError("A tool pull needs the data directory.")
    db = Path(db_path)
    home = Path(app_home)
    job = jobs.enqueue(
        db,
        TOOLS_PULL_KIND,
        payload={
            "tools": list(canonical["tools"]),
            "assets": bool(canonical["assets"]),
            "trigger": "gui",
        },
        dedupe_key="tools_pull",
    )
    job_id = str(job["job_id"])
    if job.get("deduplicated"):
        queued = json.loads(str(job.get("payload_json") or "{}"))
        # One pull is one job (its key names no parameters): a second row's Pull would be dropped and its tool would
        # stay visibly missing, so a different request is refused instead.
        if (list(queued.get("tools") or []), bool(queued.get("assets"))) != (
            list(canonical["tools"]), bool(canonical["assets"])
        ):
            raise DecisionError(f"Another pull is already queued as {job_id}; retry after it finishes.")
    log_path = paths.engine_logs_dir(home) / f"job-{job_id}.log"
    document: dict[str, Any] = {
        "status": "STARTED",
        "job_id": job_id,
        "deduplicated": bool(job.get("deduplicated")),
        "log_path": str(log_path),
        "tools": list(canonical["tools"]),
        "assets": bool(canonical["assets"]),
    }
    try:
        (ensure or runner.ensure_engine)(home, db_path=db)
    except Exception as exc:  # noqa: BLE001 - the job is queued; the next call starts the Engine
        document["hint"] = (
            f"The job is queued, but the Engine did not start ({redaction.sanitize_exception(exc)}). "
            "It runs as soon as the Engine is running: agimaestro engine start."
        )
    return document


def _embeddings_set_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``embeddings.set`` payload: the provider, and the pinned model a ``local`` answer pulls.

    ``remote`` is the owner's own choice of the provider they configured (ADR 0021 §1): it takes no model, because the
    provider's record names it, and it is refused when no provider is configured. The program never selects it itself.
    """
    from agi_maestro import similarity

    _only_keys(FAMILY_EMBEDDINGS_SET, payload, ("provider", "model"))
    provider = str(payload.get("provider") or "").strip().lower()
    if provider not in similarity.PROVIDER_CHOICES:
        raise DecisionError(f"provider must be one of {', '.join(similarity.PROVIDER_CHOICES)}.")
    model = payload.get("model")
    if model is not None:
        if not isinstance(model, str) or not model.strip():
            raise DecisionError(
                "model must be a pinned Ollama model reference, like 'nomic-embed-text:latest'."
            )
        model = model.strip()
        if provider != "local":
            raise DecisionError(
                "model names the Ollama model a 'local' provider pulls; 'deterministic' and 'remote' take none."
            )
    return {"provider": provider, "model": model}


def _embeddings_set_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The provider, and for ``local`` the Ollama model it pulls if missing, or that it uses an installed one.

    The lines are the terminal's own consent text (``local_models.consent_lines``), so the confirmation says exactly
    what a ``yes`` in the terminal says. Whether the model is already installed is the pull's own verification
    (``cli.embedding_model_installed``): a model the program pulled and verified before is used as it is, nothing is
    downloaded again, and the commit makes the same check before it pulls (``cli._install_local``).
    """
    from agi_maestro import cli, embedding_settings, local_models, remote_embeddings

    with connect(Path(db_path)) as conn:
        current = embedding_settings.choice_document(conn)
    if canonical["provider"] == "remote":
        return _embeddings_set_remote_preview(Path(db_path), canonical, current, home=home)
    if canonical["provider"] == "deterministic":
        items = [
            _spend_item(
                "provider",
                "deterministic",
                "the deterministic method",
                "shingles over the normalized text of a finding; no model, no provider, no key, nothing downloaded",
                current["choice"],
                "deterministic",
            )
        ]
        warnings = ["Matching uses the deterministic method: no text of a finding leaves this machine."]
        return "Use the deterministic method for matching", items, warnings, CLASS_OFFMACHINE

    try:
        runtime, plan, model = cli.embedding_choice_plan(canonical["model"])
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc
    installed = cli.embedding_model_installed(runtime, model)
    lines = local_models.consent_lines(plan, model, runtime=runtime)
    items = [
        _spend_item(
            "provider",
            "local",
            "the local model provider",
            "matching uses a small local model; no text of a finding leaves this machine",
            current["choice"],
            "local",
        )
    ]
    if model is None:
        items.append(
            _spend_item(
                "model",
                "none",
                "no pinned model fits this machine",
                lines[0],
                "no model",
                "the deterministic method, with the reason recorded",
            )
        )
    else:
        items.append(
            _spend_item("runtime", "ollama", "the local runtime", lines[0], "as it is", "started or installed")
        )
        items.append(
            _download_item(
                _spend_item(
                    "model",
                    model.ref,
                    f"model {model.ref}",
                    (
                        f"already installed and verified against its pinned digest {model.digest}; "
                        "nothing is downloaded"
                        if installed
                        else f"from the Ollama registry: {model.size_bytes} bytes, {model.license}, "
                        f"pinned digest {model.digest}"
                    ),
                    "installed and verified" if installed else "not installed",
                    "used as it is" if installed else "pulled and verified",
                ),
                download=not installed,
                source="" if installed else "registry.ollama.ai",
                size_bytes=None if installed else model.size_bytes,
                digest=str(model.digest),
            )
        )
    warnings: list[str] = []
    if model is not None and not installed:
        warnings.append(
            "The model is pulled from the Ollama registry on this machine's loopback address; nothing is downloaded "
            "before this confirmation."
        )
    elif installed:
        warnings.append(
            "The model is already installed and verified against its pinned digest: nothing is downloaded, and the "
            "installed model is used as it is."
        )
    if not getattr(runtime, "loopback", True):
        warnings.append(
            f"The Ollama API is not on loopback ({runtime.reason}), so nothing is installed or pulled and matching "
            "falls back to the deterministic method."
        )
    if model is None:
        warnings.append(
            "No pinned model fits this machine's memory and free disk, so matching falls back to the deterministic "
            "method; the choice is still recorded as local."
        )
    title = (
        f"Use the local model provider ({model.ref})" if model is not None else "Use the local model provider"
    )
    return title, items, warnings, CLASS_OFFMACHINE


def _embeddings_set_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``cli.apply_embedding_choice``: the install, the pull when the model is missing, then the recorded choice.

    The pull is skipped when the model is already installed and verified against its pinned digest, which is the
    check the preview made, so the confirmation's "nothing is downloaded" stays true (ADR 0016 §4).
    """
    from agi_maestro import cli, embedding_settings, remote_embeddings

    if str(canonical["provider"]) == "remote":
        return _embeddings_set_remote_commit(
            db_path,
            canonical,
            actor=actor,
            jsonl_path=jsonl_path,
            app_home=app_home,
            ensure=ensure,
            engine_control=engine_control,
        )
    with connect(Path(db_path)) as conn:
        previous = embedding_settings.choice_document(conn)
        record = remote_embeddings.read_record()
        interchangeable = bool(
            record is not None and remote_embeddings.recorded_interchangeable(conn, record)
        )
    try:
        document = cli.apply_embedding_choice(
            Path(db_path), str(canonical["provider"]), model=canonical.get("model")
        )
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc
    answer: dict[str, Any] = dict(document)
    # The change back from the remote provider to the local model needs the local model's own vectors when the two
    # are separate models: the cache the remote filled is not the local model's (ADR 0021 §4).
    if record is not None and _reembed_needed(
        previous,
        str(document.get("provider") or ""),
        str(document.get("model") or ""),
        record=record,
        interchangeable=interchangeable,
    ):
        answer.update(
            _enqueue_reembed(
                Path(db_path),
                provider=str(document.get("provider") or ""),
                model=str(document.get("model") or ""),
                app_home=app_home,
                ensure=ensure,
            )
        )
    return answer


# --- embeddings.provider_set and embeddings.provider_remove (ADR 0021 §2) ---------------------------------------------

def _embeddings_set_remote_preview(
    db_path: Path,
    canonical: Mapping[str, Any],
    current: Mapping[str, Any],
    *,
    home: Path | None = None,
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The provider the owner configured, what one audit sends and what a change re-embeds (ADR 0021 §1, §4).

    The choice is the owner's own: the program never selects ``remote`` itself. A provider that is not configured is
    refused before the password is asked, and so is a key file that is gone. The confirmation names the provider, its
    model and its host, the texts one audit would send and the re-embed a change of model needs.
    """
    from agi_maestro import embedding_settings, remote_embeddings

    record = remote_embeddings.read_record()
    if record is None:
        raise DecisionError(
            "No remote embedding provider is configured: add one in Settings -> Embeddings first."
        )
    data_home = Path(home) if home is not None else _home_of(db_path)
    if not remote_embeddings.key_present(data_home, record.name):
        raise DecisionError(
            f"The key file of {record.provider_name} is missing: add the provider again with its key."
        )
    items = [
        _send_item(
            "provider",
            record.provider_name,
            f"provider {record.provider_name}",
            f"{record.model} at {record.host} (preset {record.preset})",
            before=str(current.get("choice") or ""),
            after="remote",
            provider=record.provider_name,
            model=record.model,
            host=record.host,
            preset=record.preset,
        )
    ]
    warnings = [
        "From now on a finding's text — its title, its check, its file and a redacted snippet — leaves this machine "
        "for this provider. The repository path, the machine's paths and your user name are masked first, and a "
        "project set to `never` sends nothing.",
        "The key is never shown, logged or put in a card: it stays in its own file, readable by you only.",
    ]
    with connect(Path(db_path)) as conn:
        plan = remote_embeddings.reembed_plan(
            conn,
            remote_embeddings.RemoteEmbeddingProvider(record, "", conn=None, count=False),
            data_dir=data_home,
        )
        estimate = remote_embeddings.audit_estimate(conn, data_dir=data_home)
    if plan["texts"]:
        items.append(
            _spend_item(
                "reembed",
                "embeddings_reembed",
                "the stored findings re-embedded",
                f"{plan['findings']} finding(s), {plan['texts']} text(s), {plan['requests']} request(s) of "
                f"{record.daily_limit} a day",
                "the previous model's vectors",
                "this provider's vectors",
            )
        )
        warnings.append(
            "Vectors of different models are never compared, so the stored findings of the open and recently decided "
            "runs are re-embedded as an Engine job."
        )
    items.append(
        _spend_item(
            "estimate",
            "one audit",
            "what one audit's matching sends",
            f"{estimate['texts']} text(s), {estimate['characters']} character(s), about {estimate['tokens']} "
            f"token(s), {estimate['requests']} request(s) ({estimate['source']})",
            "nothing",
            "counted against the daily limit",
        )
    )
    return f"Use the remote embedding provider {record.provider_name}", items, warnings, CLASS_OFFMACHINE


def _embeddings_set_remote_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Record the owner's ``remote`` answer, and re-embed when the model changed (ADR 0021 §1, §4)."""
    from agi_maestro import cli, embedding_settings, remote_embeddings

    record = remote_embeddings.read_record()
    if record is None:
        raise DecisionError(
            "No remote embedding provider is configured: add one in Settings -> Embeddings first."
        )
    with connect(Path(db_path)) as conn:
        previous = embedding_settings.choice_document(conn)
        interchangeable = remote_embeddings.recorded_interchangeable(conn, record)
    try:
        document = cli.apply_embedding_choice(Path(db_path), "remote")
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc
    answer: dict[str, Any] = {
        **document,
        "status": "SET",
        "provider": record.provider_name,
        "model": record.model,
        "host": record.host,
        "decided_by": actor,
    }
    if _reembed_needed(
        previous, record.provider_name, record.model, record=record, interchangeable=interchangeable
    ):
        answer.update(
            _enqueue_reembed(
                Path(db_path),
                provider=record.provider_name,
                model=record.model,
                app_home=app_home,
                ensure=ensure,
            )
        )
    else:
        answer["reembed"] = {
            "queued": False,
            "reason": (
                "the provider is interchangeable with the local model, so the cache is shared and nothing is "
                "re-embedded"
                if interchangeable
                else "the provider and the model did not change"
            ),
        }
    return answer


def _reembed_needed(
    previous: Mapping[str, Any],
    provider: str,
    model: str,
    *,
    record: Any = None,
    interchangeable: bool = False,
) -> bool:
    """Whether a change to ``provider``/``model`` needs the re-embed job (ADR 0021 §4).

    Nothing to do when the provider and the model are the ones that already served, and nothing to do when the two
    are the measured interchangeable pair: the cache is shared, so the vectors the old one wrote are the new one's.
    Every other change re-embeds, because vectors of different models are never compared — including the change back
    from the remote provider to the local model, which needs the local model's own vectors when the two are separate.
    """
    from agi_maestro import similarity

    if str(previous.get("provider") or "") == str(provider) and str(previous.get("model") or "") == str(model):
        return False
    if not interchangeable or record is None:
        return True
    pair = {str(previous.get("provider") or ""), str(provider)}
    return pair != {str(record.provider_name), similarity.PROVIDER_OLLAMA}


def _enqueue_reembed(
    db_path: Path,
    *,
    provider: str,
    model: str,
    app_home: Path | None,
    ensure: Any = None,
) -> dict[str, Any]:
    """Queue the ``embeddings_reembed`` job a provider or model change needs, and answer its id and its log."""
    from agi_maestro import paths, redaction, remote_embeddings
    from agi_maestro.engine import runner

    home = Path(app_home) if app_home is not None else _home_of(db_path)
    try:
        job = remote_embeddings.enqueue_reembed(
            db_path, provider=str(provider), model=str(model), trigger="gui"
        )
    except Exception as exc:  # noqa: BLE001 - a job that cannot be queued never fails the decision
        return {"reembed": {"queued": False, "reason": redaction.sanitize_exception(exc)}}
    job_id = str(job["job_id"])
    document: dict[str, Any] = {
        "reembed": {
            "queued": True,
            "job_id": job_id,
            "deduplicated": bool(job.get("deduplicated")),
            "log_path": str(paths.engine_logs_dir(home) / f"job-{job_id}.log"),
        }
    }
    try:
        (ensure or runner.ensure_engine)(home, db_path=db_path)
    except Exception as exc:  # noqa: BLE001 - the job is queued; the next call starts the Engine
        document["reembed"]["hint"] = (
            f"The job is queued, but the Engine did not start ({redaction.sanitize_exception(exc)}). "
            "It runs as soon as the Engine is running: agimaestro engine start."
        )
    return document


def _embeddings_provider_set_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``embeddings.provider_set`` payload: the provider's record and its key (ADR 0021 §2).

    The key is part of the payload because the owner types it here, which is why the family is a secret one and is
    never proposed as a card. The record is validated by ``remote_embeddings.build_record`` — the same function the
    commit writes — so a preset, an address or a limit the program refuses is refused before the password is asked.

    The canonical payload holds only the fields the decision uses: the resolved address and model, never the account
    id the preset's address was built from, and never the derived ``provider``/``host`` the answer carries. The commit
    validates the canonical payload again, so a derived field here would be refused as an unknown key.
    """
    from agi_maestro import remote_embeddings

    _only_keys(
        FAMILY_EMBEDDINGS_PROVIDER_SET,
        payload,
        ("name", "preset", "model", "base_url", "account", "daily_limit", "key"),
    )
    key = payload.get("key")
    if not isinstance(key, str) or not key.strip():
        raise DecisionError("key must be the provider's API key.")
    try:
        record = remote_embeddings.build_record(
            name=payload.get("name"),
            preset=payload.get("preset"),
            model=payload.get("model"),
            base_url=payload.get("base_url"),
            account=payload.get("account"),
            daily_limit=payload.get("daily_limit"),
        )
    except remote_embeddings.RemoteEmbeddingError as exc:
        raise DecisionError(str(exc)) from exc
    return {
        "name": record.name,
        "preset": record.preset,
        "base_url": record.base_url,
        "model": record.model,
        "daily_limit": int(record.daily_limit),
        "key": key.strip(),
    }


def _embeddings_provider_set_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str, dict[str, Any]]:
    """Embed the two probe texts, name the vector's size and the time, and measure the interchangeability.

    Nothing is stored: the probe's provider has no connection, so no usage row is written and no vector is cached, and
    the calibration's answer is the plan the commit records (ADR 0021 §2, §4). The confirmation names the provider, the
    probe's result, what one audit would send and whether the local model backs it up.
    """
    from agi_maestro import remote_embeddings

    record = remote_embeddings.RemoteRecord(
        name=str(canonical["name"]),
        preset=str(canonical["preset"]),
        base_url=str(canonical["base_url"]),
        model=str(canonical["model"]),
        daily_limit=int(canonical["daily_limit"]),
    )
    key = str(canonical["key"])
    probe = remote_embeddings.probe(record, key)
    if not probe["ok"]:
        raise DecisionError(
            f"The provider did not embed the two probe texts: {probe['error'] or 'no reason given'}"
        )
    items: list[dict[str, Any]] = [
        _send_item(
            "provider",
            record.provider_name,
            f"provider {record.provider_name}",
            f"{record.model} at {record.host} (preset {record.preset}, {record.daily_limit} request(s) a day)",
            before="not configured",
            after="configured",
            provider=record.provider_name,
            model=record.model,
            host=record.host,
            preset=record.preset,
            daily_limit=int(record.daily_limit),
        ),
        _spend_item(
            "probe",
            "two probe texts",
            "the probe",
            f"{probe['vector_size']} dimensions, {probe['requests']} request(s)",
            "not tested",
            "tested",
        ),
    ]
    with connect(Path(db_path)) as conn:
        estimate = remote_embeddings.audit_estimate(conn, data_dir=home)
        plan = remote_embeddings.reembed_plan(
            conn,
            remote_embeddings.RemoteEmbeddingProvider(record, "", conn=None, count=False),
            data_dir=home,
        )
        # The local model is the one the consent path recorded and verified, read from this database: a model chosen
        # again from this machine's memory and free disk is not the one the measurement is about.
        measurement = _calibration(record, key, conn=conn)
    cost = remote_embeddings.cost_estimate(record, estimate)
    items.append(
        _spend_item(
            "estimate",
            "one audit",
            "what one audit's matching sends",
            f"{estimate['texts']} text(s), {estimate['characters']} character(s), about {cost['tokens']} token(s), "
            f"{cost['requests']} request(s) of {cost['daily_limit']} a day ({estimate['source']})",
            "nothing",
            "counted against the daily limit",
        )
    )
    if measurement is not None:
        # Only the verdict is an item: the cosine itself is a live measurement of this moment, like the probe's time,
        # so it is a warning the preview token does not hash. A provider whose vectors are not bit-identical between
        # the preview and the commit would otherwise answer `409 state_changed` for a state that did not move.
        items.append(
            _spend_item(
                "interchangeable",
                "the local model",
                "the local model's backup",
                (
                    f"the 20 calibration texts score at least {remote_embeddings.INTERCHANGEABLE_MIN_COSINE} with "
                    "both, so the two are interchangeable and back each other up"
                    if measurement["interchangeable"]
                    else f"the 20 calibration texts do not all reach "
                    f"{remote_embeddings.INTERCHANGEABLE_MIN_COSINE} with both, so the two are separate models and "
                    "there is no backup"
                ),
                "not measured",
                "interchangeable" if measurement["interchangeable"] else "separate models",
            )
        )
    warnings = [
        "From now on a finding's text — its title, its check, its file and a redacted snippet — leaves this machine "
        "for this provider. The repository path, the machine's paths and your user name are masked first, and a "
        "project set to `never` sends nothing.",
        "The key is written to its own file, readable by you only; it is never shown, logged or put in a card.",
        # The probe's time is a measurement of this moment, not a fact of the decision: it is a warning, which the
        # preview token does not hash, so a commit a moment later is not refused as a changed state.
        f"The probe answered in {probe['latency_ms']} ms.",
    ]
    if measurement is not None:
        # The measured cosine is a live measurement too, for the reason the probe's time is one.
        warnings.append(
            f"The 20 calibration texts score as low as {measurement['min_cosine']} with both providers "
            f"(interchangeable at {measurement['threshold']})."
        )
    if plan["texts"]:
        warnings.append(
            f"The stored findings of the open and recently decided runs are re-embedded as an Engine job: "
            f"{plan['findings']} finding(s), {plan['texts']} text(s), {plan['requests']} request(s)."
        )
    if measurement is not None and not measurement["interchangeable"]:
        warnings.append(
            "The local model is not a backup for this provider: a failure or the daily limit falls back to the "
            "deterministic method for that run."
        )
    plan_document = {
        "record": record.document(),
        "probe": probe,
        "estimate": estimate,
        "cost": cost,
        "interchangeable": bool(measurement["interchangeable"]) if measurement else False,
        "measurement": measurement,
        "reembed": {"findings": plan["findings"], "texts": plan["texts"], "requests": plan["requests"]},
    }
    return (
        f"Add the remote embedding provider {record.provider_name}",
        items,
        warnings,
        CLASS_OFFMACHINE,
        plan_document,
    )


def _calibration(record: Any, key: str, *, conn: Any = None) -> dict[str, Any] | None:
    """The interchangeability measurement, when the remote model is the local pinned model's family (ADR 0021 §4).

    It is measured, never assumed: the 20 calibration texts are embedded with both providers, and the two are
    interchangeable only when every pair's cosine is at least 0.99. A local provider that is not available is no
    measurement at all, and the answer says so by answering ``None``. ``conn`` is the database the local provider is
    chosen from: with it, the model the consent path recorded and verified is the one measured, instead of a model
    chosen again from this machine's memory and free disk.
    """
    from agi_maestro import remote_embeddings, similarity

    local, _notice = similarity.provider_for_choice(similarity.PROVIDER_LOCAL, conn=conn)
    if str(getattr(local, "name", "")) != similarity.PROVIDER_OLLAMA:
        return None
    if not remote_embeddings.same_family(record.model, str(getattr(local, "model", ""))):
        return None
    remote = remote_embeddings.RemoteEmbeddingProvider(record, key, conn=None, count=False)
    return remote_embeddings.measure_interchangeability(local, remote)


def _embeddings_provider_set_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
    plan: Any = None,
) -> dict[str, Any]:
    """Write the key file, the record and the measurement, select the provider and re-embed (ADR 0021 §2, §4).

    The key is written first, so a record never names a provider whose key is not there; the record goes through
    ``config_edit`` (the Critical settings path's writer, with its read-back check) and never holds the key. The
    measurement the preview made is recorded, so the backup is a stored fact, and every earlier measurement of this
    provider is forgotten first: a provider added again with another address or another model is not the one the old
    row measured. The answer names the provider, its host and the key file — never the key.

    The re-embed job is queued only when the change needs it: a provider measured interchangeable with the local model
    shares the cache, so the vectors the local model wrote are its own and nothing is re-embedded (ADR 0021 §4).
    """
    from agi_maestro import embedding_settings, remote_embeddings

    home = Path(app_home) if app_home is not None else _home_of(db_path)
    record = remote_embeddings.RemoteRecord(
        name=str(canonical["name"]),
        preset=str(canonical["preset"]),
        base_url=str(canonical["base_url"]),
        model=str(canonical["model"]),
        daily_limit=int(canonical["daily_limit"]),
    )
    try:
        written = remote_embeddings.write_key(home, record.name, str(canonical["key"]))
        remote_embeddings.write_record(record)
    except (remote_embeddings.RemoteEmbeddingError, OSError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc
    measurement = (plan or {}).get("measurement") if isinstance(plan, Mapping) else None
    interchangeable = bool((measurement or {}).get("interchangeable")) if measurement else False
    with connect(Path(db_path)) as conn:
        previous = embedding_settings.choice_document(conn)
        remote_embeddings.forget_interchangeability(conn, record.name)
        if isinstance(measurement, Mapping):
            remote_embeddings.record_interchangeability(conn, measurement)
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
        document = embedding_settings.choice_document(conn)
    answer: dict[str, Any] = {
        **document,
        "status": "SET",
        "provider": record.provider_name,
        "model": record.model,
        "host": record.host,
        "key_path": str(written["path"]),
        "restricted": bool(written["restricted"]),
        "interchangeable": interchangeable,
        "decided_by": actor,
    }
    if _reembed_needed(
        previous, record.provider_name, record.model, record=record, interchangeable=interchangeable
    ):
        answer.update(
            _enqueue_reembed(
                Path(db_path),
                provider=record.provider_name,
                model=record.model,
                app_home=home,
                ensure=ensure,
            )
        )
    else:
        answer["reembed"] = {
            "queued": False,
            "reason": (
                "the provider is interchangeable with the local model, so the cache is shared and nothing is "
                "re-embedded"
                if interchangeable
                else "the provider and the model did not change"
            ),
        }
    return answer


def _embeddings_provider_remove_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``embeddings.provider_remove`` payload: the command takes no argument."""
    _only_keys(FAMILY_EMBEDDINGS_PROVIDER_REMOVE, payload, ())
    return {}


def _embeddings_provider_remove_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The provider removed, its key file deleted and the choice returned to ``local`` (ADR 0021 §5)."""
    from agi_maestro import embedding_settings, remote_embeddings

    record = remote_embeddings.read_record()
    if record is None:
        raise DecisionError("No remote embedding provider is configured, so there is nothing to remove.")
    data_home = Path(home) if home is not None else _home_of(db_path)
    with connect(Path(db_path)) as conn:
        current = embedding_settings.choice_document(conn)
    items = [
        _send_item(
            "provider",
            record.provider_name,
            f"provider {record.provider_name}",
            f"{record.model} at {record.host}",
            before="configured",
            after="removed",
            provider=record.provider_name,
            model=record.model,
            host=record.host,
        ),
        _send_item(
            "key",
            "the key file",
            "the key file",
            f"{remote_embeddings.key_path(data_home, record.name)} is deleted",
            before="present" if remote_embeddings.key_present(data_home, record.name) else "absent",
            after="deleted",
        ),
        _spend_item(
            "choice",
            "the embedding provider",
            "the stored choice",
            "matching returns to the local model, and to the deterministic method when it is not available",
            str(current.get("choice") or ""),
            "local",
        ),
    ]
    warnings = [
        "The provider's vectors stay in the cache and are never read again: the key is gone and the record is gone.",
        "Nothing of a finding's text leaves this machine for this provider from now on.",
    ]
    return f"Remove the remote embedding provider {record.provider_name}", items, warnings, CLASS_OFFMACHINE


def _embeddings_provider_remove_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Delete the key file and the record, and return the choice to ``local`` (ADR 0021 §5).

    The local model needs its own vectors when the two were separate models: the cache the remote filled is not the
    local model's, so the re-embed job is queued for it (ADR 0021 §4). A provider measured interchangeable with the
    local model shares the cache, so nothing is re-embedded.
    """
    from agi_maestro import embedding_settings, remote_embeddings

    home = Path(app_home) if app_home is not None else _home_of(db_path)
    record = remote_embeddings.read_record()
    if record is None:
        raise DecisionError("No remote embedding provider is configured, so there is nothing to remove.")
    with connect(Path(db_path)) as conn:
        interchangeable = remote_embeddings.recorded_interchangeable(conn, record)
    key_removed = remote_embeddings.remove_key(home, record.name)
    try:
        record_removed = remote_embeddings.remove_record()
    except (remote_embeddings.RemoteEmbeddingError, OSError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc
    with connect(Path(db_path)) as conn:
        embedding_settings.write_choice(conn, "local")
        conn.commit()
        document = embedding_settings.choice_document(conn)
    answer: dict[str, Any] = {
        **document,
        "status": "REMOVED",
        "provider": record.provider_name,
        "model": record.model,
        "key_removed": bool(key_removed),
        "record_removed": bool(record_removed),
        "decided_by": actor,
    }
    if not interchangeable:
        answer.update(
            _enqueue_reembed(
                Path(db_path),
                provider=str(document.get("provider") or ""),
                model=str(document.get("model") or ""),
                app_home=home,
                ensure=ensure,
            )
        )
    return answer


def _engine_install_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``engine.install`` payload: whether the GUI shortcut is created too."""
    _only_keys(FAMILY_ENGINE_INSTALL, payload, ("shortcut",))
    shortcut = payload.get("shortcut")
    if shortcut is not None and not isinstance(shortcut, bool):
        raise DecisionError("shortcut must be true or false.")
    return {"shortcut": shortcut is True}


def _engine_install_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The platform mechanism, the entry it creates, the environment names it keeps and the GUI shortcut.

    The plan is the command's own (``osplatform.autostart_plan``), so the confirmation names the task name or the unit
    file, the exact command and the data directory. The environment is named by its variable names, never by its
    values, and the Windows environment file by its path, never by its contents. The shortcut item appears only where
    a launcher is created: macOS creates none, and a warning names the command to run instead. A redirected data
    directory is the command's own refusal, before the password is asked.
    """
    from agi_maestro import cli, osplatform

    data_home = Path(home) if home is not None else _home_of(db_path)
    redirected = cli._data_dir_redirect(data_home)
    if redirected is not None:
        raise DecisionError(
            "The data directory is redirected, so an autostart entry would not see it; "
            "run AGI Maestro from a normal terminal."
        )
    entry = osplatform.autostart_entry(data_home)
    plan = osplatform.autostart_plan(entry)
    launcher_plan = osplatform.gui_launcher_plan(osplatform.gui_launcher_entry(data_home))
    kept = ", ".join(sorted(entry.environment)) or "none"
    items = [
        _spend_item(
            "platform",
            str(plan.get("platform")),
            f"the {plan.get('platform')} mechanism",
            _autostart_mechanism(plan),
            "not registered",
            "registered",
        ),
        _spend_item(
            "entry",
            str(plan.get("entry")),
            f"entry {plan.get('entry')}",
            "the exact command: " + _command_text(plan.get("command")),
            "not registered",
            "registered",
        ),
        _spend_item(
            "environment",
            "environment",
            "the environment the entry keeps",
            f"the names it keeps: {kept}; the values are never shown",
            "the login session's",
            "the entry's own",
        ),
    ]
    launcher_path = launcher_plan.get("path")
    if canonical["shortcut"] and launcher_path:
        # The item names a launcher that is created: macOS creates none, and the warning below says so instead.
        items.append(
            _spend_item(
                "shortcut",
                "gui",
                "the GUI shortcut",
                f"a launcher at {launcher_path}",
                "not created",
                "created",
            )
        )
    warnings = [
        "The Engine starts at every login from now on; `agimaestro engine uninstall` removes the entry.",
        "The Engine is started when the entry is registered.",
    ]
    registered = osplatform.autostart_status(entry)
    if registered.get("other_installation"):
        warnings.insert(
            0,
            f"This computer's login entry belongs to another installation ({registered.get('home')}): installing "
            "replaces it, and that installation no longer starts at login.",
        )
    if canonical["shortcut"] and not launcher_path:
        warnings.append(
            "This platform creates no launcher: run " + _command_text(launcher_plan.get("command")) + " instead."
        )
    if plan.get("platform") == "windows":
        warnings.append(
            "The old weekly task (\\AGIMaestro\\Weekly) is removed once the new entry is registered, so a failed "
            "install leaves it in place."
        )
    else:
        warnings.append(
            "A running Engine the service manager does not own is stopped, and the Engine the entry starts takes "
            "over: the install never leaves two Engines running."
        )
    if plan.get("linger"):
        warnings.append(f"Optional: {plan['linger']}")
    return f"Install the Engine at login ({plan.get('platform')})", items, warnings, CLASS_OFFMACHINE


def _command_text(command: Any) -> str:
    """One argv as the confirmation shows it: the command line the platform will run."""
    import subprocess

    return subprocess.list2cmdline([str(part) for part in command or []])


def _engine_install_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``cli.install_engine_autostart``: the entry, the launcher and the Engine (ADR 0015 §9).

    The request is served by the very Engine the install stops on Linux and macOS, so the family passes
    ``wait_stop=False``: the entry is installed whole first, and the restart goes to the helper
    ``engine.restart`` uses, which starts the entry the install just registered once this one has gone away. The
    answer reaches the browser before the Engine stops, and the platform entry is written even though it does. The
    stop, the restart and the start are the API's own ``engine_control`` and ``ensure`` seams, so a test drives them
    without a process.
    """
    from agi_maestro import cli, osplatform

    if app_home is None:
        raise DecisionError("Installing the Engine needs the data directory.")
    home = Path(app_home)
    entry = osplatform.autostart_entry(home)
    plan = osplatform.autostart_plan(entry)
    try:
        document = cli.install_engine_autostart(
            entry,
            plan,
            home=home,
            db_path=Path(db_path),
            create_launcher=bool(canonical["shortcut"]),
            wait_stop=False,
            engine_control=engine_control,
            ensure=ensure,
        )
    except (RuntimeError, ValueError, OSError) as exc:
        raise DecisionError(str(exc)) from exc
    if document.get("status") == "UNSUPPORTED":
        # The command's own refusal: the platform cannot register the entry, and nothing was installed.
        raise DecisionError(
            f"The Engine cannot be installed on this platform: {document['autostart'].get('reason')}"
        )
    return document


def _engine_uninstall_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``engine.uninstall`` payload: the family takes no argument."""
    _only_keys(FAMILY_ENGINE_UNINSTALL, payload, ())
    return {}


def _engine_uninstall_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The platform mechanism, the entry it removes, the GUI shortcut and the stop.

    The entry is named by its task name or unit file, never by the environment file's contents; on Windows the
    environment file the install wrote stays in the data directory, and the confirmation says so.
    """
    from agi_maestro import osplatform
    from agi_maestro.tray import core as tray_core

    data_home = Path(home) if home is not None else _home_of(db_path)
    entry = osplatform.autostart_entry(data_home)
    registered = osplatform.autostart_status(entry)
    if registered.get("other_installation"):
        # A computer has one login entry; another installation's is not this one's to remove (ADR 0026 §1).
        raise DecisionError(
            f"This computer's login entry belongs to another installation ({registered.get('home')}), so there is "
            "nothing to remove here. Stop this installation's Engine with the stop button."
        )
    plan = osplatform.autostart_plan(entry)
    launcher_plan = osplatform.gui_launcher_plan(osplatform.gui_launcher_entry(data_home))
    items = [
        _spend_item(
            "platform",
            str(plan.get("platform")),
            f"the {plan.get('platform')} mechanism",
            f"the entry {plan.get('entry')} is removed from it",
            "registered",
            "removed",
        ),
        _spend_item(
            "entry",
            str(plan.get("entry")),
            f"entry {plan.get('entry')}",
            "the autostart entry `engine install` created",
            "registered",
            "removed",
        ),
        _spend_item(
            "shortcut",
            "gui",
            "the GUI shortcut",
            (
                f"the launcher at {launcher_plan.get('path')} is removed"
                if launcher_plan.get("path")
                else "none on this platform"
            ),
            "created",
            "removed",
        ),
        _spend_item(
            "tray",
            "tray",
            "the notification-area icon",
            "the running icon closes" if tray_core.tray_supported() else "none on this platform",
            "shown",
            "closed",
        ),
        _spend_item(
            "engine",
            "stop",
            "the Engine stops",
            "it finishes its running jobs first; their leases expire and the next Engine adopts or requeues them",
            "running",
            "stopped",
        ),
    ]
    warnings = [
        "The GUI stops with the Engine: it comes back only from the terminal (`agimaestro engine start`).",
    ]
    if plan.get("platform") == "windows":
        warnings.append(
            f"The environment file the install wrote ({plan.get('env_file')}) stays in the data directory; its "
            "contents are never shown."
        )
    return f"Remove the Engine's autostart entry ({plan.get('platform')})", items, warnings, CLASS_OFFMACHINE


def _engine_uninstall_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``cli.uninstall_engine_autostart``: the entry, the launcher and the stop (ADR 0015 §9).

    The request is served by the very Engine the removal stops, so the family passes ``wait_stop=False``: the entry
    and the launcher are removed whole first, and the stop is written without waiting, exactly as ``engine.stop``
    does, so the answer reaches the browser before the Engine stops. The stop is the API's own ``engine_control``
    seam, so a test drives it without a process.
    """
    from agi_maestro import cli, osplatform

    if app_home is None:
        raise DecisionError("Removing the Engine's autostart entry needs the data directory.")
    home = Path(app_home)
    entry = osplatform.autostart_entry(home)
    try:
        return cli.uninstall_engine_autostart(
            entry, home=home, wait_stop=False, engine_control=engine_control
        )
    except (RuntimeError, ValueError, OSError) as exc:
        raise DecisionError(str(exc)) from exc


def _mcp_register_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``mcp.register`` payload: the client program and the name its record is registered under.

    The ``generic`` client is refused: its whole point is showing the token once for the owner to copy, and the GUI
    never shows a secret (ADR 0019 §2.4), so that one registration stays in the terminal.
    """
    from agi_maestro import mcp_auth

    _only_keys(FAMILY_MCP_REGISTER, payload, ("client", "name"))
    client = str(payload.get("client") or "").strip()
    if client not in mcp_auth.REGISTERABLE_KINDS:
        raise DecisionError(
            f"client must be one of {', '.join(mcp_auth.REGISTERABLE_KINDS)}, not {client or '(none)'}."
        )
    if client == "generic":
        raise DecisionError(
            "The `generic` client's token is shown once for you to copy, and the GUI never shows a secret: run "
            "`agimaestro mcp register --client generic` in a terminal."
        )
    name = payload.get("name")
    if name is not None:
        if not isinstance(name, str) or not name.strip():
            raise DecisionError("name must be the client record's name.")
        name = name.strip()
        if not SAFE_ID_PATTERN.match(name):
            raise DecisionError(
                "name must be a client name of letters, digits, dots, colons, slashes, dashes or underscores."
            )
    return {"client": client, "name": name}


def _mcp_register_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The client program, the configuration file it writes into, and that a bearer token is created there.

    The plan is the command's own (``cli.mcp_registration_plan``), built with the ``<token>`` placeholder, so the
    confirmation names the file another program's configuration is edited in — a path where the program knows one —
    and never the token. A client whose own CLI is not on this machine is the command's own refusal.
    """
    from agi_maestro import cli, mcp_auth

    data_home = Path(home) if home is not None else _home_of(db_path)
    kind = str(canonical["client"])
    try:
        plan = cli.mcp_registration_plan(kind, canonical.get("name"), app_home=data_home)
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc
    writes = str(plan["will_write"])
    items = [
        _spend_item(
            "client",
            kind,
            f"the {kind} program",
            f"registered as '{plan['server_name']}' under the name '{plan['name']}'",
            "not registered",
            "registered",
        ),
        _spend_item(
            "config",
            writes,
            "the configuration it writes into",
            f"{writes}, which belongs to another program",
            "unchanged",
            "one entry added",
        ),
        _spend_item(
            "token",
            "token",
            "a bearer token",
            f"a token is created and written there as {mcp_auth.ENV_TOKEN}; the token is never shown",
            "no token",
            "one token, written into the configuration",
        ),
    ]
    commands = list((plan.get("plan") or {}).get("commands") or [])
    if commands:
        items.append(
            _spend_item(
                "command",
                "commands",
                "the client's own commands",
                "; ".join(_command_text(argv) for argv in commands),
                "no entry",
                "the entry replaced",
            )
        )
    warnings = [
        "Registering a name that is already active rotates it: the previous token stops working at once.",
        "The token is never shown, here or in any answer: the GUI cannot read it back.",
    ]
    return f"Register the {kind} MCP client as '{plan['server_name']}'", items, warnings, CLASS_OFFMACHINE


def _mcp_register_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``cli.register_mcp_client``: the token and the client's configuration, with the token dropped from the answer."""
    from agi_maestro import cli

    if app_home is None:
        raise DecisionError("Registering an MCP client needs the data directory.")
    try:
        document = cli.register_mcp_client(
            str(canonical["client"]),
            canonical.get("name"),
            app_home=Path(app_home),
            db_path=Path(db_path),
        )
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc
    # The answer never carries a secret (ADR 0019 §2.4): the token is written into the client's configuration and
    # nowhere else.
    document.pop("token", None)
    return document


def _mcp_revoke_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``mcp.revoke`` payload: the name whose token stops working."""
    _only_keys(FAMILY_MCP_REVOKE, payload, ("name",))
    name = str(payload.get("name") or "").strip()
    if not name:
        raise DecisionError("name must be the MCP client's name.")
    if not SAFE_ID_PATTERN.match(name):
        raise DecisionError(
            "name must be a client name of letters, digits, dots, colons, slashes, dashes or underscores."
        )
    return {"name": name}


def _mcp_revoke_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """Which token stops working: the client, its programs and the ids of the rows that are revoked.

    A name with no active row is ``400 invalid``: there is no token to revoke, and the confirmation would claim one.
    The token itself is never named — its row's id is, which is what the program records.
    """
    from agi_maestro import mcp_auth

    name = str(canonical["name"])
    db = Path(db_path)
    kinds = mcp_auth.active_client_kinds(db, name)
    if not kinds:
        raise DecisionError(f"No active MCP client is named '{name}'; there is no token to revoke.")
    active = [
        row
        for row in mcp_auth.list_clients(db)
        if str(row.get("name")) == name and not row.get("revoked_at")
    ]
    ids = ", ".join(str(row.get("client_id")) for row in active) or "(none)"
    items = [
        _spend_item(
            "client",
            name,
            f"the MCP client '{name}'",
            f"registered as {', '.join(kinds)}",
            "active",
            "revoked",
        ),
        _spend_item(
            "token",
            "token",
            "the client's bearer token",
            f"{len(active)} active token(s) stop working at once ({ids}); the token itself is never shown",
            "working",
            "refused",
        ),
    ]
    warnings = [
        "Revoking cannot be undone: registering the name again issues a new token.",
    ]
    if not all(kind in ("generic", "advisor-session") for kind in kinds):
        warnings.append(
            f"The client's configuration still carries an '{mcp_auth.DEFAULT_CLIENT_NAME}' entry; "
            f"`agimaestro mcp revoke --client {name} --remove-config` removes it."
        )
    return f"Revoke the MCP client '{name}'", items, warnings, CLASS_OFFMACHINE


def _mcp_revoke_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``cli.revoke_mcp_client``: the token stops working at once (ADR 0013 §4)."""
    from agi_maestro import cli

    try:
        return cli.revoke_mcp_client(str(canonical["name"]), db_path=Path(db_path))
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc


# --- the repository's code and runtime (ADR 0019 §2.1, part 6b) -------------------------------------------------------
#
# `context set`/`remove`/`check`, `runtime add`/`remove`/`exposure` and `bench run` are human-only in the terminal: an
# interactive terminal plus a typed confirmation. The GUI's confirmation plus the GUI password replaces that gate for
# the GUI path only (ADR 0019 §2.1); the terminal keeps its gate. Each family runs the function the command runs after
# its own confirmation — `cli.save_runtime_context`, `cli.remove_runtime_context`, `cli.check_runtime_context`,
# `runtime_signals.add_source`, `runtime_signals.remove_source`, `runtime_signals.set_exposure` and
# `cli.measure_benchmarks` — so the effect is the terminal's, and no family reimplements it. `context check` and
# `bench run` start the repository's own code, which can take minutes, so each runs as an Engine job (`context_check`,
# `bench_run`) and the request answers the job's id and its log.
#
# `runtime pull`, `weekly`, `recover` and `verify-backup` are Routine (ADR 0019 §2.2): the session and a confirmation,
# never the password. Each runs `runtime_signals.pull_project_sources`, `cli.run_all_schedules_now`,
# `cli.run_recovery` and `cli.verify_backup_document`.
#
# **No secret in an answer.** An environment value never appears: the previews name the environment's variable names,
# never a value. A `command:` runtime source is named with its exact argv, because that argv runs on this computer at
# every pull, and the item that names it says so (`runs_on_host`).

# The fields `context set` takes: exactly the flags it takes, under the names the GUI sends them.
CONTEXT_FIELDS: tuple[str, ...] = (
    "compose",
    "service",
    "image",
    "argv",
    "port",
    "ready_path",
    "start_timeout",
    "env",
)
# The runtime source kinds `runtime add` takes (`runtime_signals.SOURCE_KINDS`).
RUNTIME_SOURCE_KINDS: tuple[str, ...] = ("docker", "file", "command")
# The sentence a sandbox start's confirmation carries (ADR 0017 §1).
SANDBOX_SENTENCE = (
    "The repository's code will run inside the container sandbox: an internal network with no internet or host "
    "access, no published port."
)


def _project_of(payload: Mapping[str, Any]) -> str:
    """One project key a payload names under ``project``, or a ``DecisionError``."""
    project_key = str(payload.get("project") or "").strip()
    if not SAFE_ID_PATTERN.match(project_key) or len(project_key) > MAX_PROJECT_KEY_CHARS:
        raise DecisionError(
            f"project must be a project identifier of 1-{MAX_PROJECT_KEY_CHARS} characters."
        )
    return project_key


def _registered_project(db_path: Path, project_key: str) -> dict[str, Any]:
    """One registered project's row, or the command's own refusal."""
    with connect(Path(db_path)) as conn:
        row = conn.execute("SELECT * FROM projects WHERE project_key=?", (project_key,)).fetchone()
    if row is None:
        raise DecisionError(f"Project '{project_key}' is not registered.")
    return dict(row)


def _repo_root_of(row: Mapping[str, Any]) -> Path | None:
    """The repository a project's row registers, or ``None`` when it has none."""
    text = str(row.get("repo_path") or "").strip()
    return Path(text) if text else None


def _argv_text(tokens: Any) -> str:
    """One argv as the confirmation shows it: the command line the sandbox will run."""
    parts = [str(token) for token in tokens or []]
    return _command_text(parts) if parts else "(none)"


def _names_text(value: Any) -> str:
    """A set of names as the confirmation shows it: sorted and joined, ``none`` when it is empty."""
    names = sorted(str(name) for name in (value or {}))
    return ", ".join(names) if names else "none"


def _readiness_text(readiness: Mapping[str, Any]) -> str:
    """One readiness block as the confirmation shows it."""
    return (
        f"GET {readiness.get('path') or '/'} every {readiness.get('interval_seconds')} s, "
        f"{readiness.get('timeout_seconds')} s timeout, start timeout "
        f"{readiness.get('start_timeout_seconds')} s"
    )


def _caps_text(caps: Mapping[str, Any]) -> str:
    """One caps block as the confirmation shows it."""
    return f"{caps.get('cpus')} CPUs, {caps.get('memory_mb')} MB"


def _spec_text(spec: Mapping[str, Any], field: str) -> str:
    """One field of a declaration's spec, as the confirmation shows it."""
    if field == "argv":
        return _argv_text(spec.get("argv"))
    if field == "environment":
        return _names_text(spec.get("environment"))
    if field == "readiness":
        return _readiness_text(spec.get("readiness") or {})
    if field == "caps":
        return _caps_text(spec.get("caps") or {})
    if field == "port":
        return str(spec.get("port")) if spec.get("port") is not None else "(none)"
    if field == "mode":
        return str(spec.get("mode") or "(none)")
    if field == "image":
        return str(spec.get("image") or "(none)")
    if field == "compose":
        compose = spec.get("compose") or {}
        if not compose:
            return "(none)"
        return (
            f"{compose.get('path')} service {compose.get('service')} (sha256 {compose.get('sha256')})"
        )
    return "(none)"


def _declaration_working_dir(decl: Any) -> str:
    """The working directory a declaration starts in: the compose service's, or the image's own."""
    plan = getattr(decl, "compose", None)
    if plan is None:
        return "(the image's own)"
    for service in plan.services:
        if service.name == plan.service:
            return str(service.working_dir or "(the service's own)")
    return "(the service's own)"


def _stored_commands(context: Mapping[str, Any] | None, repo_root: Path | None) -> str:
    """The commands a stored declaration starts, as the confirmation shows them."""
    from agi_maestro import runtime_context

    if context is None:
        return "(none)"
    if str(context.get("mode") or "") != "compose":
        return _spec_text(context.get("spec") or {}, "argv")
    try:
        decl = runtime_context.declaration_from_context(context, repo_root=repo_root)
    except runtime_context.DeclarationError:
        return "(the stored compose file cannot be read)"
    return _declaration_commands(decl)


def _stored_working_dir(context: Mapping[str, Any] | None, repo_root: Path | None) -> str:
    """The working directory a stored declaration starts in, as the confirmation shows it."""
    from agi_maestro import runtime_context

    if context is None:
        return "(none)"
    if str(context.get("mode") or "") != "compose":
        return "(the image's own)"
    try:
        decl = runtime_context.declaration_from_context(context, repo_root=repo_root)
    except runtime_context.DeclarationError:
        return "(the stored compose file cannot be read)"
    return _declaration_working_dir(decl)


def _declaration_environment(decl: Any) -> str:
    """The environment a declaration starts with, by variable name: the image's own, or each service's.

    In compose mode the declaration's own ``environment`` is always empty — the compose file names the environment —
    so the names come from the started set's services, one group per service. A value is never read (ADR 0019 §2.4).
    """
    plan = getattr(decl, "compose", None)
    if plan is None:
        return _names_text(getattr(decl, "environment", {}) or {})
    parts = [f"{service.name}: {_names_text(service.environment)}" for service in plan.services]
    return "; ".join(parts) if parts else "(none)"


def _stored_environment(context: Mapping[str, Any] | None, repo_root: Path | None) -> str:
    """The environment a stored declaration starts with, as the confirmation shows it."""
    from agi_maestro import runtime_context

    if context is None:
        return "(none)"
    if str(context.get("mode") or "") != "compose":
        return _spec_text(context.get("spec") or {}, "environment")
    try:
        decl = runtime_context.declaration_from_context(context, repo_root=repo_root)
    except runtime_context.DeclarationError:
        return "(the stored compose file cannot be read)"
    return _declaration_environment(decl)


def _stored_images(context: Mapping[str, Any] | None, repo_root: Path | None) -> list[str]:
    """The images a stored declaration starts, in the order it starts them."""
    from agi_maestro import runtime_context

    if context is None:
        return []
    if str(context.get("mode") or "") != "compose":
        image = str((context.get("spec") or {}).get("image") or "")
        return [image] if image else []
    try:
        decl = runtime_context.declaration_from_context(context, repo_root=repo_root)
    except runtime_context.DeclarationError:
        return []
    return [str(image) for image in decl.images()]


def _image_pin_text(image: str, image_id: str) -> str:
    """One image's pin as the confirmation shows it: its local ID, and the digest its reference carries."""
    digest = _image_digest(image)
    text = f"pinned to its local image ID {image_id or '(unknown)'}"
    return f"{text}, digest {digest}" if digest else text


def _declaration_image(decl: Any) -> str:
    """The image a declaration starts: the image itself, or the declared compose service's image."""
    plan = getattr(decl, "compose", None)
    if getattr(decl, "mode", "") == "compose" and plan is not None:
        for service in plan.services:
            if service.name == plan.service:
                return str(service.image)
    return str(getattr(decl, "image", "") or "")


def _declaration_commands(decl: Any) -> str:
    """The commands a declaration starts, as the confirmation shows them."""
    plan = getattr(decl, "compose", None)
    if plan is None:
        return _argv_text(getattr(decl, "argv", []))
    parts: list[str] = []
    for service in plan.services:
        argv = [*(service.entrypoint or []), *(service.command or [])]
        parts.append(f"{service.name}: {_argv_text(argv)}")
    return "; ".join(parts) if parts else "(the images' own)"


# --- context.set -----------------------------------------------------------------------------------------------------

def _context_set_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``context.set`` payload: the project and the fields `context set` takes.

    The fields are the command's own flags — ``compose``, ``service``, ``image``, ``argv``, ``port``,
    ``ready_path``, ``start_timeout`` and ``env`` — and the command's own refusals are applied here, before the
    password is asked: ``image``, ``argv`` and ``env`` are refused in compose mode, ``service`` is only used with
    ``compose``, ``argv`` is required in image mode and ``service`` is required with ``compose``.
    """
    _only_keys(FAMILY_CONTEXT_SET, payload, ("project", "context"))
    project_key = _project_of(payload)
    raw = payload.get("context")
    if not isinstance(raw, Mapping):
        raise DecisionError("context must be an object with the fields `context set` takes.")
    _only_keys(FAMILY_CONTEXT_SET, raw, CONTEXT_FIELDS)
    fields: dict[str, Any] = {}
    for name in ("compose", "service", "image", "ready_path"):
        value = raw.get(name)
        if value is not None and not isinstance(value, str):
            raise DecisionError(f"context.{name} must be text.")
        text = str(value).strip() if value is not None else ""
        fields[name] = text or None
    argv = raw.get("argv")
    if argv is not None:
        if isinstance(argv, str) or not isinstance(argv, (list, tuple)):
            raise DecisionError("context.argv must be an array of tokens.")
        tokens: list[str] = []
        for index, token in enumerate(argv):
            if not isinstance(token, str):
                raise DecisionError(f"context.argv[{index}] must be a string.")
            tokens.append(token)
        argv = tokens
    fields["argv"] = list(argv) if argv is not None else None
    port = raw.get("port")
    if port is not None and (isinstance(port, bool) or not isinstance(port, int)):
        raise DecisionError("context.port must be a whole number.")
    fields["port"] = int(port) if port is not None else None
    timeout = raw.get("start_timeout")
    if timeout is not None and (isinstance(timeout, bool) or not isinstance(timeout, int)):
        raise DecisionError("context.start_timeout must be a whole number of seconds.")
    fields["start_timeout"] = int(timeout) if timeout is not None else None
    env = raw.get("env")
    if env is not None:
        if isinstance(env, str) or not isinstance(env, (list, tuple)):
            raise DecisionError("context.env must be an array of KEY=VALUE pairs.")
        pairs: list[str] = []
        for index, item in enumerate(env):
            if not isinstance(item, str) or "=" not in item:
                raise DecisionError(f"context.env[{index}] must be a KEY=VALUE pair.")
            pairs.append(item)
        env = pairs
    fields["env"] = list(env) if env is not None else None
    if fields["compose"]:
        if fields["image"]:
            raise DecisionError(
                "context.image is refused in compose mode: the compose file names the images."
            )
        if fields["argv"]:
            raise DecisionError(
                "context.argv is refused in compose mode: the compose file names the command."
            )
        if fields["env"]:
            raise DecisionError(
                "context.env is refused in compose mode: the compose file names the environment."
            )
        if not fields["service"]:
            raise DecisionError("context.service is required with context.compose.")
    else:
        if fields["service"]:
            raise DecisionError("context.service is only used with context.compose.")
        if not fields["argv"]:
            raise DecisionError("context.argv is required in image mode.")
    return {"project": project_key, "context": fields}


def _context_declaration(db_path: Path, canonical: Mapping[str, Any]) -> tuple[dict[str, Any], Any]:
    """The project's row and the declaration the payload builds, or the command's own refusal.

    ``build_declaration`` is the command's own pre-flight: it validates the image reference, the argv, the port, the
    readiness path, the environment and the compose file, and pins each image to its local ID. Nothing is started and
    nothing is pulled.
    """
    from agi_maestro import runtime_context

    project_key = str(canonical["project"])
    fields = canonical["context"]
    row = _registered_project(Path(db_path), project_key)
    repo_root = _repo_root_of(row)
    default_image = str(row.get("test_image") or "") or None
    mode = "compose" if fields["compose"] else "image"
    try:
        decl = runtime_context.build_declaration(
            project_key=project_key,
            mode=mode,
            image=fields["image"],
            argv=fields["argv"],
            port=fields["port"],
            environment=fields["env"],
            ready_path=fields["ready_path"],
            start_timeout_seconds=fields["start_timeout"],
            compose_path=fields["compose"],
            compose_service=fields["service"],
            repo_root=repo_root,
            default_image=default_image,
        )
    except (runtime_context.ComposeError, runtime_context.DeclarationError) as exc:
        raise DecisionError(str(exc)) from exc
    return row, decl


def _context_set_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The project, every field before -> after, and that the sandbox will run this command (ADR 0019 §2.1).

    The environment is named by its variable names, never by a value: a value is a secret the GUI never shows
    (ADR 0019 §2.4). The declaration is the command's own, so the image IDs, the argv, the readiness settings and the
    caps are exactly what `context set` would store. In compose mode the compose file names the images and the
    environment, so every image of the started set is named with its pin and every service with its variable names.
    """
    from agi_maestro import runtime_context

    project_key = str(canonical["project"])
    row, decl = _context_declaration(db_path, canonical)
    repo_root = _repo_root_of(row)
    with connect(Path(db_path)) as conn:
        current = runtime_context.load_context(conn, project_key)
    before = (current or {}).get("spec") or {}
    after = decl.spec()
    mode = str(decl.mode)
    items: list[dict[str, Any]] = [
        _spend_item(
            "project",
            project_key,
            str(row.get("display_name") or project_key),
            f"the repository {repo_root}" if repo_root is not None else "no registered repository",
            "declared" if current is not None else "no runtime context",
            "declared",
        ),
        _spend_item(
            "mode",
            mode,
            f"{mode} mode",
            "how the application starts",
            _spec_text(before, "mode"),
            mode,
        ),
    ]
    if mode == "image":
        image = str(decl.image)
        items.append(
            _download_item(
                _spend_item(
                    "image",
                    image,
                    f"image {image}",
                    _image_pin_text(image, str(decl.image_ids.get(image) or "")),
                    _spec_text(before, "image"),
                    image,
                ),
                download=False,
                source=_image_registry(image),
                digest=_image_digest(image) or str(decl.image_ids.get(image) or ""),
            )
        )
    else:
        plan = decl.compose
        items.append(
            _spend_item(
                "compose",
                str(plan.path if plan is not None else ""),
                f"compose file {plan.path if plan is not None else ''}",
                (
                    f"{plan.path if plan is not None else ''}, "
                    f"service {plan.service if plan is not None else ''}, "
                    f"sha256 {plan.sha256 if plan is not None else ''}"
                ),
                _spec_text(before, "compose"),
                _spec_text(after, "compose"),
            )
        )
        # The compose file names the images, so the confirmation names every one of them with its pin, exactly as
        # `context check` does: nothing is pulled, and each image must already be present locally.
        stored_images = _stored_images(current, repo_root)
        for service in plan.services if plan is not None else []:
            image = str(service.image)
            items.append(
                _download_item(
                    _spend_item(
                        "image",
                        image,
                        f"image {image}",
                        (
                            f"service {service.name}, "
                            f"{_image_pin_text(image, str(decl.image_ids.get(image) or ''))}"
                        ),
                        image if image in stored_images else "(none)",
                        image,
                    ),
                    download=False,
                    source=_image_registry(image),
                    digest=_image_digest(image) or str(decl.image_ids.get(image) or ""),
                )
            )
    items.extend(
        [
            _spend_item(
                "argv",
                "argv",
                "the start command",
                "the argv the sandbox runs",
                _stored_commands(current, repo_root),
                _declaration_commands(decl),
            ),
            _spend_item(
                "working_dir",
                "working_dir",
                "the working directory",
                "where the command starts",
                _stored_working_dir(current, repo_root),
                _declaration_working_dir(decl),
            ),
            _spend_item(
                "port",
                "port",
                "the port",
                "the container port the readiness probe reaches; never published",
                _spec_text(before, "port"),
                _spec_text(after, "port"),
            ),
            _spend_item(
                "readiness",
                "readiness",
                "the readiness probe",
                "one GET per interval until the start timeout",
                _spec_text(before, "readiness"),
                _spec_text(after, "readiness"),
            ),
            _spend_item(
                "environment",
                "environment",
                "the environment",
                "the variable names only; a value is never shown",
                _stored_environment(current, repo_root),
                _declaration_environment(decl),
            ),
            _spend_item(
                "caps",
                "caps",
                "the resource limits",
                "the context's share, divided over its containers",
                _spec_text(before, "caps"),
                _spec_text(after, "caps"),
            ),
            _spend_item(
                "sandbox",
                "sandbox",
                "the sandbox",
                "`context check` and the UI flows run this command in the sandbox",
                "not started",
                "started on demand",
            ),
        ]
    )
    warnings = [
        SANDBOX_SENTENCE,
        "`context check` and the UI flows run this command in the sandbox; nothing is started before this "
        "confirmation.",
    ]
    if current is not None:
        warnings.append(
            f"The declaration of project {project_key} is replaced, and its approval is recorded as yours."
        )
    return f"Declare the runtime context of project {project_key}", items, warnings, CLASS_OFFMACHINE


# The placeholder an environment value is answered with: the GUI names the variable, never what it holds
# (ADR 0019 §2.4).
ENV_VALUE_PLACEHOLDER = "***"


def _scrub_environment(document: Mapping[str, Any]) -> dict[str, Any]:
    """One context document with every environment value replaced by the placeholder.

    ``context_document`` is the read surface of ``context show``, ``GET /api/v1/context`` and the MCP tool, and it
    carries the declaration's environment as stored. The GUI's answers never carry a value (ADR 0019 §2.4), so the
    commit answers the same document with each value replaced: the names, the pins, the state and who approved it are
    all there, and what a variable holds is not.
    """
    answer = dict(document)
    contexts: list[dict[str, Any]] = []
    for entry in document.get("contexts") or []:
        block = dict(entry)
        spec = block.get("spec")
        if isinstance(spec, Mapping):
            spec = dict(spec)
            environment = spec.get("environment")
            if isinstance(environment, Mapping):
                spec["environment"] = {str(key): ENV_VALUE_PLACEHOLDER for key in environment}
            block["spec"] = spec
        contexts.append(block)
    answer["contexts"] = contexts
    return answer


def _context_set_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``cli.save_runtime_context``: the declaration, its pins and the event (ADR 0017 §1).

    The answer is the document ``context show`` prints, with every environment value replaced by
    :data:`ENV_VALUE_PLACEHOLDER`: the GUI names the variable, never what it holds (ADR 0019 §2.4).
    """
    from agi_maestro import cli, runtime_context

    _row, decl = _context_declaration(db_path, canonical)
    try:
        document = cli.save_runtime_context(
            Path(db_path), str(canonical["project"]), decl, actor, jsonl_path=jsonl_path
        )
    except runtime_context.ContextError as exc:
        raise DecisionError(str(exc)) from exc
    return _scrub_environment(document)


# --- context.remove --------------------------------------------------------------------------------------------------

def _context_remove_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``context.remove`` payload: one project that has a declaration."""
    _only_keys(FAMILY_CONTEXT_REMOVE, payload, ("project",))
    return {"project": _project_of(payload)}


def _context_remove_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The project and the declaration removed, and what stops running with it."""
    from agi_maestro import runtime_context

    project_key = str(canonical["project"])
    row = _registered_project(Path(db_path), project_key)
    with connect(Path(db_path)) as conn:
        current = runtime_context.load_context(conn, project_key)
    if current is None:
        raise DecisionError(f"Project '{project_key}' has no runtime context.")
    spec = current.get("spec") or {}
    mode = str(current.get("mode") or "")
    declared = _spec_text(spec, "image") if mode == "image" else _spec_text(spec, "compose")
    items: list[dict[str, Any]] = [
        _spend_item(
            "project",
            project_key,
            str(row.get("display_name") or project_key),
            "the project whose declaration is removed",
            "declared",
            "no runtime context",
        ),
        _spend_item(
            "context",
            mode,
            f"the {mode} declaration",
            (
                f"{declared} · port {_spec_text(spec, 'port')} · approved by "
                f"{current.get('approved_by')} at {current.get('approved_at')}"
            ),
            "stored",
            "removed",
        ),
        _spend_item(
            "effect",
            "flows",
            "what stops running",
            (
                "`context check`, the UI flows and the audit's runtime step refuse until a context is declared "
                "again"
            ),
            "they run",
            "they refuse",
        ),
    ]
    warnings = [
        "The stored declaration and its pins are deleted; `context set` declares a new one.",
    ]
    return f"Remove the runtime context of project {project_key}", items, warnings, CLASS_OFFMACHINE


def _context_remove_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``cli.remove_runtime_context``: the row and the event (ADR 0017 §1)."""
    from agi_maestro import cli, runtime_context

    try:
        return cli.remove_runtime_context(
            Path(db_path), str(canonical["project"]), jsonl_path=jsonl_path
        )
    except runtime_context.ContextError as exc:
        raise DecisionError(str(exc)) from exc


# --- context.check ---------------------------------------------------------------------------------------------------

def _no_context_refusal(project_key: str) -> str:
    """The refusal of an operation that needs a runtime context: the GUI's own control first, the command second."""
    return (
        f"Project '{project_key}' has no runtime context; add one with \"Edit\" on the project's "
        f'"Running the app" tab (or run `agimaestro context set --project {project_key}`).'
    )


def _context_check_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``context.check`` payload: one project whose declaration can be rebuilt.

    The command's own pre-flight runs here — a registered repository, a stored declaration and a declaration that
    rebuilds — so a project the terminal refuses is ``400 invalid`` before the password is asked.
    """
    from agi_maestro import runtime_context

    _only_keys(FAMILY_CONTEXT_CHECK, payload, ("project",))
    project_key = _project_of(payload)
    row = _registered_project(Path(db_path), project_key)
    repo_root = _repo_root_of(row)
    if repo_root is None:
        raise DecisionError(f"Project '{project_key}' has no registered repository.")
    with connect(Path(db_path)) as conn:
        context = runtime_context.load_context(conn, project_key)
    if context is None:
        raise DecisionError(_no_context_refusal(project_key))
    try:
        runtime_context.declaration_from_context(context, repo_root=repo_root)
    except runtime_context.DeclarationError as exc:
        raise DecisionError(str(exc)) from exc
    return {"project": project_key}


def _context_check_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The sandbox image with its pin, the start argv, the network, the limits, the timeout and the job.

    The repository's own code runs, so the confirmation names exactly what starts: the image and its local ID, the
    argv, the internal network with no host address, the caps and the start timeout. The check runs as an Engine job,
    so the answer carries the job's id and its log.
    """
    from agi_maestro import runtime_context

    project_key = str(canonical["project"])
    row = _registered_project(Path(db_path), project_key)
    repo_root = _repo_root_of(row)
    with connect(Path(db_path)) as conn:
        context = runtime_context.load_context(conn, project_key)
    if context is None:
        raise DecisionError(f"Project '{project_key}' has no runtime context.")
    try:
        decl = runtime_context.declaration_from_context(context, repo_root=repo_root)
    except runtime_context.DeclarationError as exc:
        raise DecisionError(str(exc)) from exc
    spec = context.get("spec") or {}
    items: list[dict[str, Any]] = [
        _spend_item(
            "project",
            project_key,
            str(row.get("display_name") or project_key),
            f"the repository's own code, from {repo_root}",
            "not started",
            "started once",
        )
    ]
    if str(decl.mode) == "image":
        image = str(decl.image)
        items.append(
            _download_item(
                _spend_item(
                    "image",
                    image,
                    f"image {image}",
                    _image_pin_text(image, str(decl.image_ids.get(image) or "")),
                    "not started",
                    "started",
                ),
                download=False,
                source=_image_registry(image),
                digest=_image_digest(image) or str(decl.image_ids.get(image) or ""),
            )
        )
    else:
        plan = decl.compose
        for service in plan.services if plan is not None else []:
            items.append(
                _download_item(
                    _spend_item(
                        "image",
                        str(service.image),
                        f"image {service.image}",
                        (
                            f"service {service.name}, "
                            f"{_image_pin_text(str(service.image), str(decl.image_ids.get(str(service.image)) or ''))}"
                        ),
                        "not started",
                        "started",
                    ),
                    download=False,
                    source=_image_registry(str(service.image)),
                    digest=(
                        _image_digest(str(service.image))
                        or str(decl.image_ids.get(str(service.image)) or "")
                    ),
                )
            )
    items.extend(
        [
            _spend_item(
                "argv",
                "argv",
                "the start command",
                _declaration_commands(decl),
                "not started",
                "run in the sandbox",
            ),
            _spend_item(
                "network",
                "network",
                "the network",
                (
                    "one `--internal` network with gateway mode `isolated` (Docker 28.0 or newer): no internet, "
                    "no host access, no published port"
                ),
                "none",
                "one network",
            ),
            _spend_item(
                "limits",
                "limits",
                "the resource limits",
                _caps_text(spec.get("caps") or {}),
                "none",
                "applied",
            ),
            _spend_item(
                "timeout",
                "timeout",
                "the start timeout",
                (
                    f"{_spec_text(spec, 'readiness')}; the sandbox is torn down when the check ends"
                ),
                "no timeout",
                "one timeout",
            ),
            _spend_item(
                "job",
                "context_check",
                "an Engine `context_check` job",
                "the check runs as an Engine job, so the answer carries the job's id and its log",
                "no job",
                "one job",
            ),
        ]
    )
    warnings = [
        SANDBOX_SENTENCE,
        (
            "The application's logs are read in memory and only their scrubbed templates are answered; nothing raw "
            "is written."
        ),
    ]
    return f"Start the application of project {project_key} in the sandbox", items, warnings, CLASS_OFFMACHINE


def _context_check_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Enqueue the ``context_check`` job: the sandbox start the confirmation named (ADR 0019 §2.1)."""
    from agi_maestro import paths, redaction
    from agi_maestro.engine import jobs, runner
    from agi_maestro.engine.repository import CONTEXT_CHECK_KIND

    if app_home is None:
        raise DecisionError("A context check needs the data directory.")
    db = Path(db_path)
    home = Path(app_home)
    project_key = str(canonical["project"])
    job = jobs.enqueue(
        db,
        CONTEXT_CHECK_KIND,
        project_key=project_key,
        payload={"project": project_key, "trigger": "gui"},
        dedupe_key=f"context_check:{project_key}",
    )
    job_id = str(job["job_id"])
    log_path = paths.engine_logs_dir(home) / f"job-{job_id}.log"
    document: dict[str, Any] = {
        "status": "STARTED",
        "job_id": job_id,
        "deduplicated": bool(job.get("deduplicated")),
        "log_path": str(log_path),
        "project": project_key,
    }
    try:
        (ensure or runner.ensure_engine)(home, db_path=db)
    except Exception as exc:  # noqa: BLE001 - the job is queued; the next call starts the Engine
        document["hint"] = (
            f"The job is queued, but the Engine did not start ({redaction.sanitize_exception(exc)}). "
            "It runs as soon as the Engine is running: agimaestro engine start."
        )
    return document


# --- runtime.add -----------------------------------------------------------------------------------------------------

def _runtime_add_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``runtime.add`` payload: the project and the source spec `runtime add` takes.

    The spec is the command's own — ``docker:<name>``, ``file:<path>`` or ``command:<argv>`` — and it is validated by
    the command's own parser, so a shell, a wrapper program, an inline-code interpreter, a credential-bearing argument,
    a symlink or an invalid Docker name is refused before the password is asked. A source the project already has is
    the command's own refusal too.
    """
    from agi_maestro import runtime_signals

    _only_keys(FAMILY_RUNTIME_ADD, payload, ("project", "source"))
    project_key = _project_of(payload)
    raw = payload.get("source")
    if not isinstance(raw, str) or not raw.strip():
        raise DecisionError("source must be 'docker:<name>', 'file:<path>' or 'command:<argv>'.")
    _registered_project(Path(db_path), project_key)
    try:
        parsed = runtime_signals.parse_source_spec(raw)
        if parsed.kind == "file":
            runtime_signals.validate_regular_file(parsed.spec["path"])
    except runtime_signals.RuntimeSourceError as exc:
        raise DecisionError(str(exc)) from exc
    for row in runtime_signals.list_sources(Path(db_path), project_key=project_key):
        if str(row["kind"]) == parsed.kind and _canonical(row["spec"]) == _canonical(parsed.spec):
            raise DecisionError(
                f"Source {parsed.display_spec!r} is already configured for project {project_key!r}."
            )
    return {"project": project_key, "source": raw.strip()}


def _sources_text(count: int) -> str:
    """How many runtime log sources a project has, as the confirmation shows it."""
    if count <= 0:
        return "no source"
    return f"{count} source" if count == 1 else f"{count} sources"


def _runtime_add_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The source kind and its target; for ``command:`` the exact argv that runs on this computer at every pull.

    A ``command:`` source is a command run on the host, not in the sandbox: the item that names its argv carries
    ``runs_on_host``, and the confirmation says so in words too.
    """
    from agi_maestro import runtime_signals

    project_key = str(canonical["project"])
    parsed = runtime_signals.parse_source_spec(str(canonical["source"]))
    if parsed.kind == "docker":
        target = f"the container {parsed.spec.get('container')}"
    elif parsed.kind == "file":
        target = f"the file {parsed.spec.get('path')}"
    else:
        target = "the argv below"
    # The project's own sources, so the confirmation states how many it has and how many it will have.
    existing = len(runtime_signals.list_sources(Path(db_path), project_key=project_key))
    items: list[dict[str, Any]] = [
        _spend_item(
            "project",
            project_key,
            project_key,
            "the project the source belongs to",
            _sources_text(existing),
            _sources_text(existing + 1),
        ),
        _spend_item(
            "source",
            parsed.kind,
            f"a {parsed.kind} source",
            f"{parsed.display_spec}: {target}",
            "not configured",
            "configured",
        ),
    ]
    if parsed.kind == "command":
        argv = [str(token) for token in parsed.spec.get("argv") or []]
        item = _spend_item(
            "command",
            "command",
            "the command it runs",
            (
                f"{_command_text(argv)} — it runs on THIS computer at every pull, as you, with a cleaned "
                "environment"
            ),
            "not run",
            "run at every pull",
        )
        item["runs_on_host"] = True
        item["argv"] = argv
        items.append(item)
    warnings = [
        "The application's end users have not consented to anything.",
        (
            "The source is read with the project's audit and on demand, never continuously; raw lines are never "
            "persisted."
        ),
    ]
    if parsed.kind == "command":
        warnings.append(
            "The command runs on this computer at every pull, as you do: it is not sandboxed."
        )
    return f"Add a runtime log source to project {project_key}", items, warnings, CLASS_OFFMACHINE


def _runtime_add_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``runtime_signals.add_source``: the row and the event (ADR 0016 §3)."""
    from agi_maestro import runtime_signals

    try:
        return runtime_signals.add_source(
            Path(db_path),
            project_key=str(canonical["project"]),
            raw_spec=str(canonical["source"]),
            jsonl_path=jsonl_path,
        )
    except runtime_signals.RuntimeSourceError as exc:
        raise DecisionError(str(exc)) from exc


# --- runtime.remove --------------------------------------------------------------------------------------------------

def _runtime_remove_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``runtime.remove`` payload: one source the project has."""
    from agi_maestro import runtime_signals

    _only_keys(FAMILY_RUNTIME_REMOVE, payload, ("project", "id"))
    project_key = _project_of(payload)
    raw = payload.get("id")
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise DecisionError("id must be the source id `runtime list` prints.")
    _registered_project(Path(db_path), project_key)
    rows = [
        row
        for row in runtime_signals.list_sources(Path(db_path), project_key=project_key)
        if int(row["source_id"]) == int(raw)
    ]
    if not rows:
        raise DecisionError(f"Runtime source {int(raw)} was not found for project {project_key!r}.")
    return {"project": project_key, "id": int(raw)}


def _runtime_remove_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The source removed: its id, its kind and what it read."""
    from agi_maestro import runtime_signals

    project_key = str(canonical["project"])
    source_id = int(canonical["id"])
    rows = [
        row
        for row in runtime_signals.list_sources(Path(db_path), project_key=project_key)
        if int(row["source_id"]) == source_id
    ]
    if not rows:
        raise DecisionError(f"Runtime source {source_id} was not found for project {project_key!r}.")
    row = rows[0]
    items: list[dict[str, Any]] = [
        _spend_item(
            "project",
            project_key,
            project_key,
            "the project the source belongs to",
            "one source",
            "one source fewer",
        ),
        _spend_item(
            "source",
            str(source_id),
            f"source #{source_id}",
            f"a {row['kind']} source: {row['display_spec']}",
            "configured",
            "removed",
        ),
    ]
    warnings = [
        "The signatures the source already produced stay; only the source stops being read.",
    ]
    return f"Remove runtime source #{source_id} from project {project_key}", items, warnings, CLASS_OFFMACHINE


def _runtime_remove_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``runtime_signals.remove_source``: the row and the event (ADR 0016 §3)."""
    from agi_maestro import runtime_signals

    try:
        return runtime_signals.remove_source(
            Path(db_path),
            project_key=str(canonical["project"]),
            source_id=int(canonical["id"]),
            jsonl_path=jsonl_path,
        )
    except runtime_signals.RuntimeSourceError as exc:
        raise DecisionError(str(exc)) from exc


# --- runtime.exposure ------------------------------------------------------------------------------------------------

def _runtime_exposure_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``runtime.exposure`` payload: one project and one of the command's own levels."""
    from agi_maestro.runtime_signals import usage

    _only_keys(FAMILY_RUNTIME_EXPOSURE, payload, ("project", "exposure"))
    project_key = _project_of(payload)
    level = str(payload.get("exposure") or "").strip().lower()
    if level not in usage.EXPOSURE_MODES:
        raise DecisionError(
            f"exposure must be one of {', '.join(usage.EXPOSURE_MODES)}, not {level or '(none)'}."
        )
    _registered_project(Path(db_path), project_key)
    return {"project": project_key, "exposure": level}


def _exposure_backends(level: str) -> tuple[str, list[str]]:
    """Which backends would receive scrubbed templates at one level, and the names it covers.

    ``none`` never sends one, ``local`` only to a candidate whose backend is verified loopback
    (``Capabilities.local``), and ``all`` to any candidate, including a remote provider. The names come from the
    backend registry, so the confirmation names the programs rather than a rule alone.
    """
    from agi_maestro import runtime_signals
    from agi_maestro.backends import registry

    names = list(registry.KNOWN_BACKEND_NAMES)
    if level == "none":
        return "no backend receives a scrubbed template", []
    if level == "all":
        return "every candidate, including a remote provider", names
    local: list[str] = []
    for name in names:
        try:
            backend = registry.backend_by_name(name)
        except Exception:  # noqa: BLE001 - an unreadable backend is never "local"
            backend = None
        if backend is not None and runtime_signals.usage.candidate_sees_templates(backend):
            local.append(name)
    return "only a candidate whose backend is verified loopback", local


def _backends_text(rule: str, names: list[str]) -> str:
    """The backends one exposure level sends scrubbed templates to: their names, or the rule that names none."""
    return ", ".join(names) if names else rule


def _runtime_exposure_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The exposure before -> after, and which backends would receive scrubbed templates."""
    from agi_maestro import runtime_signals

    project_key = str(canonical["project"])
    level = str(canonical["exposure"])
    before = runtime_signals.exposure_of(Path(db_path), project_key)
    before_rule, before_names = _exposure_backends(before)
    rule, names = _exposure_backends(level)
    detail = f"{rule}: {', '.join(names)}" if names else rule
    items: list[dict[str, Any]] = [
        _spend_item(
            "project",
            project_key,
            project_key,
            "the project whose exposure changes",
            before,
            level,
        ),
        _spend_item(
            "exposure",
            level,
            f"the model exposure {level}",
            (
                "whether the scrubbed templates of the application's logs may be added to a model's prompt; they "
                "are untrusted data and never rank, close or reopen a finding"
            ),
            before,
            level,
        ),
        _spend_item(
            "backends",
            "backends",
            "the backends that would receive them",
            detail,
            _backends_text(before_rule, before_names),
            _backends_text(rule, names),
        ),
    ]
    warnings = [
        "The application's end users have not consented to anything.",
        "The templates are scrubbed and wrapped as untrusted data; a fallback to a backend the level does not allow "
        "never carries them.",
    ]
    return f"Set the runtime model exposure of project {project_key} to {level}", items, warnings, CLASS_OFFMACHINE


def _runtime_exposure_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``runtime_signals.set_exposure``: the column and the event (ADR 0016 §3)."""
    from agi_maestro import runtime_signals

    try:
        return runtime_signals.set_exposure(
            Path(db_path),
            project_key=str(canonical["project"]),
            exposure=str(canonical["exposure"]),
            jsonl_path=jsonl_path,
        )
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc


# --- bench.run -------------------------------------------------------------------------------------------------------

def _bench_plan(db_path: Path, project_key: str, names: list[str]) -> dict[str, Any]:
    """The command's own pre-flight for `bench run`: the config, the records, the declaration and the image.

    It is the same sequence ``bench_run_command`` runs before its typed confirmation — the `[benchmark]` settings, the
    registered repository, the stored runtime context, the resolved declarations and the named benchmarks — so a
    project the terminal refuses is ``400 invalid`` at the preview. Nothing is measured and nothing is written.
    """
    from agi_maestro import benchmarks, paths, runtime_context

    try:
        config = paths.load_config()
    except paths.ConfigError as exc:
        raise DecisionError(str(exc)) from exc
    try:
        benchmarks.benchmark_settings(config)
    except ValueError as exc:
        raise DecisionError(str(exc)) from exc
    row = _registered_project(Path(db_path), project_key)
    repo_root = _repo_root_of(row)
    if repo_root is None:
        raise DecisionError(f"Project '{project_key}' has no registered repository.")
    with connect(Path(db_path)) as conn:
        approved_row = conn.execute(
            "SELECT repo_rubric_hash FROM projects WHERE project_key=?", (project_key,)
        ).fetchone()
        approved = (
            str(approved_row["repo_rubric_hash"])
            if approved_row is not None and approved_row["repo_rubric_hash"]
            else None
        )
        context = runtime_context.load_context(conn, project_key)
    if context is None:
        raise DecisionError(_no_context_refusal(project_key))
    try:
        resolved = benchmarks.resolve_benchmarks_ordered(
            project_key, config=config, repo_path=repo_root, approved_hash=approved
        )
    except benchmarks.BenchmarkDeclarationError as exc:
        raise DecisionError(str(exc)) from exc
    records = [dict(record) for record in resolved.get("benchmarks") or []]
    if names:
        known = {str(record.get("name") or "") for record in records}
        unknown = [name for name in names if name not in known]
        if unknown:
            raise DecisionError(
                "the project declares no benchmark named "
                + ", ".join(repr(name) for name in unknown)
            )
        keep = set(names)
        records = [record for record in records if str(record.get("name") or "") in keep]
    if not records:
        raise DecisionError(
            f"Project '{project_key}' declares no benchmark; declare one in config.toml or in the repository's "
            f".agimaestro.toml and approve it."
        )
    try:
        declaration = runtime_context.declaration_from_context(context, repo_root=repo_root)
    except runtime_context.DeclarationError as exc:
        raise DecisionError(str(exc)) from exc
    return {
        "records": records,
        "declaration": declaration,
        "context": context,
        "repo_root": repo_root,
    }


def _bench_run_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``bench.run`` payload: the project and the benchmarks the confirmation names."""
    _only_keys(FAMILY_BENCH_RUN, payload, ("project", "benchmarks"))
    project_key = _project_of(payload)
    raw = payload.get("benchmarks")
    names: list[str] = []
    if raw is not None:
        if isinstance(raw, str) or not isinstance(raw, (list, tuple)):
            raise DecisionError("benchmarks must be an array of benchmark names.")
        for index, entry in enumerate(raw):
            name = str(entry or "").strip()
            if not name:
                raise DecisionError(f"benchmarks[{index}] must be a benchmark name.")
            if not SAFE_ID_PATTERN.match(name):
                raise DecisionError(f"benchmarks[{index}] is not a benchmark name.")
            if name not in names:
                names.append(name)
    _bench_plan(Path(db_path), project_key, names)
    return {"project": project_key, "benchmarks": names}


def _bench_run_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """Each benchmark and its command, the sandbox image and limits, the time it may take, and the job.

    The argv is the command's own (``benchmarks.run_argv``), so it carries the export flag the measurement appends;
    the image is the declaration's, with its local ID; the limits are the context's caps; and the time is the sum of
    the benchmarks' own timeouts. The measurement runs as an Engine job, so the answer carries the job's id and its
    log.
    """
    from agi_maestro import benchmarks, cli

    project_key = str(canonical["project"])
    plan = _bench_plan(Path(db_path), project_key, list(canonical["benchmarks"]))
    records = plan["records"]
    declaration = plan["declaration"]
    spec = plan["context"].get("spec") or {}
    image = _declaration_image(declaration)
    image_id = (declaration.image_ids or {}).get(image) or "unknown ID"
    items: list[dict[str, Any]] = [
        _spend_item(
            "project",
            project_key,
            project_key,
            f"the repository's own code, from {plan['repo_root']}",
            "not measured",
            "measured",
        )
    ]
    total_seconds = 0
    for record in records:
        argv = benchmarks.run_argv(record.get("argv") or [], str(record.get("parser") or ""))
        timeout = int(record.get("timeout") or 0)
        total_seconds += timeout
        items.append(
            _spend_item(
                "benchmark",
                str(record.get("name") or ""),
                f"benchmark {record.get('name')}",
                (
                    f"argv: {_command_text(argv)} · parser {record.get('parser')} · "
                    f"needs_app={bool(record.get('needs_app'))} · at most {timeout} s"
                ),
                "not measured",
                "measured",
            )
        )
    items.extend(
        [
            _download_item(
                _spend_item(
                    "image",
                    image,
                    f"image {image}",
                    _image_pin_text(image, image_id),
                    "not started",
                    "started",
                ),
                download=False,
                source=_image_registry(image),
                digest=_image_digest(image) or str(declaration.image_ids.get(image) or ""),
            ),
            _spend_item(
                "limits",
                "limits",
                "the resource limits",
                _caps_text(spec.get("caps") or {}),
                "none",
                "applied",
            ),
            _spend_item(
                "time",
                "time",
                "the time it may take",
                (
                    f"at most {total_seconds} s of benchmark time over {len(records)} benchmark(s), plus the "
                    "sandbox's start and teardown"
                ),
                "no measurement",
                "one measurement",
            ),
            _spend_item(
                "job",
                "bench_run",
                "an Engine `bench_run` job",
                "the measurement runs as an Engine job, so the answer carries the job's id and its log",
                "no job",
                "one job",
            ),
        ]
    )
    warnings = [
        cli.BENCH_RUN_SENTENCE,
        (
            "Each benchmark is measured twice — a base sample and a head sample, seven pairs — and the verdict is "
            "stored with its samples."
        ),
    ]
    return f"Measure the benchmarks of project {project_key}", items, warnings, CLASS_OFFMACHINE


def _bench_run_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Enqueue the ``bench_run`` job: the measurement the confirmation named (ADR 0019 §2.1)."""
    from agi_maestro import paths, redaction
    from agi_maestro.engine import jobs, runner
    from agi_maestro.engine.repository import BENCH_RUN_KIND

    if app_home is None:
        raise DecisionError("A benchmark run needs the data directory.")
    db = Path(db_path)
    home = Path(app_home)
    project_key = str(canonical["project"])
    names = list(canonical["benchmarks"])
    job = jobs.enqueue(
        db,
        BENCH_RUN_KIND,
        project_key=project_key,
        payload={"project": project_key, "benchmarks": names, "trigger": "gui"},
        dedupe_key=f"bench_run:{project_key}",
    )
    job_id = str(job["job_id"])
    if job.get("deduplicated"):
        queued = json.loads(str(job.get("payload_json") or "{}"))
        # One run is one job per project: a second row's Run names other benchmarks, and the answer would echo them
        # while the queued job measured the first set.
        if list(queued.get("benchmarks") or []) != names:
            raise DecisionError(
                f"Another benchmark run of '{project_key}' is already queued as {job_id}; "
                "retry after it finishes."
            )
    log_path = paths.engine_logs_dir(home) / f"job-{job_id}.log"
    document: dict[str, Any] = {
        "status": "STARTED",
        "job_id": job_id,
        "deduplicated": bool(job.get("deduplicated")),
        "log_path": str(log_path),
        "project": project_key,
        "benchmarks": names,
    }
    try:
        (ensure or runner.ensure_engine)(home, db_path=db)
    except Exception as exc:  # noqa: BLE001 - the job is queued; the next call starts the Engine
        document["hint"] = (
            f"The job is queued, but the Engine did not start ({redaction.sanitize_exception(exc)}). "
            "It runs as soon as the Engine is running: agimaestro engine start."
        )
    return document


# --- runtime.pull (Routine) ------------------------------------------------------------------------------------------

def _runtime_pull_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``runtime.pull`` payload: one registered project."""
    _only_keys(FAMILY_RUNTIME_PULL, payload, ("project",))
    project_key = _project_of(payload)
    _registered_project(Path(db_path), project_key)
    return {"project": project_key}


def _runtime_pull_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The project, the sources a pull reads and what it stores: the command's own effect, in memory only."""
    from agi_maestro import runtime_signals

    project_key = str(canonical["project"])
    sources = runtime_signals.list_sources(Path(db_path), project_key=project_key)
    items: list[dict[str, Any]] = [
        _spend_item(
            "project",
            project_key,
            project_key,
            "the project whose sources are read",
            "not pulled",
            "pulled now",
        ),
        _spend_item(
            "sources",
            "sources",
            f"{len(sources)} configured source(s)",
            "; ".join(str(row["display_spec"]) for row in sources) or "none configured",
            "not read",
            "read once",
        ),
        _spend_item(
            "signatures",
            "signatures",
            "the scrubbed signatures",
            (
                "the raw lines are processed in memory and discarded; only the scrubbed signatures are upserted "
                "into runtime_signatures"
            ),
            "as they are",
            "upserted",
        ),
    ]
    warnings: list[str] = []
    if not sources:
        warnings.append(
            "The project has no runtime source configured: the pull reads nothing and answers zero signatures."
        )
    warnings.append(
        "A failing source is recorded as an event without its raw output and never stops the others."
    )
    return f"Pull the runtime logs of project {project_key}", items, warnings, CLASS_ROUTINE


def _runtime_pull_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``runtime_signals.pull_project_sources``: exactly `agimaestro runtime pull` (ADR 0016 §3)."""
    from agi_maestro import runtime_signals

    try:
        return runtime_signals.pull_project_sources(
            Path(db_path), project_key=str(canonical["project"]), jsonl_path=jsonl_path
        )
    except ValueError as exc:
        raise DecisionError(str(exc)) from exc


# --- schedule.run_all (Routine) --------------------------------------------------------------------------------------

def _schedule_run_all_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``schedule.run_all`` payload: the command takes no argument."""
    _only_keys(FAMILY_SCHEDULE_RUN_ALL, payload, ())
    return {}


def _enabled_schedules(db_path: Path) -> list[dict[str, Any]]:
    """Every schedule `weekly` would enqueue now: enabled, and its project registered and enabled.

    The rows are the ones the Engine keeps in sync (it syncs at its start and on every due pass); the preview writes
    nothing, exactly as ``schedule.run_now``'s preview reads them.
    """
    from agi_maestro.engine import schedules

    with connect(Path(db_path)) as conn:
        projects = {
            str(row["project_key"]): int(row["enabled"] or 0)
            for row in conn.execute("SELECT project_key, enabled FROM projects").fetchall()
        }
    out: list[dict[str, Any]] = []
    for row in schedules.list_schedules(Path(db_path)):
        if not int(row.get("enabled") or 0):
            continue
        project_key = row.get("project_key")
        if project_key is not None and not projects.get(str(project_key), 0):
            continue
        out.append(dict(row))
    return out


def _schedule_run_all_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """Every enabled schedule and the job it enqueues now, exactly as `agimaestro weekly` does."""
    from agi_maestro.engine import schedules

    rows = _enabled_schedules(Path(db_path))
    items: list[dict[str, Any]] = []
    for row in rows:
        document = schedules.schedule_document(row)
        items.append(
            _spend_item(
                "schedule",
                str(document["schedule_id"]),
                f"{document['kind']} schedule {document['schedule_id']}",
                (
                    f"{document['cron']} ({document['description']}) · "
                    f"project {document['project_key'] or 'global'} · next run "
                    f"{document['next_run_at'] or '-'}"
                ),
                "not queued",
                "one job queued now",
            )
        )
    if not items:
        items.append(
            _spend_item(
                "schedule",
                "none",
                "no enabled schedule",
                "every schedule is disabled or its project is disabled",
                "nothing queued",
                "nothing queued",
            )
        )
    warnings = [
        "Each schedule's own next run is not moved: this is one extra job per enabled schedule.",
    ]
    return f"Run every enabled schedule now ({len(rows)})", items, warnings, CLASS_ROUTINE


def _schedule_run_all_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``cli.run_all_schedules_now``: exactly `agimaestro weekly`, with this API's no-op Engine start."""
    from agi_maestro import cli

    if app_home is None:
        raise DecisionError("Running every schedule needs the data directory.")
    try:
        return cli.run_all_schedules_now(Path(db_path), Path(app_home), ensure=ensure)
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc


# --- upkeep.undo and upkeep.run (Routine, ADR 0025 §6) ---------------------------------------------------------------

def _upkeep_undo_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``upkeep.undo`` payload: the action the owner returns."""
    _only_keys(FAMILY_UPKEEP_UNDO, payload, ("action_id",))
    action_id = str(payload.get("action_id") or "").strip()
    if not SAFE_ID_PATTERN.match(action_id):
        raise DecisionError("action_id must be an upkeep action identifier.")
    return {"action_id": action_id}


def _upkeep_value_text(document: Any) -> str:
    """One side of an upkeep action as a person reads it: a setting's value or a path, never the journal's JSON."""
    if not isinstance(document, Mapping):
        return "" if document is None else str(document)
    if "value" in document:
        return str(document["value"])
    if document.get("repo_path"):
        return str(document["repo_path"])
    return _setting_text(document)


def _upkeep_undo_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """What the action did, and what undoing it puts back, as the journal itself records it."""
    from agi_maestro.upkeep import journal, undo

    action = journal.get(Path(db_path), canonical["action_id"])
    if action is None:
        raise DecisionError(f"There is no upkeep action {canonical['action_id']}.")
    if not undo.can_undo(action):
        raise DecisionError(
            f"{canonical['action_id']} is {action.get('status')} and cannot be undone as it stands; an action that "
            "only repeated something you decided has nothing to undo."
        )
    items: list[dict[str, Any]] = [
        _spend_item(
            "action",
            str(action.get("action_id")),
            str(action.get("subject") or action.get("code")),
            str(action.get("reason") or ""),
            _upkeep_value_text(action.get("after")) or str(action.get("status")),
            _upkeep_value_text(action.get("before")) or "put back",
        )
    ]
    warnings = ["The program will not do this again by itself: an undo is your final word about it."]
    return f"Undo {action.get('kind')}/{action.get('code')} of {action.get('created_at')}", items, warnings, CLASS_ROUTINE


def _upkeep_undo_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro upkeep undo <action_id>``: the same function, and the document it answers."""
    from agi_maestro.upkeep import undo

    try:
        document = undo.undo(
            Path(db_path), canonical["action_id"], home=Path(app_home) if app_home is not None else None
        )
    except undo.UndoError as exc:
        raise DecisionError(str(exc)) from exc
    if not document.get("undone"):
        raise DecisionError(str(document.get("reason") or "the action could not be undone"))
    return {**document, "decided_by": actor}


def _upkeep_run_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``upkeep.run`` payload: the pass takes no argument."""
    _only_keys(FAMILY_UPKEEP_RUN, payload, ())
    return {}


def _upkeep_run_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """What waits for the pass right now, from the repairs' and the tuning's own detections."""
    from agi_maestro import paths
    from agi_maestro.upkeep import checker

    home_path = Path(home) if home is not None else _home_of(db_path)
    try:
        config = paths.load_config()
    except Exception:  # noqa: BLE001 - a broken file is the default table, and the pass says so on its row
        config = {}
    try:
        settings = checker.UpkeepSettings.from_config(config)
    except checker.UpkeepConfigError as exc:
        raise DecisionError(str(exc)) from exc
    if not settings.enabled:
        raise DecisionError("The upkeep pass is turned off in [upkeep]; turn it on first.")
    # The two detections the pass itself runs, and nothing that writes: a preview queues no job (ADR 0018 §3).
    from agi_maestro.upkeep import repairs, tuning

    moment = _moment(None)
    context = repairs.Context(db_path=Path(db_path), home=home_path, config=config, clock=lambda: moment)
    errors: list[str] = []
    pending = [{"code": item.code, "subject": item.subject} for item in repairs.pending(context, errors=errors)]
    try:
        pending.extend({"code": code, "subject": None} for code in tuning.pending(Path(db_path), home_path, config, moment))
    except Exception as exc:  # noqa: BLE001 - a tuning detection that fails never hides the repairs
        errors.append(str(exc))
    items = [
        _spend_item(
            "pending",
            f"{entry.get('code')}:{entry.get('subject') or 'any'}",
            str(entry.get("code") or ""),
            f"subject {entry.get('subject') or 'none'}",
            "waiting",
            "detected and repaired",
        )
        for entry in pending
    ]
    if not items:
        items = [
            _spend_item(
                "pending", "none", "nothing waits",
                "the detection found nothing a rule can repair or tune", "as it is", "checked again",
            )
        ]
    warnings = ["The pass repairs what a rule may repair and tunes what is measured; every action is on the journal."]
    warnings.extend(f"a detection could not look: {note}" for note in errors)
    return f"Run the upkeep pass now ({len(pending)} waiting)", items, warnings, CLASS_ROUTINE


def _upkeep_run_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Queue one ``upkeep`` job now, and start the Engine when nothing runs: ``agimaestro upkeep run``."""
    from agi_maestro.engine import jobs, runner
    from agi_maestro.engine.upkeep import UPKEEP_KIND
    from agi_maestro.upkeep.checker import UPKEEP_DEDUPE_KEY

    job = jobs.enqueue(Path(db_path), UPKEEP_KIND, payload={"trigger": "gui"}, dedupe_key=UPKEEP_DEDUPE_KEY)
    document: dict[str, Any] = {
        "status": "STARTED",
        "job_id": str(job.get("job_id") or ""),
        "deduplicated": bool(job.get("deduplicated")),
        "decided_by": actor,
    }
    if app_home is not None:
        try:
            (ensure or runner.ensure_engine)(Path(app_home), db_path=Path(db_path))
        except Exception as exc:  # noqa: BLE001 - the job is queued; the next CLI call starts the Engine
            document["engine"] = "not started"
            document["reason"] = f"the job is queued, but the Engine did not start ({exc})"
    return document


# --- update.check and update.install (ADR 0025 §5) -------------------------------------------------------------------

def _update_check_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``update.check`` payload: the question takes no argument."""
    _only_keys(FAMILY_UPDATE_CHECK, payload, ())
    return {}


def _update_check_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The origin the program came from, and what the last answer was."""
    from agi_maestro import updates

    home_path = Path(home) if home is not None else _home_of(db_path)
    try:
        source = updates.install_source()
    except Exception as exc:  # noqa: BLE001 - an unreadable origin is why the question cannot be asked
        raise DecisionError(f"The installation's origin could not be read: {exc}") from exc
    if str(source.kind) == updates.KIND_UNKNOWN or not source.remote:
        raise DecisionError(str(source.reason) or "this installation names no origin to ask.")
    state = updates.read_state(home_path)
    items = [
        _spend_item(
            "origin",
            str(source.kind),
            f"the origin this program was installed from ({source.kind})",
            str(source.url or ""),
            str(state.get("status") or "never asked"),
            "asked once, nothing installed",
        )
    ]
    warnings = ["One question to the origin, and nothing more: no download and no change."]
    return f"Ask {source.kind} for a newer version", items, warnings, CLASS_ROUTINE


def _update_check_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro update --check``: one question to the origin, and the state it wrote."""
    from agi_maestro import updates

    home_path = Path(app_home) if app_home is not None else _home_of(db_path)
    document = updates.check(home_path)
    return {**updates.summary(document), "decided_by": actor}


def _update_install_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``update.install`` payload: the installation takes no argument."""
    _only_keys(FAMILY_UPDATE_INSTALL, payload, ())
    return {}


def _update_install_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The version that will be installed, the backup, the stop, and what the confirmation must know."""
    from agi_maestro.upkeep import report

    home_path = Path(home) if home is not None else _home_of(db_path)
    block = report.update_document(home_path, db_path)
    offered = block.get("available") or {}
    if str(block.get("status")) != "AVAILABLE" or not offered:
        raise DecisionError(
            f"There is no newer version to install (status {block.get('status') or 'UNKNOWN'}); "
            "ask the origin first with `agimaestro update --check`."
        )
    blockers = list(block.get("blockers") or [])
    if blockers:
        raise DecisionError("The update cannot start now: " + " ".join(blockers))
    current = block.get("current") or {}
    target = str(offered.get("version") or offered.get("tag") or str(offered.get("commit") or "")[:12])
    installed = str(current.get("version") or "unknown")
    if current.get("commit"):
        installed += f" ({str(current.get('commit'))[:12]})"
    items = [
        _spend_item(
            "version", target, "the version to install",
            "the origin's own release tag, or the newest commit of the branch this install follows",
            installed, target,
        ),
        _spend_item(
            "step", "backup", "a verified database backup",
            "a consistent copy, checked by a test restore, before anything is replaced",
            "no new backup", "one verified backup",
        ),
        _spend_item(
            "step", "stop", "the Engine",
            "the helper stops the Engine, installs with the tool that installed it, and starts it again",
            "running", "stopped, then running the new code",
        ),
    ]
    warnings = [
        "The Engine and the GUI stop for about a minute while the new code is installed.",
        "When the new Engine does not answer, the previous version is installed again and you get an alert.",
    ]
    return f"Install AGI Maestro {target}", items, warnings, CLASS_CRITICAL


def _update_install_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro update``: ``updates.start_update``, with the helper started outside the unit when one owns it."""
    from agi_maestro import updates
    from agi_maestro.engine import update_check

    home_path = Path(app_home) if app_home is not None else _home_of(db_path)
    document = updates.start_update(
        home_path,
        Path(db_path),
        spawn=lambda command, **kwargs: update_check.helper_spawn(command, **kwargs),
        supervised=updates.supervised_engine(home_path),
    )
    if str(document.get("status")) == updates.STATUS_BLOCKED:
        raise DecisionError(str(document.get("reason") or "the update could not start"))
    return {**document, "decided_by": actor}


# --- maintenance.recover (Routine) -----------------------------------------------------------------------------------

def _maintenance_recover_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``maintenance.recover`` payload: the command takes no argument."""
    _only_keys(FAMILY_MAINTENANCE_RECOVER, payload, ())
    return {}


def _maintenance_recover_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """Every step of the pass `agimaestro recover` runs, in the order it runs them."""
    db_file = Path(db_path)
    if not db_file.is_file():
        raise DecisionError(f"The database file '{db_file.name}' does not exist.")
    items: list[dict[str, Any]] = [
        _spend_item(
            "step",
            "disk",
            "the free disk space",
            "the data directory's free space is checked against the 500 MB floor",
            "unchecked",
            "checked",
        ),
        _spend_item(
            "step",
            "integrity",
            "the database's integrity",
            "PRAGMA integrity_check and PRAGMA foreign_key_check; a database that fails stops the pass",
            "unchecked",
            "checked",
        ),
        _spend_item(
            "step",
            "backup",
            "a verified backup",
            "a consistent online copy in backups/database, checked by a test restore",
            "no new backup",
            "one verified backup",
        ),
        _spend_item(
            "step",
            "stale",
            "the stale runs",
            "a run whose process is gone is recovered, and its locks are released",
            "as they are",
            "recovered",
        ),
        _spend_item(
            "step",
            "deliveries",
            "the interrupted deliveries",
            "a delivery whose process is gone is recovered or requeued",
            "as they are",
            "recovered",
        ),
        _spend_item(
            "step",
            "repositories",
            "the moved repositories",
            "a project whose repository moved is detected and recorded",
            "as they are",
            "detected",
        ),
    ]
    warnings = [
        "The pass writes: it recovers runs, releases locks and creates one verified backup.",
    ]
    return "Run the recovery pass", items, warnings, CLASS_ROUTINE


def _maintenance_recover_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``cli.run_recovery``: exactly `agimaestro recover`, and the document it prints."""
    from agi_maestro import cli

    try:
        return cli.run_recovery(
            Path(db_path), jsonl_path=jsonl_path, app_home=Path(app_home) if app_home is not None else None
        )
    except (RuntimeError, ValueError) as exc:
        raise DecisionError(str(exc)) from exc


# --- maintenance.verify_backup (Routine) -----------------------------------------------------------------------------

def _maintenance_verify_backup_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``maintenance.verify_backup`` payload: the backup's name, or none for the newest one."""
    _only_keys(FAMILY_MAINTENANCE_VERIFY_BACKUP, payload, ("backup",))
    name = payload.get("backup")
    if name is not None:
        if not isinstance(name, str) or not name.strip():
            raise DecisionError(
                "backup must be the name of a backup in the data directory's backups folder."
            )
        name = name.strip()
    return {"backup": name}


def _maintenance_verify_backup_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The backup it verifies — the newest when none is named — and what the verification does.

    Only a file inside the data directory's backups folder is ever named: a name can never reach another directory,
    and a name that is not there is ``400 invalid`` before the confirmation.
    """
    from agi_maestro import cli

    data_home = Path(home) if home is not None else _home_of(db_path)
    try:
        path = cli.backup_file(data_home, canonical.get("backup"))
    except cli_exit.CliExit as exc:
        raise DecisionError(str(exc)) from exc
    size = path.stat().st_size
    items: list[dict[str, Any]] = [
        _spend_item(
            "backup",
            path.name,
            f"backup {path.name}",
            f"{path} · {size} byte(s)",
            "unverified",
            "verified",
        ),
        _spend_item(
            "step",
            "restore",
            "a test restore",
            (
                "the backup is copied into a temporary file, its integrity and foreign keys are checked and its "
                "tables are counted; nothing is restored over the live database"
            ),
            "not restored",
            "restored into a temporary file",
        ),
    ]
    warnings = [
        "The verification writes nothing to the live database: the restore goes to a temporary file.",
    ]
    return f"Verify backup {path.name}", items, warnings, CLASS_ROUTINE


def _maintenance_verify_backup_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``cli.verify_backup_document``: exactly `agimaestro verify-backup`, and the document it prints."""
    from agi_maestro import cli

    if app_home is None:
        raise DecisionError("Verifying a backup needs the data directory.")
    home = Path(app_home)
    try:
        path = cli.backup_file(home, canonical.get("backup"))
    except cli_exit.CliExit as exc:
        raise DecisionError(str(exc)) from exc
    try:
        return cli.verify_backup_document(home, name=canonical.get("backup"))
    except cli_exit.CliExit as exc:
        raise DecisionError(str(exc)) from exc
    except sqlite3.DatabaseError as exc:
        # A file that is not a SQLite database is the backup's own state, not a server fault: `400 invalid` names it.
        raise DecisionError(f"The backup '{path.name}' is not a readable SQLite database: {exc}") from exc
    except (RuntimeError, OSError) as exc:
        raise DecisionError(str(exc)) from exc


# --- report.upload, advisories.export, notify.webhook_set, notify.webhook_remove, engine.rotate_token ----------------
#
# The off-machine sends and the credentials of ADR 0019 §2.1 and §2.4 (part 6c). Each command is human-only in the
# terminal — an interactive terminal plus a typed confirmation — and the GUI's confirmation plus the GUI password
# replaces that gate for the GUI path only; the terminal keeps its gate. Each family runs the function the command
# runs after its own confirmation, so the effect is the terminal's, and each preview names exactly what leaves the
# machine and to whom. No answer carries a secret: the webhook is named by its scheme and host only, and the rotated
# token is never returned. The items carry the fields the GUI renders besides the text — the repository, the SARIF
# document's counts, the webhook's origin, the token's path and clients — so the dialog lists them as data.

def _run_id_of(payload: Mapping[str, Any]) -> str:
    """The run a payload names under ``run_id``, or a ``DecisionError``."""
    run_id = str(payload.get("run_id") or "").strip()
    if not RUN_ID_PATTERN.match(run_id):
        raise DecisionError("run_id must be a run identifier of 1-96 characters.")
    return run_id


def _run_row_of(db_path: Path, run_id: str) -> dict[str, Any]:
    """One audit run's row, or the command's own refusal for an unknown run."""
    with connect(Path(db_path)) as conn:
        row = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (str(run_id),)).fetchone()
    if row is None:
        raise DecisionError(f"Unknown audit run '{run_id}'.")
    return dict(row)


def _visibility_value(visibility: Any) -> str:
    """A repository's visibility as an item names it: ``public``, ``private``, or ``unknown`` when ``gh`` did not say."""
    text = str(visibility or "").strip().lower()
    return text if text in ("public", "private") else "unknown"


def _send_item(
    kind: str,
    item_id: str,
    label: str,
    detail: str,
    *,
    before: str | None = None,
    after: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """One item of an off-machine send or a credential, in the shape the GUI renders (ADR 0019 §2.1).

    ``extra`` is the item's own fields — the repository, the SARIF document's counts, the webhook's origin, the
    token's path and clients — so the dialog lists them as data and not only as prose.
    """
    return {
        "kind": kind,
        "id": item_id,
        "label": label,
        "detail": detail,
        "before": before,
        "after": after,
        **extra,
    }


def _report_upload_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``report.upload`` payload: one run whose SARIF document can be built.

    The command's own pre-flight runs at the preview, where it names every reason it cannot upload; here the run is
    the one thing the payload names, and an unknown one is refused before the password is asked.
    """
    _only_keys(FAMILY_REPORT_UPLOAD, payload, ("run_id",))
    run_id = _run_id_of(payload)
    _run_row_of(Path(db_path), run_id)
    return {"run_id": run_id}


def _report_upload_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str, dict[str, Any]]:
    """What leaves the machine and to whom: the destination, the repository, the ref and commit, the document.

    The document's own facts — how many results and rules it carries, how many files it names and the first few of
    them — come from ``sarif.upload_plan``, the function the command's confirmation reads, so the confirmation and the
    upload never disagree. The counts are the ones the upload sends: ``upload_plan`` drops the repository-scope results
    exactly as ``upload_sarif`` does, and the item names how many stay local. The credential is named, never shown: it
    is the ``gh`` CLI's own login. The item also carries the digest of the document that is sent, so the preview token
    covers the whole payload and a finding that changed between the confirmation and the click is ``409
    state_changed``; the plan itself is handed to the commit, which sends the document the owner confirmed.
    """
    from agi_maestro import sarif

    run_id = str(canonical["run_id"])
    try:
        plan = sarif.upload_plan(Path(db_path), run_id)
    except sarif.SarifUploadError as exc:
        raise DecisionError(redact_text(str(exc))) from exc
    except sarif.SarifError as exc:
        raise DecisionError(redact_text(str(exc))) from exc
    repository = str(plan["repository"])
    name = str(plan.get("name") or repository.rsplit("/", 1)[-1])
    ref = str(plan["ref"])
    commit = str(plan["commit_sha"])
    visibility = _visibility_value(plan.get("visibility"))
    results = int(plan.get("results") or 0)
    total = int(plan.get("total_results") or results)
    local = int(plan.get("repository_scope_results") or 0)
    rules = int(plan.get("rules") or 0)
    files = int(plan.get("files") or 0)
    paths = [str(path) for path in plan.get("paths") or []]
    detail = f"{results} results, {rules} rules, {files} files"
    if local:
        detail += f"; {local} repository-scope result(s) stay local"
    items: list[dict[str, Any]] = [
        _send_item("destination", "code_scanning", "Destination", "GitHub code scanning"),
        _send_item("repository", name, "GitHub repository", repository),
        _send_item("ref", ref, "Ref", ref),
        _send_item("commit", commit, "Commit", commit),
        _send_item("visibility", visibility, "Repository visibility", visibility),
        _send_item(
            "sarif",
            "sarif",
            "SARIF document",
            detail,
            results=results,
            total_results=total,
            repository_scope_results=local,
            rules=rules,
            files=files,
            paths=paths,
            digest=str(plan.get("digest") or ""),
        ),
        _send_item(
            "credential",
            "gh_cli",
            "Credential",
            f"{plan['credential']} (the token itself is never shown)",
        ),
    ]
    warnings = [
        f"Sends the run's SARIF document to GitHub code scanning; the results become visible to everyone who can "
        f"see {repository}.",
        "Results that name no location are left out of the upload: code scanning needs one.",
    ]
    if local:
        warnings.append(
            f"{local} of the run's {total} results name no location, so they stay on this machine."
        )
    return f"Upload the SARIF document of {run_id} to {repository}", items, warnings, CLASS_OFFMACHINE, plan


def _report_upload_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
    plan: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``sarif.upload_sarif`` with the plan the preview verified: exactly `agimaestro report upload` (ADR 0016 §1).

    The upload has no Engine job of its own, so it runs inline with the command's own timeout (``gh``'s 120 s), and the
    answer is the command's document: what was sent, what was left out and the upload's id. ``plan`` is the one the
    preview computed and the preview token verified, so the commit sends that document instead of running the
    pre-flight and building the document again; without it (a direct call) the plan is computed here.
    """
    from agi_maestro import sarif

    run_id = str(canonical["run_id"])
    try:
        chosen = plan if plan is not None else sarif.upload_plan(Path(db_path), run_id)
        return sarif.upload_sarif(
            Path(db_path),
            run_id,
            preflight=dict(chosen),
            include_advisories=bool(chosen.get("include_advisories")),
            document=chosen.get("document"),
        )
    except sarif.SarifUploadError as exc:
        raise DecisionError(redact_text(str(exc))) from exc
    except sarif.SarifError as exc:
        raise DecisionError(redact_text(str(exc))) from exc


def _advisories_export_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``advisories.export`` payload: one run and the advisories it names, or every open one.

    The command's own pre-flight runs here — the run's project, and every named advisory an open advisory of it — so
    an unknown run or an unknown advisory is ``400 invalid`` before the password is asked. An absent list is every
    open advisory of the run: that is the read the GUI's checklist makes before it names its own selection, and the
    convention ``advisories.export_plan`` documents. An empty list is refused: it is a selection of nothing, and it
    must never be read as every advisory the owner unchecked.
    """
    from agi_maestro import advisories

    _only_keys(FAMILY_ADVISORIES_EXPORT, payload, ("run_id", "advisories"))
    run_id = _run_id_of(payload)
    project_key = str(_run_row_of(Path(db_path), run_id)["project_key"])
    raw = payload.get("advisories")
    ids: list[str] = []
    if raw is not None:
        if not isinstance(raw, list):
            raise DecisionError("advisories must be a list of advisory ids, or absent.")
        if not raw:
            raise DecisionError("advisories names no advisory: select at least one, or leave the list out for all.")
        for index, entry in enumerate(raw):
            finding_id = str(entry or "").strip()
            if not SAFE_ID_PATTERN.match(finding_id):
                raise DecisionError(f"advisories[{index}] must be an advisory identifier.")
            if finding_id in ids:
                raise DecisionError(f"advisories names advisory '{finding_id}' twice.")
            ids.append(finding_id)
    open_ids = {
        str(row["finding_id"])
        for row in advisories.list_open_advisories(Path(db_path), project_key=project_key, run_id=run_id)
    }
    if not ids and not open_ids:
        raise DecisionError(f"Run '{run_id}' has no open advisory to export.")
    unknown = [finding_id for finding_id in ids if finding_id not in open_ids]
    if unknown:
        raise DecisionError(
            f"Not an open advisory of project '{project_key}': {', '.join(unknown)}."
        )
    return {"run_id": run_id, "advisories": ids}


def _advisories_export_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str, dict[str, Any]]:
    """The repository the issues are opened in, each issue's title and labels, and the ones already exported.

    ``advisories.export_plan`` is the function the command's confirmation reads, so the confirmation names the same
    issues the export opens. The visibility is said when ``gh`` names it: an issue is visible to everyone who can see
    the repository. A plan with nothing to open names no repository — the command's own early return, which makes no
    ``gh`` call — so the title and the items say only that every named advisory already has an issue. The plan is
    handed to the commit, which exports the one the preview token verified instead of resolving the repository again.
    """
    from agi_maestro import advisories

    run_id = str(canonical["run_id"])
    project_key = str(_run_row_of(Path(db_path), run_id)["project_key"])
    try:
        plan = advisories.export_plan(
            Path(db_path),
            project_key=project_key,
            finding_ids=canonical["advisories"],
            run_id=run_id,
        )
    except advisories.AdvisoryExportError as exc:
        raise DecisionError(redact_text(str(exc))) from exc
    repository = str(plan.get("repository") or "")
    visibility = _visibility_value(plan.get("visibility"))
    items: list[dict[str, Any]] = []
    if repository:
        items.append(_send_item("repository", repository.rsplit("/", 1)[-1], "GitHub repository", repository))
        items.append(_send_item("visibility", visibility, "Repository visibility", visibility))
    for issue in plan["issues"]:
        labels = [str(label) for label in issue["labels"]]
        items.append(
            _send_item(
                "issue",
                str(issue["finding_id"]),
                str(issue["title"]),
                f"labels: {', '.join(labels)}",
                labels=labels,
                severity=str(issue.get("severity") or ""),
                location=str(issue.get("location") or ""),
                exported=False,
            )
        )
    for skipped in plan["skipped"]:
        labels = [str(label) for label in skipped.get("labels") or []]
        items.append(
            _send_item(
                "skipped",
                str(skipped["finding_id"]),
                str(skipped.get("title") or skipped["finding_id"]),
                "already exported",
                labels=labels,
                severity=str(skipped.get("severity") or ""),
                location=str(skipped.get("location") or ""),
                exported=True,
            )
        )
    count = len(plan["issues"])
    warnings = []
    if repository:
        warnings.append(
            f"Opens GitHub issues that are visible to everyone who can see {repository}; an advisory that already "
            "has an issue is skipped."
        )
    else:
        warnings.append("Every named advisory already has an issue, so nothing is opened.")
    if count == 1:
        title = f"Open 1 advisory as a GitHub issue in {repository}" if repository else "Open 1 advisory as a GitHub issue"
    elif repository:
        title = f"Open {count} advisories as GitHub issues in {repository}"
    else:
        title = f"Open {count} advisories as GitHub issues"
    return title, items, warnings, CLASS_OFFMACHINE, plan


def _advisories_export_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
    plan: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``advisories.export_document`` with the plan the preview verified: exactly `agimaestro advisories export`.

    ``plan`` is the one the preview computed and the preview token verified, so the commit exports that plan instead of
    resolving the repository with a second ``gh repo view`` and re-reading the advisories; without it (a direct call)
    the plan is computed here.
    """
    from agi_maestro import advisories

    run_id = str(canonical["run_id"])
    project_key = str(_run_row_of(Path(db_path), run_id)["project_key"])
    try:
        chosen = plan
        if chosen is None:
            chosen = advisories.export_plan(
                Path(db_path),
                project_key=project_key,
                finding_ids=canonical["advisories"],
                run_id=run_id,
            )
        return advisories.export_document(
            Path(db_path),
            project_key=project_key,
            finding_ids=canonical["advisories"],
            run_id=run_id,
            jsonl_path=jsonl_path,
            plan=dict(chosen),
        )
    except advisories.AdvisoryExportError as exc:
        raise DecisionError(redact_text(str(exc))) from exc


def _webhook_set_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``notify.webhook_set`` payload: the address and the format the terminal's ``--format`` sets.

    The address is validated by the command's own check (``https://`` only, no userinfo, no whitespace), whose message
    never repeats it, so a refused address writes nothing. The format is one of ``WEBHOOK_FORMATS`` and defaults to
    ``generic``, which is what the terminal's plain ``notify webhook set`` stores. There is no secret: the terminal's
    command takes none, so the GUI adds none.
    """
    from agi_maestro import notifications

    _only_keys(FAMILY_NOTIFY_WEBHOOK_SET, payload, ("url", "format"))
    url = payload.get("url")
    if not isinstance(url, str) or not url.strip():
        raise DecisionError("url must be the webhook's https:// address.")
    try:
        target = notifications.validate_webhook_url(url)
    except ValueError as exc:
        raise DecisionError(redact_text(str(exc))) from exc
    raw_format = payload.get("format")
    if raw_format is None:
        fmt = notifications.DEFAULT_WEBHOOK_FORMAT
    elif not isinstance(raw_format, str) or raw_format.strip().lower() not in notifications.WEBHOOK_FORMATS:
        raise DecisionError(f"format must be one of {', '.join(notifications.WEBHOOK_FORMATS)}.")
    else:
        fmt = raw_format.strip().lower()
    return {"url": target, "format": fmt}


def _webhook_set_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The webhook by its scheme and host only, its format, the events that leave the machine and the fields of each POST.

    ``notifications.webhook_plan`` is the function the command's own progress reads, and it never carries the address's
    path or its query: the confirmation names the host, which is what leaves the machine's control (ADR 0019 §2.4).
    The format is named too — ``generic``, ``ntfy`` or ``discord`` — because it decides the body each POST carries, and
    the fields are the ones that format actually sends, not every field the generic body has.
    """
    from agi_maestro import notifications

    try:
        plan = notifications.webhook_plan(str(canonical["url"]), str(canonical["format"]))
    except ValueError as exc:
        raise DecisionError(redact_text(str(exc))) from exc
    origin = str(plan["origin"])
    host = origin.split("://", 1)[-1]
    fmt = str(plan["format"])
    events = [str(event) for event in plan["events"]]
    fields = [str(field) for field in plan["fields"]]
    items: list[dict[str, Any]] = [
        _send_item(
            "webhook",
            host,
            "Webhook",
            f"{origin} ({fmt})",
            origin=origin,
            format=fmt,
            events=events,
            payload_fields=fields,
        )
    ]
    warnings = [
        f"Every enabled notification event is POSTed to {origin} as {fmt}; the address's path and query are never "
        "shown.",
    ]
    return f"Set the notification webhook to {origin}", items, warnings, CLASS_OFFMACHINE


def _webhook_set_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``notifications.write_webhook``: exactly `agimaestro notify webhook set`, and the host it names.

    The answer names the host, the format and the file — never the address, its path or its query (ADR 0019 §2.4).
    """
    from agi_maestro import notifications

    try:
        document = notifications.write_webhook(str(canonical["url"]), str(canonical["format"]))
    except ValueError as exc:
        raise DecisionError(redact_text(str(exc))) from exc
    return {
        "status": "SET",
        "origin": notifications.webhook_origin(str(canonical["url"])),
        "format": str(document["format"]),
        "path": str(document["path"]),
        "restricted": bool(document.get("restricted")),
    }


def _webhook_remove_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``notify.webhook_remove`` payload: the command takes no argument."""
    _only_keys(FAMILY_NOTIFY_WEBHOOK_REMOVE, payload, ())
    return {}


def _webhook_remove_preview(
    db_path: Path, canonical: Mapping[str, Any]
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The host that stops receiving events, and that the address is deleted."""
    from agi_maestro import notifications

    stored = notifications.read_webhook()
    if stored is None:
        raise DecisionError("No webhook is set, so there is nothing to remove.")
    origin = notifications.webhook_origin(str(stored["url"]))
    host = origin.split("://", 1)[-1]
    items: list[dict[str, Any]] = [
        _send_item(
            "webhook",
            host,
            "Webhook",
            origin,
            origin=origin,
            events=[],
            payload_fields=[],
            before="set",
            after="removed",
        )
    ]
    warnings = [f"{origin} stops receiving events; the desktop channel is unaffected."]
    return "Remove the notification webhook", items, warnings, CLASS_OFFMACHINE


def _webhook_remove_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``notifications.remove_webhook_document``: exactly `agimaestro notify webhook remove`."""
    from agi_maestro import notifications

    stored = notifications.read_webhook()
    origin = notifications.webhook_origin(str(stored["url"])) if stored is not None else ""
    document = notifications.remove_webhook_document()
    return {
        "status": "REMOVED" if document["removed"] else "NOT_SET",
        "origin": origin,
        "path": str(document["path"]),
    }


def _engine_rotate_token_payload(payload: Mapping[str, Any], db_path: Path) -> dict[str, Any]:
    """The canonical ``engine.rotate_token`` payload: the command takes no argument."""
    _only_keys(FAMILY_ENGINE_ROTATE_TOKEN, payload, ())
    return {}


def _token_clients() -> list[str]:
    """The names of what really uses the Engine's API token, as the confirmation lists them.

    ``engine-token`` (``agm_engine_...``) is read by the HTTP API only: a client that sends it as a bearer to
    ``/api/v1``, and the SSE streams those clients open with it. The program keeps no list of them, so the entry says
    that instead of inventing names. MCP clients are *not* in the list: each one authenticates over stdio with its own
    ``AGI_MAESTRO_MCP_TOKEN`` (``agm_...``, hashed in ``mcp_clients``), so rotating ``engine-token`` leaves them
    working — the warning says so.
    """
    return [
        "HTTP clients that send the token as a bearer to /api/v1 (the program keeps no list of them)",
        "SSE streams opened with the token as a bearer (GET /api/v1/events)",
    ]


def _engine_rotate_token_preview(
    db_path: Path, canonical: Mapping[str, Any], *, home: Path | None = None
) -> tuple[str, list[dict[str, Any]], list[str], str]:
    """The token replaced, the file the new one is written to, what stops working and that the GUI is unaffected.

    The new token is never part of the answer: the confirmation names the file it is written to and the clients the
    token really serves — the HTTP ``/api/v1`` bearer clients and their SSE streams — and says that the GUI signs in
    with its own cookie and that MCP clients use their own tokens (ADR 0019 §2.4).
    """
    from agi_maestro.engine import api

    data_home = Path(home) if home is not None else _home_of(db_path)
    path = api.token_path(data_home)
    items: list[dict[str, Any]] = [
        _send_item(
            "token",
            "api_token",
            "API token",
            "replaced",
            path=str(path),
            clients=_token_clients(),
            before="current",
            after="replaced",
        ),
        _send_item(
            "session",
            "gui_session",
            "This GUI session",
            "unaffected: the GUI uses its own session cookie",
        ),
    ]
    warnings = [
        "Every client that uses the API token stops working until it is given the new one; the new token is written "
        "to the file above and is never returned.",
        "MCP clients are unaffected: each one authenticates with its own AGI_MAESTRO_MCP_TOKEN, not with this token.",
    ]
    return "Rotate the Engine's API token", items, warnings, CLASS_OFFMACHINE


def _engine_rotate_token_commit(
    db_path: Path,
    canonical: Mapping[str, Any],
    *,
    actor: str,
    jsonl_path: Path | None,
    app_home: Path | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``api.rotate_token``: exactly `agimaestro engine rotate-token`, without the token in the answer.

    The command prints the token once, for the user to put in a client's configuration; the GUI never returns it
    (ADR 0019 §2.4), so the answer names the file and says the token was not returned.
    """
    from agi_maestro.engine import api

    if app_home is None:
        raise DecisionError("Rotating the token needs the data directory.")
    home = Path(app_home)
    api.rotate_token(home)
    return {"status": "ROTATED", "token_path": str(api.token_path(home)), "token_returned": False}


# --- the registry ----------------------------------------------------------------------------------------------------
# The families whose validation checks a path against the data directory, so ``validate`` hands them ``home``.
_HOME_VALIDATORS: frozenset[str] = frozenset({FAMILY_CONFIG_SET, FAMILY_CONFIG_RESET})

_VALIDATORS: dict[str, Callable[..., dict[str, Any]]] = {
    FAMILY_FINDINGS_DECIDE: _decide_payload,
    FAMILY_FINDINGS_UNMERGE: _unmerge_payload,
    FAMILY_LEARNING_UNDO: _undo_payload,
    FAMILY_EXECUTION_AUTHORIZE: _authorize_payload,
    FAMILY_EXECUTION_RESUME: _resume_payload,
    FAMILY_PROJECT_SETTINGS: _project_settings_payload,
    FAMILY_CONFIG_SET: _config_set_payload,
    FAMILY_CONFIG_RESET: _config_reset_payload,
    FAMILY_ROUTING_PROPOSAL_APPROVE: _routing_proposal_payload,
    FAMILY_ROUTING_PROPOSAL_REJECT: _routing_reject_payload,
    FAMILY_ROUTING_RESTORE: _routing_restore_payload,
    FAMILY_ROUTING_DEACTIVATE: _routing_deactivate_payload,
    FAMILY_ROUTING_AUTO_APPROVE: _routing_auto_approve_payload,
    FAMILY_ROUTING_PINS_SET: _routing_pins_set_payload,
    FAMILY_ROUTING_TABLE_APPLY: _routing_table_apply_payload,
    FAMILY_RUBRICS_APPROVE: _rubrics_approve_payload,
    FAMILY_RUBRICS_REVOKE: _rubrics_revoke_payload,
    FAMILY_SUPPRESSIONS_APPROVE: _suppressions_approve_payload,
    FAMILY_SUPPRESSIONS_REVOKE: _suppressions_revoke_payload,
    FAMILY_LEARNING_DISABLE: _learning_switch_payload,
    FAMILY_LEARNING_ENABLE: _learning_switch_payload,
    FAMILY_DELIVERY_START: _delivery_start_payload,
    FAMILY_AUDIT_START: _audit_start_payload,
    FAMILY_SCHEDULE_RUN_NOW: _schedule_run_now_payload,
    FAMILY_JOBS_CANCEL: _jobs_cancel_payload,
    FAMILY_JOBS_RESUME: _jobs_resume_payload,
    FAMILY_VERIFICATION_RECOVER: _verification_recover_payload,
    FAMILY_MAINTENANCE_BACKUP: _maintenance_backup_payload,
    FAMILY_MAINTENANCE_INTEGRITY_CHECK: _maintenance_integrity_payload,
    FAMILY_MAINTENANCE_PRUNE: _maintenance_prune_payload,
    FAMILY_NOTIFY_TEST: _notify_test_payload,
    FAMILY_GUI_LOGOUT_ALL: _gui_logout_all_payload,
    FAMILY_CONFIG_SET_TABLE: _config_table_payload,
    FAMILY_SCHEDULE_SET: _schedule_set_payload,
    FAMILY_SCHEDULE_ENABLE: _schedule_enable_payload,
    FAMILY_SCHEDULE_DISABLE: _schedule_disable_payload,
    FAMILY_PROJECT_REGISTER: _project_register_payload,
    FAMILY_PROJECT_REMOVE: _project_remove_payload,
    FAMILY_APPLY_POLICY_SET: _apply_policy_set_payload,
    FAMILY_APPLY_POLICY_REMOVE: _apply_policy_remove_payload,
    FAMILY_ADVISOR_SET: _advisor_set_payload,
    FAMILY_MODELS_SYNC: _models_sync_payload,
    FAMILY_MODELS_MEASURE: _models_measure_payload,
    FAMILY_MODELS_PROBE: _models_probe_payload,
    FAMILY_MODELS_RESEARCH: _models_research_payload,
    FAMILY_MODELS_EVIDENCE: _models_evidence_payload,
    FAMILY_MODELS_SETUP: _models_setup_payload,
    FAMILY_MODELS_PROPOSE: _models_propose_payload,
    FAMILY_MODELS_REVIEW: _models_review_payload,
    FAMILY_MODELS_DISPATCH: _models_dispatch_payload,
    FAMILY_REMEDIATIONS_REPLAN: _remediations_replan_payload,
    FAMILY_EXECUTION_START: _execution_start_payload,
    FAMILY_ENGINE_RESTART: _engine_restart_payload,
    FAMILY_ENGINE_STOP: _engine_stop_payload,
    FAMILY_TOOLS_PULL: _tools_pull_payload,
    FAMILY_EMBEDDINGS_SET: _embeddings_set_payload,
    FAMILY_EMBEDDINGS_PROVIDER_SET: _embeddings_provider_set_payload,
    FAMILY_EMBEDDINGS_PROVIDER_REMOVE: _embeddings_provider_remove_payload,
    FAMILY_ENGINE_INSTALL: _engine_install_payload,
    FAMILY_ENGINE_UNINSTALL: _engine_uninstall_payload,
    FAMILY_MCP_REGISTER: _mcp_register_payload,
    FAMILY_MCP_REVOKE: _mcp_revoke_payload,
    FAMILY_CONTEXT_SET: _context_set_payload,
    FAMILY_CONTEXT_REMOVE: _context_remove_payload,
    FAMILY_CONTEXT_CHECK: _context_check_payload,
    FAMILY_RUNTIME_ADD: _runtime_add_payload,
    FAMILY_RUNTIME_REMOVE: _runtime_remove_payload,
    FAMILY_RUNTIME_EXPOSURE: _runtime_exposure_payload,
    FAMILY_BENCH_RUN: _bench_run_payload,
    FAMILY_RUNTIME_PULL: _runtime_pull_payload,
    FAMILY_SCHEDULE_RUN_ALL: _schedule_run_all_payload,
    FAMILY_MAINTENANCE_RECOVER: _maintenance_recover_payload,
    FAMILY_UPKEEP_UNDO: _upkeep_undo_payload,
    FAMILY_UPKEEP_RUN: _upkeep_run_payload,
    FAMILY_UPDATE_CHECK: _update_check_payload,
    FAMILY_UPDATE_INSTALL: _update_install_payload,
    FAMILY_MAINTENANCE_VERIFY_BACKUP: _maintenance_verify_backup_payload,
    FAMILY_REPORT_UPLOAD: _report_upload_payload,
    FAMILY_ADVISORIES_EXPORT: _advisories_export_payload,
    FAMILY_NOTIFY_WEBHOOK_SET: _webhook_set_payload,
    FAMILY_NOTIFY_WEBHOOK_REMOVE: _webhook_remove_payload,
    FAMILY_ENGINE_ROTATE_TOKEN: _engine_rotate_token_payload,
}
# The previews that read the data directory as well as the database: the retention pass lists the reports, the
# logs, the backups and the quarantine of the data directory, the Engine's control reads ``engine.json`` there, the
# Off-machine families build the entry, the launcher and the client's environment for it, and the token's rotation
# names the file the new token is written to, so their previews take the home the caller knows.
_HOME_PREVIEWS: frozenset[str] = frozenset(
    {
        FAMILY_MAINTENANCE_PRUNE,
        FAMILY_ENGINE_RESTART,
        FAMILY_ENGINE_STOP,
        FAMILY_TOOLS_PULL,
        FAMILY_EMBEDDINGS_SET,
        FAMILY_EMBEDDINGS_PROVIDER_SET,
        FAMILY_EMBEDDINGS_PROVIDER_REMOVE,
        FAMILY_ENGINE_INSTALL,
        FAMILY_ENGINE_UNINSTALL,
        FAMILY_MCP_REGISTER,
        FAMILY_MAINTENANCE_VERIFY_BACKUP,
        FAMILY_ENGINE_ROTATE_TOKEN,
        FAMILY_UPKEEP_UNDO,
        FAMILY_UPKEEP_RUN,
        FAMILY_UPDATE_CHECK,
        FAMILY_UPDATE_INSTALL,
    }
)
_PREVIEWS: dict[str, Callable[..., tuple[str, list[dict[str, Any]], list[str], str]]] = {
    FAMILY_FINDINGS_DECIDE: _decide_preview,
    FAMILY_FINDINGS_UNMERGE: _unmerge_preview,
    FAMILY_LEARNING_UNDO: _undo_preview,
    FAMILY_EXECUTION_AUTHORIZE: _authorize_preview,
    FAMILY_EXECUTION_RESUME: _resume_preview,
    FAMILY_PROJECT_SETTINGS: _project_settings_preview,
    FAMILY_CONFIG_SET: _config_set_preview,
    FAMILY_CONFIG_RESET: _config_reset_preview,
    FAMILY_ROUTING_PROPOSAL_APPROVE: _routing_proposal_preview,
    FAMILY_ROUTING_PROPOSAL_REJECT: _routing_reject_preview,
    FAMILY_ROUTING_RESTORE: _routing_restore_preview,
    FAMILY_ROUTING_DEACTIVATE: _routing_deactivate_preview,
    FAMILY_ROUTING_AUTO_APPROVE: _routing_auto_approve_preview,
    FAMILY_ROUTING_PINS_SET: _routing_pins_set_preview,
    FAMILY_ROUTING_TABLE_APPLY: _routing_table_apply_preview,
    FAMILY_RUBRICS_APPROVE: _rubrics_approve_preview,
    FAMILY_RUBRICS_REVOKE: _rubrics_revoke_preview,
    FAMILY_SUPPRESSIONS_APPROVE: _suppressions_approve_preview,
    FAMILY_SUPPRESSIONS_REVOKE: _suppressions_revoke_preview,
    FAMILY_LEARNING_DISABLE: _learning_disable_preview,
    FAMILY_LEARNING_ENABLE: _learning_enable_preview,
    FAMILY_DELIVERY_START: _delivery_start_preview,
    FAMILY_AUDIT_START: _audit_start_preview,
    FAMILY_SCHEDULE_RUN_NOW: _schedule_run_now_preview,
    FAMILY_JOBS_CANCEL: _jobs_cancel_preview,
    FAMILY_JOBS_RESUME: _jobs_resume_preview,
    FAMILY_VERIFICATION_RECOVER: _verification_recover_preview,
    FAMILY_MAINTENANCE_BACKUP: _maintenance_backup_preview,
    FAMILY_MAINTENANCE_INTEGRITY_CHECK: _maintenance_integrity_preview,
    FAMILY_MAINTENANCE_PRUNE: _maintenance_prune_preview,
    FAMILY_NOTIFY_TEST: _notify_test_preview,
    FAMILY_GUI_LOGOUT_ALL: _gui_logout_all_preview,
    FAMILY_CONFIG_SET_TABLE: _config_table_preview,
    FAMILY_SCHEDULE_SET: _schedule_set_preview,
    FAMILY_SCHEDULE_ENABLE: _schedule_enable_preview,
    FAMILY_SCHEDULE_DISABLE: _schedule_disable_preview,
    FAMILY_PROJECT_REGISTER: _project_register_preview,
    FAMILY_PROJECT_REMOVE: _project_remove_preview,
    FAMILY_APPLY_POLICY_SET: _apply_policy_set_preview,
    FAMILY_APPLY_POLICY_REMOVE: _apply_policy_remove_preview,
    FAMILY_ADVISOR_SET: _advisor_set_preview,
    FAMILY_MODELS_SYNC: _models_sync_preview,
    FAMILY_MODELS_MEASURE: _models_measure_preview,
    FAMILY_MODELS_PROBE: _models_probe_preview,
    FAMILY_MODELS_RESEARCH: _models_research_preview,
    FAMILY_MODELS_EVIDENCE: _models_evidence_preview,
    FAMILY_MODELS_SETUP: _models_setup_preview,
    FAMILY_MODELS_PROPOSE: _models_propose_preview,
    FAMILY_MODELS_REVIEW: _models_review_preview,
    FAMILY_MODELS_DISPATCH: _models_dispatch_preview,
    FAMILY_REMEDIATIONS_REPLAN: _remediations_replan_preview,
    FAMILY_EXECUTION_START: _execution_start_preview,
    FAMILY_ENGINE_RESTART: _engine_restart_preview,
    FAMILY_ENGINE_STOP: _engine_stop_preview,
    FAMILY_TOOLS_PULL: _tools_pull_preview,
    FAMILY_EMBEDDINGS_SET: _embeddings_set_preview,
    FAMILY_EMBEDDINGS_PROVIDER_SET: _embeddings_provider_set_preview,
    FAMILY_EMBEDDINGS_PROVIDER_REMOVE: _embeddings_provider_remove_preview,
    FAMILY_ENGINE_INSTALL: _engine_install_preview,
    FAMILY_ENGINE_UNINSTALL: _engine_uninstall_preview,
    FAMILY_MCP_REGISTER: _mcp_register_preview,
    FAMILY_MCP_REVOKE: _mcp_revoke_preview,
    FAMILY_CONTEXT_SET: _context_set_preview,
    FAMILY_CONTEXT_REMOVE: _context_remove_preview,
    FAMILY_CONTEXT_CHECK: _context_check_preview,
    FAMILY_RUNTIME_ADD: _runtime_add_preview,
    FAMILY_RUNTIME_REMOVE: _runtime_remove_preview,
    FAMILY_RUNTIME_EXPOSURE: _runtime_exposure_preview,
    FAMILY_BENCH_RUN: _bench_run_preview,
    FAMILY_RUNTIME_PULL: _runtime_pull_preview,
    FAMILY_SCHEDULE_RUN_ALL: _schedule_run_all_preview,
    FAMILY_MAINTENANCE_RECOVER: _maintenance_recover_preview,
    FAMILY_UPKEEP_UNDO: _upkeep_undo_preview,
    FAMILY_UPKEEP_RUN: _upkeep_run_preview,
    FAMILY_UPDATE_CHECK: _update_check_preview,
    FAMILY_UPDATE_INSTALL: _update_install_preview,
    FAMILY_MAINTENANCE_VERIFY_BACKUP: _maintenance_verify_backup_preview,
    FAMILY_REPORT_UPLOAD: _report_upload_preview,
    FAMILY_ADVISORIES_EXPORT: _advisories_export_preview,
    FAMILY_NOTIFY_WEBHOOK_SET: _webhook_set_preview,
    FAMILY_NOTIFY_WEBHOOK_REMOVE: _webhook_remove_preview,
    FAMILY_ENGINE_ROTATE_TOKEN: _engine_rotate_token_preview,
}
_COMMITS: dict[str, Callable[..., dict[str, Any]]] = {
    FAMILY_FINDINGS_DECIDE: _decide_commit,
    FAMILY_FINDINGS_UNMERGE: _unmerge_commit,
    FAMILY_LEARNING_UNDO: _undo_commit,
    FAMILY_EXECUTION_AUTHORIZE: _authorize_commit,
    FAMILY_EXECUTION_RESUME: _resume_commit,
    FAMILY_PROJECT_SETTINGS: _project_settings_commit,
    FAMILY_CONFIG_SET: _config_set_commit,
    FAMILY_CONFIG_RESET: _config_reset_commit,
    FAMILY_ROUTING_PROPOSAL_APPROVE: _routing_proposal_approve_commit,
    FAMILY_ROUTING_PROPOSAL_REJECT: _routing_proposal_reject_commit,
    FAMILY_ROUTING_RESTORE: _routing_restore_commit,
    FAMILY_ROUTING_DEACTIVATE: _routing_deactivate_commit,
    FAMILY_ROUTING_AUTO_APPROVE: _routing_auto_approve_commit,
    FAMILY_ROUTING_PINS_SET: _routing_pins_set_commit,
    FAMILY_ROUTING_TABLE_APPLY: _routing_table_apply_commit,
    FAMILY_RUBRICS_APPROVE: _rubrics_approve_commit,
    FAMILY_RUBRICS_REVOKE: _rubrics_revoke_commit,
    FAMILY_SUPPRESSIONS_APPROVE: _suppressions_approve_commit,
    FAMILY_SUPPRESSIONS_REVOKE: _suppressions_revoke_commit,
    FAMILY_LEARNING_DISABLE: _learning_disable_commit,
    FAMILY_LEARNING_ENABLE: _learning_enable_commit,
    FAMILY_DELIVERY_START: _delivery_start_commit,
    FAMILY_AUDIT_START: _audit_start_commit,
    FAMILY_SCHEDULE_RUN_NOW: _schedule_run_now_commit,
    FAMILY_JOBS_CANCEL: _jobs_cancel_commit,
    FAMILY_JOBS_RESUME: _jobs_resume_commit,
    FAMILY_VERIFICATION_RECOVER: _verification_recover_commit,
    FAMILY_MAINTENANCE_BACKUP: _maintenance_backup_commit,
    FAMILY_MAINTENANCE_INTEGRITY_CHECK: _maintenance_integrity_commit,
    FAMILY_MAINTENANCE_PRUNE: _maintenance_prune_commit,
    FAMILY_NOTIFY_TEST: _notify_test_commit,
    FAMILY_GUI_LOGOUT_ALL: _gui_logout_all_commit,
    FAMILY_CONFIG_SET_TABLE: _config_set_table_commit,
    FAMILY_SCHEDULE_SET: _schedule_set_commit,
    FAMILY_SCHEDULE_ENABLE: _schedule_enable_commit,
    FAMILY_SCHEDULE_DISABLE: _schedule_disable_commit,
    FAMILY_PROJECT_REGISTER: _project_register_commit,
    FAMILY_PROJECT_REMOVE: _project_remove_commit,
    FAMILY_APPLY_POLICY_SET: _apply_policy_set_commit,
    FAMILY_APPLY_POLICY_REMOVE: _apply_policy_remove_commit,
    FAMILY_ADVISOR_SET: _advisor_set_commit,
    FAMILY_MODELS_SYNC: _models_sync_commit,
    FAMILY_MODELS_MEASURE: _models_measure_commit,
    FAMILY_MODELS_PROBE: _models_probe_commit,
    FAMILY_MODELS_RESEARCH: _models_research_commit,
    FAMILY_MODELS_EVIDENCE: _models_evidence_commit,
    FAMILY_MODELS_SETUP: _models_setup_commit,
    FAMILY_MODELS_PROPOSE: _models_propose_commit,
    FAMILY_MODELS_REVIEW: _models_review_commit,
    FAMILY_MODELS_DISPATCH: _models_dispatch_commit,
    FAMILY_REMEDIATIONS_REPLAN: _remediations_replan_commit,
    FAMILY_EXECUTION_START: _execution_start_commit,
    FAMILY_ENGINE_RESTART: _engine_restart_commit,
    FAMILY_ENGINE_STOP: _engine_stop_commit,
    FAMILY_TOOLS_PULL: _tools_pull_commit,
    FAMILY_EMBEDDINGS_SET: _embeddings_set_commit,
    FAMILY_EMBEDDINGS_PROVIDER_SET: _embeddings_provider_set_commit,
    FAMILY_EMBEDDINGS_PROVIDER_REMOVE: _embeddings_provider_remove_commit,
    FAMILY_ENGINE_INSTALL: _engine_install_commit,
    FAMILY_ENGINE_UNINSTALL: _engine_uninstall_commit,
    FAMILY_MCP_REGISTER: _mcp_register_commit,
    FAMILY_MCP_REVOKE: _mcp_revoke_commit,
    FAMILY_CONTEXT_SET: _context_set_commit,
    FAMILY_CONTEXT_REMOVE: _context_remove_commit,
    FAMILY_CONTEXT_CHECK: _context_check_commit,
    FAMILY_RUNTIME_ADD: _runtime_add_commit,
    FAMILY_RUNTIME_REMOVE: _runtime_remove_commit,
    FAMILY_RUNTIME_EXPOSURE: _runtime_exposure_commit,
    FAMILY_BENCH_RUN: _bench_run_commit,
    FAMILY_RUNTIME_PULL: _runtime_pull_commit,
    FAMILY_SCHEDULE_RUN_ALL: _schedule_run_all_commit,
    FAMILY_MAINTENANCE_RECOVER: _maintenance_recover_commit,
    FAMILY_UPKEEP_UNDO: _upkeep_undo_commit,
    FAMILY_UPKEEP_RUN: _upkeep_run_commit,
    FAMILY_UPDATE_CHECK: _update_check_commit,
    FAMILY_UPDATE_INSTALL: _update_install_commit,
    FAMILY_MAINTENANCE_VERIFY_BACKUP: _maintenance_verify_backup_commit,
    FAMILY_REPORT_UPLOAD: _report_upload_commit,
    FAMILY_ADVISORIES_EXPORT: _advisories_export_commit,
    FAMILY_NOTIFY_WEBHOOK_SET: _webhook_set_commit,
    FAMILY_NOTIFY_WEBHOOK_REMOVE: _webhook_remove_commit,
    FAMILY_ENGINE_ROTATE_TOKEN: _engine_rotate_token_commit,
}

# The families whose preview computes a plan the commit reuses: the pre-flight and the document of an upload, the
# repository and the advisories of an export, the remote and visibility of a project that publishes its reports, and
# the probe and the calibration of a remote embedding provider. Their preview answers a fifth part — the plan — and
# their commit takes it, so the commit sends what the preview token verified instead of repeating the reads, the `gh`
# calls and the provider's own requests (ADR 0019 §2.1, ADR 0020 §6, ADR 0021 §2). Every other family's preview
# answers four parts and its commit takes none.
_PLAN_COMMITS: frozenset[str] = frozenset(
    {
        FAMILY_REPORT_UPLOAD,
        FAMILY_ADVISORIES_EXPORT,
        FAMILY_PROJECT_SETTINGS,
        FAMILY_EMBEDDINGS_PROVIDER_SET,
    }
)


def family_of(value: Any) -> str:
    """One family name, or a ``DecisionError`` naming the ones there are."""
    name = str(value or "").strip()
    if name not in _VALIDATORS:
        raise DecisionError(f"Unknown decision family '{value}': use one of {', '.join(ALL_FAMILIES)}.")
    return name


def validate(
    family: Any, payload: Any, db_path: Path | str, *, home: Path | str | None = None
) -> dict[str, Any]:
    """The canonical payload of one family, or a ``DecisionError`` saying what is wrong with it.

    The canonical payload is what the preview token and a proposal's basis are computed over, so it holds only the
    fields the decision really uses: a note that is absent is ``None``, a decision is upper-cased, and the order of
    the items is the order the owner confirmed. ``home`` is the data directory, for the families that check a path
    against it (``_HOME_VALIDATORS``); without it they read the platform's default.
    """
    name = family_of(family)
    if not isinstance(payload, Mapping):
        raise DecisionError("payload must be an object.")
    if name in _HOME_VALIDATORS:
        return _VALIDATORS[name](payload, Path(db_path), home=Path(home) if home is not None else None)
    return _VALIDATORS[name](payload, Path(db_path))


def _document(
    db_path: Path | str, family: Any, payload: Any, *, home: Path | str | None = None
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """The family, the canonical payload and the preview document (without a token) as the state is now.

    The document carries the family's class (ADR 0019 §2.1) and ``critical`` as ``class != "routine"``, which is what
    the GUI of ADR 0018 reads: a ``routine`` family commits with the session alone, a ``critical`` or ``offmachine``
    one also needs the GUI password. ``home`` is the data directory, for the previews that read it as well as the
    database (``_HOME_PREVIEWS``); without it those previews read the database's own location.
    """
    name = family_of(family)
    canonical = validate(name, payload, db_path, home=home)
    preview = _PREVIEWS[name]
    if name in _HOME_PREVIEWS:
        result = preview(Path(db_path), canonical, home=Path(home) if home is not None else None)
    else:
        result = preview(Path(db_path), canonical)
    title, items, warnings, operation_class, plan = _preview_parts(result)
    document = {
        "family": name,
        "class": str(operation_class),
        "critical": str(operation_class) != CLASS_ROUTINE,
        "title": title,
        "items": items,
        "warnings": warnings,
    }
    return name, canonical, document, plan


def _preview_parts(result: Any) -> tuple[str, list[dict[str, Any]], list[str], str, Any]:
    """A preview's four parts, and the plan it computed when it computed one.

    The families of ``_PLAN_COMMITS`` answer a fifth part — the plan their commit reuses — and every other family
    answers four. One reader here keeps the registry uniform: a preview is called the same way whatever it answers.
    """
    parts = list(result)
    if len(parts) == 5:
        title, items, warnings, operation_class, plan = parts
        return title, items, warnings, operation_class, plan
    title, items, warnings, operation_class = parts
    return title, items, warnings, operation_class, None


def preview(
    db_path: Path | str,
    family: Any,
    payload: Any,
    *,
    clock: Callable[[], Any] | None = None,
    home: Path | str | None = None,
) -> dict[str, Any]:
    """``POST /ui/api/decisions/preview``: what will happen, and the token that pins it (ADR 0018 §3)."""
    name, canonical, document, _ = _document(db_path, family, payload, home=home)
    token, expires_at = issue_token(name, canonical, document["items"], clock=clock)
    return {**document, "preview_token": token, "expires_at": expires_at}


def recompute(
    db_path: Path | str, family: Any, payload: Any, *, home: Path | str | None = None
) -> tuple[str, dict[str, Any], dict[str, Any], Any]:
    """The family, the canonical payload, the preview document as the state is now, and the plan it computed.

    The plan is the preview's own answer for the families of ``_PLAN_COMMITS`` and ``None`` for every other: the
    route hands it to :func:`commit`, so the commit sends what the preview token verified instead of repeating the
    reads and the ``gh`` calls the preview already made (ADR 0019 §2.1).
    """
    return _document(db_path, family, payload, home=home)


def commit(
    db_path: Path | str,
    family: Any,
    payload: Any,
    *,
    actor: str | None = None,
    jsonl_path: Path | None = None,
    app_home: Path | str | None = None,
    ensure: Any = None,
    engine_control: Mapping[str, Any] | None = None,
    plan: Any = None,
) -> dict[str, Any]:
    """Run one family's own code path, with ``channel = "gui"`` and ``decided_by`` the operating-system user.

    The payload is validated again, so the function is safe on its own; the route has already checked the preview
    token and, for a critical family, the password. The advisor guard is applied here, as the terminal path applies
    it, so a decision route reached from an advisor process changes nothing. ``app_home`` and ``ensure`` are for a
    family that enqueues work (``execution.resume``, ``execution.start``, the ``models`` families and
    ``remediations.replan``): the data directory the job's log lives in, and what a queued job calls instead of
    starting an Engine (the API runs inside one, so it passes its own no-op). ``engine_control`` is the Engine's own
    two seams — ``restart`` and ``stop`` — so a test drives ``engine.restart``, ``engine.stop`` and the stop of
    ``engine.install``/``engine.uninstall`` without starting or stopping a real Engine. ``plan`` is the plan the
    preview computed for the two families of ``_PLAN_COMMITS`` (the route passes the one the preview token verified),
    so the commit sends what the owner confirmed; every other family takes none.
    """
    name = family_of(family)
    _refuse_under_advisor(f"The '{name}' decision")
    canonical = validate(name, payload, db_path, home=app_home)
    if name in _PLAN_COMMITS:
        return _COMMITS[name](
            Path(db_path),
            canonical,
            actor=str(actor or os_user()),
            jsonl_path=jsonl_path,
            app_home=Path(app_home) if app_home is not None else None,
            ensure=ensure,
            engine_control=engine_control,
            plan=plan,
        )
    return _COMMITS[name](
        Path(db_path),
        canonical,
        actor=str(actor or os_user()),
        jsonl_path=jsonl_path,
        app_home=Path(app_home) if app_home is not None else None,
        ensure=ensure,
        engine_control=engine_control,
    )


# --- the proposals (the advisor's cards) -----------------------------------------------------------------------------

def _proposal_id(moment: datetime) -> str:
    return f"PROP-{moment.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"


def _proposal_document(row: Mapping[str, Any], *, stale: bool, preview: Mapping[str, Any]) -> dict[str, Any]:
    """One proposal as the panel's card reads it."""
    return {
        "proposal_id": str(row.get("proposal_id") or ""),
        "created_at": str(row.get("created_at") or ""),
        "expires_at": str(row.get("expires_at") or ""),
        "family": str(row.get("family") or ""),
        "rationale": str(row.get("rationale") or ""),
        "status": str(row.get("status") or PROPOSAL_PENDING),
        "stale": bool(stale),
        "preview": dict(preview),
    }


def _stored_payload(row: Mapping[str, Any]) -> dict[str, Any]:
    """A proposal's stored canonical payload, or a ``DecisionError`` when the row cannot be read."""
    try:
        payload = json.loads(str(row.get("payload_json") or "{}"))
    except (TypeError, ValueError) as exc:
        raise DecisionError(f"Proposal '{row.get('proposal_id')}' has an unreadable payload.") from exc
    if not isinstance(payload, dict):
        raise DecisionError(f"Proposal '{row.get('proposal_id')}' has an unreadable payload.")
    return payload


def _recompute_proposal(
    db_path: Path | str, row: Mapping[str, Any]
) -> tuple[dict[str, Any], bool]:
    """A proposal's preview as the state is now, and whether it moved away from the stored basis."""
    stored = _stored_payload(row)
    try:
        _, _, document, _ = _document(db_path, row.get("family"), stored)
    except DecisionError as exc:
        # A state the decision no longer accepts (a finding that is gone, a rule that was undone) is a card whose
        # state changed: it cannot be committed, and the card says so. The answer keeps the preview's shape, so a
        # client never has to special-case it. A card that cannot be committed carries no class of its own, so it
        # answers `routine` and `critical: false`, exactly as it did before the classes existed.
        return {
            "family": str(row.get("family") or ""),
            "class": CLASS_ROUTINE,
            "critical": False,
            "title": "",
            "items": [],
            "warnings": [str(exc)],
        }, True
    basis = preview_basis(str(row.get("family") or ""), stored, document["items"])
    return document, basis != str(row.get("preview_token_basis") or "")


def expire_due(db_path: Path | str, *, clock: Callable[[], Any] | None = None) -> int:
    """Mark every pending proposal past its 24 hours ``expired``, and answer how many moved."""
    with connect(Path(db_path)) as conn:
        cursor = conn.execute(
            """UPDATE decision_proposals SET status=?
                WHERE status=? AND datetime(expires_at) <= datetime(?)""",
            (PROPOSAL_EXPIRED, PROPOSAL_PENDING, _stamp(_moment(clock))),
        )
        conn.commit()
        return int(cursor.rowcount or 0)


def create_proposal(
    db_path: Path | str,
    family: Any,
    payload: Any,
    rationale: Any,
    *,
    session_id: str | None = None,
    clock: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """``agimaestro_propose_decision``: validate a decision, store it as a card, and answer its preview.

    The proposal is validated with the same code the preview runs, so a finding that does not exist, a state the
    decision does not accept or a rule that is gone is refused here and never reaches the owner's screen. It expires
    twenty-four hours after it was made, and it decides nothing: only the owner's confirmation carries it out. A family
    whose payload carries a secret is refused: a card stores its payload, and a secret is never written to the database
    (ADR 0019 §2.4).
    """
    name = family_of(family)
    if name in SECRET_FAMILIES:
        raise DecisionError(
            f"The '{name}' operation carries a secret, so it is never proposed as a card: run it from the "
            "operation's own screen, where the secret is typed and never stored."
        )
    name, canonical, document, _ = _document(db_path, name, payload)
    text = str(rationale or "").strip()
    if not text:
        raise DecisionError("rationale is required.")
    if len(text) > MAX_RATIONALE_CHARS:
        raise DecisionError(f"rationale is limited to {MAX_RATIONALE_CHARS} characters.")
    moment = _moment(clock)
    proposal_id = _proposal_id(moment)
    basis = preview_basis(name, canonical, document["items"])
    with connect(Path(db_path)) as conn:
        conn.execute(
            """INSERT INTO decision_proposals(
                   proposal_id, created_at, expires_at, family, payload_json, preview_token_basis, rationale,
                   session_id, status)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                proposal_id,
                _stamp(moment),
                _stamp(moment + timedelta(seconds=PROPOSAL_TTL_SECONDS)),
                name,
                _canonical(canonical),
                basis,
                text,
                str(session_id) if session_id else None,
                PROPOSAL_PENDING,
            ),
        )
        conn.commit()
    return {"proposal_id": proposal_id, "preview": document}


def get_proposal(db_path: Path | str, proposal_id: str) -> dict[str, Any] | None:
    """One proposal row, or ``None`` when it does not exist."""
    with connect(Path(db_path)) as conn:
        row = conn.execute(
            "SELECT * FROM decision_proposals WHERE proposal_id=?", (str(proposal_id),)
        ).fetchone()
    return dict(row) if row is not None else None


def list_proposals(
    db_path: Path | str,
    *,
    conversation_id: str | None = None,
    clock: Callable[[], Any] | None = None,
) -> list[dict[str, Any]]:
    """``GET /ui/api/advisor/proposals``: the cards, newest first, with their status and whether they are stale.

    A card's preview is recomputed now and compared with the basis it was made on: a state that moved makes a pending
    card ``stale``, and a stale card cannot be committed. A card that is no longer pending is answered with its own
    status, and its preview is what the state is now.
    """
    expire_due(db_path, clock=clock)
    query = "SELECT * FROM decision_proposals"
    params: tuple[Any, ...] = ()
    if conversation_id:
        query += " WHERE session_id=?"
        params = (str(conversation_id),)
    query += " ORDER BY created_at DESC, rowid DESC"
    with connect(Path(db_path)) as conn:
        rows = [dict(row) for row in conn.execute(query, params).fetchall()]
    proposals: list[dict[str, Any]] = []
    for row in rows:
        document, moved = _recompute_proposal(db_path, row)
        # Only a pending card can be committed, so only a pending card is called stale: a confirmed or dismissed one
        # is answered with its status, and its preview is what the state is now.
        pending = str(row.get("status") or "") == PROPOSAL_PENDING
        proposals.append(_proposal_document(row, stale=bool(moved and pending), preview=document))
    return proposals


def dismiss_proposal(
    db_path: Path | str, proposal_id: str, *, clock: Callable[[], Any] | None = None
) -> dict[str, Any]:
    """``POST /ui/api/advisor/proposals/<id>/dismiss``: the card goes away, and nothing is decided.

    An expired card answers ``expired`` and a card that already moved answers its own status, so the panel never
    claims a dismissal that did not happen.
    """
    expire_due(db_path, clock=clock)
    row = get_proposal(db_path, proposal_id)
    if row is None:
        raise DecisionError(f"Unknown decision proposal '{proposal_id}'.")
    status = str(row.get("status") or PROPOSAL_PENDING)
    if status != PROPOSAL_PENDING:
        return {"status": status}
    with connect(Path(db_path)) as conn:
        conn.execute(
            "UPDATE decision_proposals SET status=? WHERE proposal_id=? AND status=?",
            (PROPOSAL_DISMISSED, str(proposal_id), PROPOSAL_PENDING),
        )
        conn.commit()
    return {"status": PROPOSAL_DISMISSED}


def confirm_proposal(
    db_path: Path | str, proposal_id: str, *, clock: Callable[[], Any] | None = None
) -> dict[str, Any]:
    """Mark a pending proposal ``confirmed``: the commit it carried out succeeded."""
    with connect(Path(db_path)) as conn:
        conn.execute(
            "UPDATE decision_proposals SET status=? WHERE proposal_id=? AND status=?",
            (PROPOSAL_CONFIRMED, str(proposal_id), PROPOSAL_PENDING),
        )
        conn.commit()
    row = get_proposal(db_path, proposal_id)
    return {"status": str((row or {}).get("status") or PROPOSAL_CONFIRMED)}


def proposal_gate(
    db_path: Path | str,
    proposal_id: str,
    family: str,
    payload: Mapping[str, Any],
    items: list[Mapping[str, Any]],
    *,
    clock: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Refuse a commit whose proposal is unknown, not pending, expired, stale or made on another decision.

    The commit is the owner's, so the proposal only has to be the one the owner saw: the same family, the same
    canonical payload and the same preview. A card whose state moved is ``StateChanged`` (``409 state_changed``),
    exactly as a preview token that no longer matches is.
    """
    expire_due(db_path, clock=clock)
    row = get_proposal(db_path, proposal_id)
    if row is None:
        raise DecisionError(f"Unknown decision proposal '{proposal_id}'.")
    status = str(row.get("status") or PROPOSAL_PENDING)
    if status != PROPOSAL_PENDING:
        raise DecisionError(f"Proposal '{proposal_id}' is {status}; it cannot be committed.")
    if str(row.get("family") or "") != str(family):
        raise DecisionError(
            f"Proposal '{proposal_id}' proposes '{row.get('family')}', not '{family}'."
        )
    stored = _stored_payload(row)
    if _canonical(stored) != _canonical(dict(payload)):
        raise DecisionError(f"Proposal '{proposal_id}' proposes another payload than the one committed.")
    basis = preview_basis(str(family), stored, [dict(item) for item in items])
    if basis != str(row.get("preview_token_basis") or ""):
        raise StateChanged(
            f"Proposal '{proposal_id}' was made on a state that has changed; preview it again."
        )
    return row
