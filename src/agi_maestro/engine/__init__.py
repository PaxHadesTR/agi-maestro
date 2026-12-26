"""The Engine: one background service per user, a job queue, a runner, a scheduler and a local HTTP API (ADR 0015).

This package is step 2 of ADR 0015 §12 plus the kinds of step 3, the scheduler of step 4, the API of step 6, the
notifications of step 7, the retention of step 8 and the per-job budget of step 9. It adds the queue (``jobs``), the
kind registry (``kinds``), the runner (``runner``), the ``_job`` child (``child``), the kinds that run background work
(``audit``, ``delivery``, ``verification``, ``models``, ``model_sync``, ``advisor_report``, ``notify``), the schedules
(``cron``, ``schedules``) and the local HTTP API (``api``).

- ``jobs``: pure database operations on ``engine_jobs`` (migration 25). Every write runs in ``BEGIN IMMEDIATE`` on a
  short-lived connection that is never held across a sleep, a model call or a subprocess (ADR 0015 §2).
- ``kinds``: the registry from a kind name to the handler that runs it, each kind's ``on_cancelled`` hook, and the
  internal ``selftest`` kind.
- ``runner``: the loop that claims jobs, runs each in its own child process, renews leases, recovers expired leases,
  syncs and runs the schedules, and stops on request; plus ``ensure_engine``, ``wait_for_engine`` and ``stop_engine``.
- ``child``: what ``agimaestro _job <job_id>`` does: load the job, refuse one it does not own, run the handler and
  write the result.
- ``audit``: the ``audit`` kind, which runs the audit pipeline and resumes it after an interruption (ADR 0015 §3).
- ``delivery``: the ``delivery`` kind, which pushes, opens the PR and polls CI one step per wake (ADR 0015 §3).
- ``execution``: the ``execution`` kind, which runs an approved execution and resumes it after an interruption
  (ADR 0015 §3, step 10).
- ``verification``: the ``verification`` kind, which drains ``verification_dispatch_queue`` through its own leases.
- ``models``: the ``model_measure`` kind, which runs the first-install measurement plan.
- ``model_check``: the ``model_check`` kind, the smoke check of the routing table's models after an agent CLI update
  (ADR 0016 §2).
- ``cron``: the five-field cron parser, ``next_after`` in local time across DST, and the CLI's ``describe`` text.
- ``schedules``: ``engine_schedules`` (migration 27), the sync from the projects and the global ``model_sync``, what is
  due, and the catch-up pass of ADR 0015 §4.
- ``model_sync``: the ``model_sync`` kind, the old weekly job's first two steps under the measurement lock.
- ``model_task``: the ``model_task`` kind, one spending ``models`` operation the GUI asked for (ADR 0019 §2).
- ``model_dispatch``: the ``model_dispatch`` kind, `model-dispatch` as a job the GUI asked for (ADR 0019 §2).
- ``replan``: the ``remediation_replan`` kind, `replan-remediations` as a job the GUI asked for (ADR 0019 §2).
- ``tools_pull``: the ``tools_pull`` kind, `tools pull` as a job the GUI asked for (ADR 0019 §2.1).
- ``reembed``: the ``embeddings_reembed`` kind, the re-embed a provider or model change needs (ADR 0021 §4).
- ``repository``: the ``context_check`` and ``bench_run`` kinds, `context check` and `bench run` as jobs the
  GUI asked for (ADR 0019 §2.1, part 6b).
- ``advisor_report``: the ``advisor_report`` kind, the advisor's report after a scheduled audit (ADR 0013 §3).
- ``report_publish``: the ``report_publish`` kind, a run's report published into the audited repository
  (ADR 0020 §6).
- ``notify``: the ``notify`` kind, which delivers the notification outbox to the desktop and the webhook (ADR 0015
  §6).
- ``upkeep``: the ``upkeep`` kind, the repairs the program makes by itself (ADR 0025 §1).
- ``update_check``: the daily look at the origin the program came from (ADR 0025 §5).
- ``api``: the local HTTP API (ADR 0015 §5): the listener, the token, the hardening and the endpoints, whose answers
  come from the MCP handlers' own code.

The ``maintenance`` kind (retention, the tools check and the OSV refresh) lives at the top level, in
``agi_maestro.maintenance`` (ADR 0015 §7); this package imports it so the ``_job`` child finds it registered.
"""

from __future__ import annotations

from agi_maestro.engine import audit  # noqa: F401 - importing it registers the `audit` kind
from agi_maestro.engine import delivery  # noqa: F401 - importing it registers the `delivery` kind
from agi_maestro.engine import execution  # noqa: F401 - importing it registers the `execution` kind
from agi_maestro.engine import models  # noqa: F401 - importing it registers the `model_measure` kind
from agi_maestro.engine import model_check  # noqa: F401 - importing it registers the `model_check` kind
from agi_maestro.engine import model_review  # noqa: F401 - importing it registers the `model_review` kind
from agi_maestro.engine import verification  # noqa: F401 - importing it registers the `verification` kind
from agi_maestro.engine import schedules  # noqa: F401 - the schedule store and the sync
from agi_maestro.engine import model_sync  # noqa: F401 - importing it registers the `model_sync` kind
from agi_maestro.engine import model_task  # noqa: F401 - importing it registers the `model_task` kind
from agi_maestro.engine import model_dispatch  # noqa: F401 - importing it registers the `model_dispatch` kind
from agi_maestro.engine import replan  # noqa: F401 - importing it registers the `remediation_replan` kind
from agi_maestro.engine import tools_pull  # noqa: F401 - importing it registers the `tools_pull` kind
from agi_maestro.engine import reembed  # noqa: F401 - importing it registers the `embeddings_reembed` kind
from agi_maestro.engine import repository  # noqa: F401 - importing it registers the `context_check` and
# `bench_run` kinds
from agi_maestro.engine import advisor_report  # noqa: F401 - importing it registers the `advisor_report` kind
from agi_maestro.engine import report_publish  # noqa: F401 - importing it registers the `report_publish` kind
from agi_maestro.engine import notify  # noqa: F401 - importing it registers the `notify` kind
from agi_maestro.engine import upkeep  # noqa: F401 - importing it registers the `upkeep` kind
from agi_maestro.engine import api  # noqa: F401 - the local HTTP API of ADR 0015 §5
# The `maintenance` kind lives at the top level (ADR 0015 §7): importing it here is what registers it for the `_job`
# child, which imports this package before it looks the kind up.
from agi_maestro import maintenance  # noqa: F401 - importing it registers the `maintenance` kind

__all__ = [
    "advisor_report",
    "api",
    "audit",
    "child",
    "cron",
    "delivery",
    "execution",
    "jobs",
    "kinds",
    "model_check",
    "model_dispatch",
    "model_review",
    "model_sync",
    "model_task",
    "models",
    "notify",
    "replan",
    "report_publish",
    "repository",
    "reembed",
    "runner",
    "schedules",
    "tools_pull",
    "upkeep",
    "verification",
]
