"""The two long operations of ADR 0019 §2.1 part 6b that run as Engine jobs: `context check` and `bench run`.

Both start the repository's own code in the container sandbox, which can take minutes, so the GUI's ``context.check``
and ``bench.run`` families do not hold the request that asked for them: each enqueues one of these jobs and answers its
id and its log. The handlers run ``cli.check_runtime_context`` and ``cli.measure_benchmarks`` — the functions
``agimaestro context check`` and ``agimaestro bench run`` run after their typed confirmations — so the sandbox, the
readiness probe, the measurement, the lock and the teardown are the terminal's on both paths.

The payloads are ``{"project": key, "trigger": "gui"}`` for ``context_check`` and
``{"project": key, "benchmarks": [names], "trigger": "gui"}`` for ``bench_run``; an empty list of names is the
command's own selection (every declared benchmark). The job's result is the document the command prints, and its log
is the job's own log: the progress lines go to stdout, which the Engine writes to ``logs/engine/job-<job_id>.log``.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

from agi_maestro import cli_exit, redaction
from agi_maestro.db import connect
from agi_maestro.engine import jobs, kinds

CONTEXT_CHECK_KIND = "context_check"
BENCH_RUN_KIND = "bench_run"


def _project(payload: Any) -> str:
    """The project key a payload names, or an empty string."""
    if not isinstance(payload, dict):
        return ""
    return str(payload.get("project") or "").strip()


def _names(value: Any) -> list[str]:
    """The benchmark names a payload carries, in the order given, without duplicates."""
    if value is None:
        return []
    if isinstance(value, str) or not isinstance(value, (list, tuple)):
        raise ValueError("the benchmarks to measure must be an array of names")
    names: list[str] = []
    for entry in value:
        name = str(entry or "").strip()
        if name and name not in names:
            names.append(name)
    return names


def context_check_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Start the project's application in the sandbox once, exactly as `context check` does."""
    from agi_maestro import cli, runtime_context

    project_key = _project(ctx.payload)
    if not project_key:
        return kinds.failed("a context check needs a project")
    db = Path(ctx.db_path)
    home = Path(ctx.app_home)
    ctx.set_step("context")
    with connect(db) as conn:
        row = conn.execute(
            "SELECT repo_path FROM projects WHERE project_key=?", (project_key,)
        ).fetchone()
        context = runtime_context.load_context(conn, project_key)
    if row is None:
        return kinds.failed(f"Project '{project_key}' is not registered.")
    repo_text = str(row["repo_path"] or "").strip()
    if not repo_text:
        return kinds.failed(f"Project '{project_key}' has no registered repository.")
    if context is None:
        return kinds.failed(
            f"Project '{project_key}' has no runtime context; "
            f"run `agimaestro context set --project {project_key}`."
        )
    ctx.set_step("sandbox")
    try:
        document = cli.check_runtime_context(
            home, project_key, Path(repo_text), context, owner={"job_id": ctx.job_id}
        )
    except cli_exit.CliExit as exc:
        # The command's own refusal (a repository that cannot be pinned to a commit): nothing is started.
        return kinds.failed(str(exc))
    except Exception as exc:  # noqa: BLE001 - a crashing check is a retry, never a lost job
        return kinds.failed(redaction.sanitize_exception(exc), retry=True)
    return kinds.succeeded(document)


def bench_run_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Measure the project's declared benchmarks in the sandbox, exactly as `bench run` does."""
    from agi_maestro import cli, paths
    from agi_maestro.benchmarks import lock

    project_key = _project(ctx.payload)
    if not project_key:
        return kinds.failed("a benchmark run needs a project")
    try:
        names = _names(ctx.payload.get("benchmarks"))
    except ValueError as exc:
        return kinds.failed(str(exc))
    try:
        config = paths.load_config()
    except paths.ConfigError as exc:
        return kinds.failed(str(exc))
    ctx.set_step("measure")
    try:
        document = cli.measure_benchmarks(
            Path(ctx.db_path),
            Path(ctx.app_home),
            project_key,
            names,
            config=config,
            owner={"job_id": ctx.job_id},
            job_id=ctx.job_id,
        )
    except ValueError as exc:
        # A declaration the owner's configuration or the repository's file cannot be read from, and a `[benchmark]`
        # setting that is not a whole number, are deterministic: the same file fails the same way on every retry, so
        # the job fails instead of being retried. `BenchmarksError` and `BenchmarkDeclarationError` are ValueErrors.
        return kinds.failed(str(exc))
    except Exception as exc:  # noqa: BLE001 - a crashing measurement is a retry, never a lost job
        return kinds.failed(redaction.sanitize_exception(exc), retry=True)
    if str(document.get("status") or "") == "parked":
        # Another measurement holds the lock: park instead of measuring the same project twice at once.
        return kinds.waiting(
            jobs.stamp(jobs.utcnow() + timedelta(seconds=lock.PARK_SECONDS)),
            str(document.get("reason") or lock.LOCK_WAIT_REASON),
        )
    return kinds.succeeded(document)


def register_repository_kinds() -> tuple[kinds.Handler, kinds.Handler]:
    """Register the ``context_check`` and ``bench_run`` kinds; a second call replaces the same handlers."""
    return (
        kinds.register(CONTEXT_CHECK_KIND, context_check_handler),
        kinds.register(BENCH_RUN_KIND, bench_run_handler),
    )


register_repository_kinds()
