"""The terminal's text form of the documents that are JSON (docs/cli.md, ADR 0013 §5).

Every command prints exactly one JSON document under ``--json``, and a script depends on that. A person needs the
other half: the few lines that say what the numbers mean and what to do next. A command that used to print the raw
document to a person now asks this module for the text form, and keeps the document for ``--json`` (and for every
other reader: the MCP tools, the HTTP API and the GUI read the same builders, never these strings).

The rules every formatter follows:

- **It reads, it never decides.** A formatter takes the document a builder already answered and turns it into lines.
  It never queries the database, never calls a model and never raises: a document that is missing a key prints ``-``
  rather than failing with a ``KeyError`` after the work was done.
- **It keeps the facts.** A field a support message needs (a run id, a version, a path, a code) is printed as it is,
  shortened only where the terminal's width would wrap it.
- **It ends with the next step.** The last line says which command is the useful one now, so a person is never left
  with a table and no idea what it is for.

Nothing here is imported by ``cli`` at module level: ``cli`` imports this module, so this module imports nothing from
it (the one shared table layout lives here, and ``cli._render_table`` delegates to it).
"""

from __future__ import annotations

from datetime import datetime
import shutil
import sys
import textwrap
from typing import Any, Iterable, Mapping, Sequence

# What a missing or unreadable value prints as: one character, so a table column stays aligned.
MISSING = "-"
# The width the long free-text columns are cut to: a terminal is about 100 columns, and a table has other columns.
TITLE_WIDTH = 56
WHY_WIDTH = 56
DEFAULT_TABLE_WIDTH = 80
MAX_TABLE_WIDTH = 160


# --- the shared helpers ----------------------------------------------------------------------------------------------

def wrap(message: str) -> str:
    """A message for a person, broken between words at the terminal's width.

    Each line keeps its indentation. A line without a space to break at (an address, a path) stays whole, so it can
    be copied, and piped output is never touched.
    """
    width = _terminal_width()
    if width is None:
        return message
    lines: list[str] = []
    for line in message.split("\n"):
        if len(line) <= width:
            lines.append(line)
            continue
        indent = line[:len(line) - len(line.lstrip())]
        lines.extend(textwrap.wrap(line, width, subsequent_indent=indent, break_long_words=False,
                                   break_on_hyphens=False))
    return "\n".join(lines)


def _terminal_width(width: int | None = None) -> int | None:
    """The table's target width in columns, or ``None`` when stdout is piped and should not be shortened."""
    if width is not None:
        return min(MAX_TABLE_WIDTH, max(1, int(width)))
    if not sys.stdout.isatty():
        return None
    try:
        cols = shutil.get_terminal_size((DEFAULT_TABLE_WIDTH, 24)).columns
    except OSError:
        cols = DEFAULT_TABLE_WIDTH
    if cols <= 0:
        cols = DEFAULT_TABLE_WIDTH
    return min(MAX_TABLE_WIDTH, cols)


def _shorten_cell(text: str, width: int) -> str:
    """Fit ``text`` into ``width`` columns, shortening with an ellipsis when needed."""
    if len(text) <= width:
        return text
    if width <= 1:
        return "\u2026"
    return text[: width - 1].rstrip() + "\u2026"


def _fit_widths(
    headers: Sequence[str],
    natural: Sequence[int],
    max_width: int,
    priorities: Sequence[int] | None,
) -> list[int]:
    """Shrink column widths so the whole table fits in ``max_width``, lowest-priority widest columns first."""
    columns = len(natural)
    if columns == 0:
        return []
    budget = max_width - 2 * (columns - 1)
    if sum(natural) <= budget:
        return list(natural)
    if budget <= columns:
        return [1] * columns
    prio = list(priorities) if priorities is not None and len(priorities) == columns else [0] * columns
    widths = list(natural)
    excess = sum(widths) - budget

    def shrink(floors: list[int]) -> None:
        nonlocal excess
        for level in sorted(set(prio)):
            indices = [i for i in range(columns) if prio[i] == level]
            while excess > 0:
                shrinkable = [i for i in indices if widths[i] > floors[i]]
                if not shrinkable:
                    break
                # Shrink the widest column in this priority tier (rightmost on tie) so narrow columns stay intact.
                widest = max(widths[i] for i in shrinkable)
                pick = max(i for i in shrinkable if widths[i] == widest)
                widths[pick] -= 1
                excess -= 1

    shrink([min(natural[i], max(4, len(headers[i]))) for i in range(columns)])
    if excess > 0:
        shrink([min(natural[i], 3) for i in range(columns)])
    if excess > 0:
        shrink([1] * columns)
    return widths


def table(
    headers: Sequence[str],
    rows: Iterable[Sequence[str]],
    *,
    width: int | None = None,
    priorities: Sequence[int] | None = None,
    wrap: Sequence[int] | None = None,
) -> str:
    """A fixed-width table, two spaces between columns, the header's own underline.

    The one layout the commands share: plain text with no box drawing, so it reads the same in a terminal, in a pipe,
    in a log file and in a Windows console on a legacy code page. In an interactive terminal (or when ``width`` is
    given), columns are fitted to at most ``width`` (clamped to 160, defaulting to 80 when unknown) by shortening or
    wrapping lower-priority columns first; piped output is left untouched.
    """
    head = [str(header) for header in headers]
    body = [tuple(str(cell) for cell in row) for row in rows]
    columns = len(head)
    natural = [len(head[index]) for index in range(columns)]
    for row in body:
        for index in range(min(columns, len(row))):
            natural[index] = max(natural[index], len(row[index]))
    target = _terminal_width(width)
    widths = _fit_widths(head, natural, target, priorities) if target is not None else natural
    wrap_cols = {index for index in (wrap or ()) if 0 <= index < columns}

    lines = ["  ".join(_shorten_cell(head[index], widths[index]).ljust(widths[index])
                       for index in range(columns)).rstrip()]
    lines.append("  ".join("-" * widths[index] for index in range(columns)))
    for row in body:
        cells = list(row[:columns]) + [""] * (columns - len(row))
        if wrap_cols and any(len(cells[index]) > widths[index] for index in wrap_cols):
            wrapped: list[list[str]] = []
            for index in range(columns):
                if index in wrap_cols:
                    parts = textwrap.wrap(
                        cells[index], width=widths[index], break_long_words=True, break_on_hyphens=False,
                    )
                    wrapped.append(parts or [""])
                else:
                    wrapped.append([_shorten_cell(cells[index], widths[index])])
            height = max(len(col) for col in wrapped)
            for row_idx in range(height):
                lines.append("  ".join(
                    (wrapped[col][row_idx] if row_idx < len(wrapped[col]) else "").ljust(widths[col])
                    for col in range(columns)
                ).rstrip())
        else:
            lines.append("  ".join(
                _shorten_cell(cells[index], widths[index]).ljust(widths[index])
                for index in range(columns)
            ).rstrip())
    return "\n".join(lines)


def fits(headers: Sequence[str], rows: Sequence[Sequence[str]], *, width: int | None = None) -> bool:
    """Whether a table shows every cell whole in this terminal; piped output always does."""
    target = _terminal_width(width)
    if target is None:
        return True
    natural = [max(len(str(line[index])) for line in (headers, *rows)) for index in range(len(headers))]
    return sum(natural) + 2 * (len(natural) - 1) <= target


def clip(value: Any, width: int = TITLE_WIDTH) -> str:
    """One free-text value on one line: its first ``width`` characters, and an ellipsis when it was cut."""
    text = " ".join(str(value or "").split())
    if len(text) <= width:
        return text or MISSING
    return text[: max(0, width - 1)].rstrip() + "\u2026"


def text_of(value: Any) -> str:
    """A document value for a text line: ``-`` for a missing one, a lowercase yes/no for a boolean."""
    if value is None or value == "":
        return MISSING
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (list, tuple)):
        return ", ".join(text_of(item) for item in value) if value else MISSING
    if isinstance(value, Mapping):
        return ", ".join(f"{key}={text_of(item)}" for key, item in value.items()) if value else MISSING
    return str(value)


def local_time(value: Any) -> str:
    """An ISO 8601 timestamp in the reader's own time zone, with the offset, or the value unchanged.

    The database stores UTC with its offset (``2026-12-14T09:00:00+00:00``), which is exact and unreadable at once: a
    person reading `schedule list` wants the wall clock of the machine the schedule runs on. A value that is not a
    timestamp (a Windows task's own ``23.12.2026 16:00``, an empty next run) is printed exactly as it came.
    """
    raw = str(value or "").strip()
    if not raw:
        return MISSING
    try:
        moment = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return raw
    if moment.tzinfo is None:  # a stored naive timestamp is UTC, the way the database writes it
        from datetime import timezone

        moment = moment.replace(tzinfo=timezone.utc)
    local = moment.astimezone()
    offset = local.strftime("%z")
    if offset:
        offset = f"{offset[:3]}:{offset[3:]}"
    return f"{local.strftime('%Y-%m-%d %H:%M')} {offset}".strip()


def location(item: Mapping[str, Any]) -> str:
    """``file:line`` of a finding, or ``-`` when it cites no place in the repository."""
    path = str(item.get("file_path") or "").strip()
    if not path:
        return MISSING
    start = item.get("line_start")
    end = item.get("line_end")
    if start in (None, ""):
        return path
    if end not in (None, "") and str(end) != str(start):
        return f"{path}:{start}-{end}"
    return f"{path}:{start}"


def _line(label: str, value: Any) -> str:
    """One indented ``label: value`` line of a details block."""
    return f"  {label}: {text_of(value)}"


def _next(line: str) -> str:
    """The closing line: what to run now. Every text form ends with one."""
    return f"Next: {line}"


# --- findings --------------------------------------------------------------------------------------------------------

def format_findings(document: Mapping[str, Any]) -> str:
    """`findings`: the page of findings, what each one is and where, and how to read the next page."""
    findings = list(document.get("findings") or [])
    project = document.get("project_key") or MISSING
    scope = document.get("run_id") or ("every run" if document.get("all_runs") else "the latest report")
    count = document.get("count", len(findings))
    if not findings:
        return "\n".join([
            f"No findings for project '{project}' ({scope}).",
            _next("`agimaestro audit-now` runs an audit; `agimaestro findings --all-runs` looks at older runs."),
        ])
    rows = [
        (
            str(item.get("finding_id") or MISSING),
            str(item.get("severity") or MISSING),
            str(item.get("verification_status") or item.get("status") or "CANDIDATE"),
            str(item.get("check_id") or MISSING),
            location(item),
            clip(item.get("title")),
        )
        for item in findings
    ]
    lines = [
        f"Findings of '{project}' ({scope}): {count}",
        table(("id", "severity", "status", "check", "where", "title"), rows, priorities=(2, 2, 2, 1, 0, 0)),
    ]
    if document.get("next_offset"):
        lines.append(f"More: `agimaestro findings --offset {document['next_offset']}`.")
    lines.append(_next("`agimaestro findings show <id>` prints one finding with its file and line."))
    return "\n".join(lines)


def format_finding(document: Mapping[str, Any]) -> str:
    """`findings show <id>`: one finding with the file and line it points at, and its decision."""
    pointer = document.get("file_pointer") or {}
    where = location({**dict(pointer), "file_path": pointer.get("path")})
    symbol = pointer.get("symbol")
    lines = [
        f"{document.get('finding_id') or MISSING}  {document.get('severity') or MISSING}  "
        f"{clip(document.get('title'), 80)}",
        _line("where", where + (f" ({symbol})" if symbol else "")),
        _line("status", f"{document.get('verification_status') or MISSING} "
                        f"(confidence {document.get('confidence') or MISSING}, lifecycle "
                        f"{document.get('lifecycle') or MISSING})"),
        _line("check", f"{document.get('check_id') or MISSING} / {document.get('subcategory') or MISSING}"
                       f" (evidence {document.get('evidence_class') or MISSING})"),
        _line("run", document.get("run_id")),
        _line("decision", document.get("active_decision") or "none yet"),
        _line("execution", "eligible" if document.get("execution_eligible") else "not eligible"),
    ]
    decisions = list(document.get("decisions") or [])
    if decisions:
        last = decisions[-1] or {}
        lines.append(_line("last decision", f"{last.get('decision') or MISSING} by {last.get('actor') or MISSING}"
                                             f" at {local_time(last.get('created_at'))}"))
    if document.get("evidence"):
        lines.append(_line("evidence", clip(document.get("evidence"), 100)))
    if document.get("recommendation"):
        lines.append(_line("fix", clip(document.get("recommendation"), 100)))
    lines.append(_next(f"`agimaestro approve --project {document.get('project_key') or '<key>'}` authorizes the APPLY "
                       "decisions of the run."))
    return "\n".join(lines)


# --- quality ---------------------------------------------------------------------------------------------------------

def format_quality_report(document: Mapping[str, Any]) -> str:
    """`quality-report`: what the finalized runs got right, and how much of it was verified."""
    summary = document.get("summary") or {}
    runs = int(document.get("run_count") or 0)
    if not runs:
        return "\n".join([
            "No audit quality metrics yet: a run records them when its report is finalized.",
            _next("`agimaestro audit-now` runs an audit; `agimaestro status` shows where the last one stands."),
        ])

    def count(key: str) -> str:
        return str(int(summary.get(key) or 0))

    def rate(key: str) -> str:
        value = summary.get(key)
        return MISSING if value is None else f"{float(value):.2f}"

    lines = [
        f"Quality of the last {runs} finalized run(s)",
        f"  candidates: {count('total_primary_candidates')}  confirmed: {count('confirmed_findings')}  "
        f"partially confirmed: {count('partially_confirmed_findings')}  rejected: {count('rejected_findings')}  "
        f"unverifiable: {count('unverifiable_findings')}",
        f"  evidence failures: {count('evidence_validation_failures')}  fabricated references: "
        f"{count('fabricated_reference_detections')}  dispatch failures: {count('dispatch_failures')}",
        f"  precision {rate('avg_finding_precision')}  evidence accuracy {rate('avg_evidence_accuracy')}  "
        f"false positives {rate('avg_false_positive_rate')}  severity calibration "
        f"{rate('avg_severity_calibration_rate')}",
    ]
    history = list(document.get("history") or [])
    if history:
        rows = [
            (
                str(item.get("audit_run_id") or MISSING),
                str(item.get("project_key") or MISSING),
                str(item.get("total_primary_candidates") or 0),
                str(item.get("confirmed_findings") or 0),
                MISSING if item.get("finding_precision") is None else f"{float(item['finding_precision']):.2f}",
                local_time(item.get("created_at")),
            )
            for item in history[:10]
        ]
        lines += ["", table(("run", "project", "candidates", "confirmed", "precision", "when"), rows,
                            priorities=(1, 1, 2, 2, 2, 0))]
    lines.append("")
    lines.append(_next("`agimaestro findings --status VERIFIED` lists what the runs confirmed."))
    return "\n".join(lines)


# --- policy and settings ---------------------------------------------------------------------------------------------

def format_apply_policy(document: Mapping[str, Any]) -> str:
    """`apply-policy show`: one project's effective policy and its source, or every stored policy."""
    if "effective_policy" in document:
        policy = document.get("effective_policy") or {}
        lines = [
            f"APPLY policy of '{document.get('project_key') or MISSING}' (source: {document.get('source') or MISSING})",
            _line("enabled", policy.get("enabled")),
            _line("expires", local_time(policy.get("expires_at")) if policy.get("expires_at") else "never"),
            _line("limits", f"max findings {text_of(policy.get('max_findings'))}, max changed files "
                            f"{text_of(policy.get('max_changed_files'))}, max per day "
                            f"{text_of(policy.get('max_per_day'))}"),
            _line("severities", policy.get("severities")),
            _line("evidence classes", policy.get("evidence_classes")),
            _line("paths allow", policy.get("paths_allow")),
            _line("paths deny", policy.get("paths_deny")),
            _line("checks allow", policy.get("checks_allow")),
            _line("checks deny", policy.get("checks_deny")),
            _line("cross-model required", policy.get("require_cross_model")),
            _line("single-model findings", "allowed" if policy.get("allow_single_model") else "never approved"),
        ]
        lines.append(_next(f"`agimaestro apply-policy check --project {document.get('project_key') or '<key>'}` "
                           "shows whether one run's APPLY decisions qualify."))
        return "\n".join(lines)
    stored = list(document.get("stored") or [])
    lines = [f"Stored APPLY policies: {len(stored)}"]
    invalid = 0
    if stored:
        rows = []
        for item in stored:
            # A stored row is `{project_key, policy, updated_by, updated_at}`; a row that cannot be parsed carries
            # `{"INVALID": true}` instead of a policy, and says so here rather than printing empty columns.
            policy = item.get("policy") or {}
            broken = bool(policy.get("INVALID"))
            invalid += 1 if broken else 0
            rows.append((
                str(item.get("project_key") or MISSING),
                "INVALID" if broken else text_of(policy.get("enabled")),
                text_of(policy.get("severities")),
                text_of(policy.get("max_findings")),
                str(item.get("updated_by") or MISSING),
                local_time(item.get("updated_at")),
            ))
        lines.append(table(("key", "enabled", "severities", "max findings", "updated by", "updated"), rows,
                           priorities=(2, 2, 0, 1, 0, 0)))
    else:
        lines.append("  none: every project uses the default policy")
    if invalid:
        lines.append(f"  {invalid} stored policy cannot be read: `apply-policy set` rewrites it, `remove` deletes it")
    default = document.get("default") or {}
    lines.append("")
    lines.append(f"Default policy: enabled {text_of(default.get('enabled'))}, severities "
                 f"{text_of(default.get('severities'))}, max findings {text_of(default.get('max_findings'))}")
    lines.append(_next("`agimaestro apply-policy show --project <key>` prints one project's effective policy."))
    return "\n".join(lines)


def format_apply_policy_check(document: Mapping[str, Any]) -> str:
    """`apply-policy check`: whether the policy would auto-approve the run, and every reason it would not."""
    eligible = bool(document.get("eligible"))
    findings = list(document.get("findings") or [])
    lines = [
        f"Run {document.get('run_id') or MISSING} of '{document.get('project_key') or MISSING}': "
        + ("the policy would auto-approve it" if eligible else "the policy would not auto-approve it"),
        _line("policy", f"source {document.get('policy_source') or MISSING}, hash "
                        f"{str(document.get('policy_hash') or MISSING)[:12]}, auto-approvals in 24h "
                        f"{text_of(document.get('auto_approvals_last_24h'))}"),
    ]
    reasons = list(document.get("reasons") or [])
    for reason in reasons:
        lines.append(f"  reason: {reason}")
    if findings:
        rows = [
            (
                str(item.get("finding_id") or MISSING),
                str(item.get("severity") or MISSING),
                "yes" if item.get("allowed") else "no",
                clip(", ".join(str(r) for r in item.get("reasons") or []) or "every rule passes", WHY_WIDTH),
            )
            for item in findings
        ]
        lines.append(table(("finding", "severity", "covered", "why not"), rows, priorities=(2, 2, 2, 0)))
    else:
        lines.append("  findings: none has an active APPLY decision for this run")
    lines.append(_next("`agimaestro approve --project <key>` needs a terminal; the policy never replaces it."))
    return "\n".join(lines)


def format_project_settings(document: Mapping[str, Any]) -> str:
    """`project-settings show`: the settings that decide how an approved fix is delivered and tested."""
    key = document.get("project_key") or MISSING
    test_command = document.get("test_command")
    lines = [
        f"Settings of '{key}'",
        _line("approval mode", document.get("approval_mode")),
        _line("delivery mode", document.get("delivery_mode")),
        _line("fix mode", document.get("fix_mode")),
        _line("test command", " ".join(str(part) for part in test_command) if test_command else "none"),
        _line("test timeout", f"{text_of(document.get('test_timeout_seconds'))} s"),
        _line("test isolation", document.get("test_isolation")),
        _line("test image", document.get("test_image")),
        _line("audit profile", document.get("audit_profile") or "the configured default"),
        _line("reserve models", document.get("allow_reserve_models")),
        _line("report publish", f"{text_of(document.get('report_publish'))} "
                                f"({text_of(document.get('report_publish_path'))} on "
                                f"{text_of(document.get('report_publish_branch'))})"),
        _line("embeddings off-machine", document.get("embeddings_remote")),
        _line("runtime exposure", document.get("runtime_exposure")),
    ]
    lines.append(_next(f"`agimaestro project-settings set --project {key} <option>` changes one."))
    return "\n".join(lines)


# --- the model router ------------------------------------------------------------------------------------------------

def format_model_route(document: Mapping[str, Any]) -> str:
    """`model-route`: the model the policy picks for the task, and why."""
    selected = document.get("selected_model")
    lines = [
        f"Task {document.get('task_type') or MISSING} (risk {document.get('task_risk') or MISSING}): "
        + (f"{selected}" if selected else "no model"),
        _line("status", f"{document.get('routing_status') or MISSING}"
                        + (f", blocked: {document.get('blocked_reason')}" if document.get("is_blocked") else "")),
        _line("tier", document.get("routing_tier")),
        _line("backend", document.get("backend")),
        _line("reasoning", document.get("reasoning_level")),
        _line("why", document.get("decision_reason")),
        _line("table", document.get("routing_table_version")),
        _line("policy", document.get("policy_version")),
        _line("alternatives", document.get("alternatives")),
    ]
    if document.get("is_cross_model_required"):
        lines.append(_line("verification", "must come from another model"))
    if document.get("is_blocked"):
        lines.append(_next("`agimaestro models proposal show` shows a pending table; `agimaestro models setup` "
                           "builds one."))
    else:
        lines.append(_next(f"`agimaestro model-status` shows the table and the backends behind {selected or 'it'}."))
    return "\n".join(lines)


def format_model_status(document: Mapping[str, Any]) -> str:
    """`model-status`: the adapter, the table in force and the backends a dispatch may use."""
    routing = document.get("routing_table") or {}
    table_line = (f"{routing.get('version')} ({routing.get('source') or MISSING}, host "
                  f"{routing.get('host') or MISSING})" if routing.get("version")
                  else f"unavailable ({routing.get('detail') or routing.get('error') or MISSING})")
    backends = list(document.get("dispatch_backends") or [])
    rows = [(str(item.get("backend") or MISSING), "yes" if item.get("available") else "no",
             clip(item.get("detail"), 48)) for item in backends]
    lines = [
        "Model router",
        _line("adapter", f"{document.get('adapter') or MISSING} (CLI "
                         f"{text_of(document.get('cli_executable'))}, available "
                         f"{text_of(document.get('cli_available'))})"),
        _line("routing table", table_line),
        _line("approved models", len(document.get("approved_models") or [])),
        _line("host app", document.get("host_app")),
        _line("permission mode", document.get("permission_mode")),
        _line("cross-model verification", document.get("cross_model_verification_required")),
        _line("writable repair dispatch", document.get("repair_worker_writable_dispatch")),
    ]
    if rows:
        lines += ["", table(("backend", "available", "detail"), rows, priorities=(2, 2, 0))]
    lines.append(_next("`agimaestro models overview` shows every tier's candidates and their health."))
    return "\n".join(lines)


def format_evidence(document: Mapping[str, Any]) -> str:
    """`models evidence --show`: the published numbers in use, and the reports they were read from."""
    index = document.get("index") or {}
    security = document.get("security") or {}
    latest = document.get("latest_report") or {}
    lines = ["Published evidence in use"]
    if latest:
        lines.append(_line("latest report", f"{latest.get('report_id') or MISSING} "
                                            f"({latest.get('status') or MISSING}, "
                                            f"{local_time(latest.get('created_at'))})"))
    else:
        lines.append(_line("latest report", "none yet"))
    if index:
        rows = [(str(key), str(entry.get("value")), str(entry.get("reported_by") or MISSING),
                 str(entry.get("read_by") or MISSING)) for key, entry in sorted(index.items())]
        lines += ["", "Intelligence Index (per model line and effort):",
                  table(("model line", "index", "reported by", "read by"), rows, priorities=(2, 2, 0, 0))]
    else:
        lines.append("  index: no published value yet")
    if security:
        rows = [(str(line), str(bench), str(value)) for line, benches in sorted(security.items())
                for bench, value in sorted(benches.items())]
        lines += ["", "Security benchmarks (per model line):",
                  table(("model line", "benchmark", "value"), rows, priorities=(2, 0, 2))]
    else:
        lines.append("  security: no published value yet")
    lines.append(_next("`agimaestro models evidence` reads the published pages again (it spends model quota)."))
    return "\n".join(lines)


def format_measurements(document: Mapping[str, Any]) -> str:
    """`models measurements`: the gate's numbers per model. No model is measured before it works (ADR 0024)."""
    models = document.get("models") or {}
    if not models:
        return "\n".join([
            "No model has been measured: the routing table comes from `agimaestro models setup` and the advisor's "
            "review, not from a gate call.",
            _next("`agimaestro models setup` builds the table; `agimaestro models measure` adds numbers if you want "
                  "them."),
        ])
    rows = [
        (
            str(slug),
            "yes" if entry.get("complete") else "no",
            MISSING if entry.get("find_accuracy") is None else f"{float(entry['find_accuracy']):.2f}",
            MISSING if entry.get("verify_accuracy") is None else f"{float(entry['verify_accuracy']):.2f}",
            MISSING if entry.get("latency_median") is None else f"{float(entry['latency_median']):.2f} s",
            MISSING if entry.get("tokens_per_call") is None else str(int(entry["tokens_per_call"])),
            local_time(entry.get("measured_at")),
        )
        for slug, entry in sorted(models.items())
    ]
    lines = [
        f"Measured models ({document.get('bench_version') or MISSING} bench suite)",
        table(("model", "complete", "find", "verify", "latency (median)", "tokens/call", "measured"), rows,
              priorities=(2, 2, 2, 2, 0, 0, 0)),
        _next("`agimaestro models measurements --json` carries every per-category recall."),
    ]
    return "\n".join(lines)


def format_proposal(document: Mapping[str, Any]) -> str:
    """`models proposal show`: the pending proposal, its changes, and the table's history."""
    pending = document.get("pending")
    lines: list[str] = []
    if not pending:
        lines.append("No routing-table proposal waits for approval.")
    else:
        lines.append(f"Pending proposal {pending.get('version_id') or MISSING} "
                     f"(base {pending.get('base_version') or MISSING}, {local_time(pending.get('created_at'))})")
        changes = list(pending.get("changes") or [])
        if changes:
            rows = [(str(item.get("tier") or MISSING), str(item.get("from") or MISSING),
                     str(item.get("to") or MISSING)) for item in changes]
            lines.append(table(("tier", "from", "to"), rows, priorities=(2, 0, 0)))
        else:
            lines.append("  no change against the active table")
        lines.append(f"  approve: `agimaestro models proposal approve {pending.get('version_id') or '<version>'}` "
                     "(interactive terminal)")
    history = list(document.get("history") or [])
    if history:
        rows = [(str(item.get("version_id") or MISSING), str(item.get("status") or MISSING),
                 local_time(item.get("created_at")), str(item.get("decided_by") or MISSING),
                 local_time(item.get("decided_at"))) for item in history[:10]]
        lines += ["", "History:", table(("version", "status", "created", "decided by", "decided"), rows,
                                        priorities=(2, 2, 0, 1, 0))]
    lines.append(_next("`agimaestro models overview` shows the table that is active now."))
    return "\n".join(lines)


def format_pins(document: Mapping[str, Any]) -> str:
    """`models pins`: the pinned models per tier, which can be used now, and why not."""
    tiers = list(document.get("tiers") or [])
    if document.get("error"):
        return "\n".join([f"The pins cannot be read: {document['error']}",
                          _next(f"fix `[routing.pins]` in {document.get('path') or 'config.toml'}.")])
    if not tiers:
        return "\n".join(["No model is pinned: every tier follows the routing table.",
                          _next("`agimaestro models pin TIER=REF` pins one (interactive terminal).")])
    rows = [
        (
            str(item.get("tier") or MISSING),
            str(item.get("ref") or MISSING),
            "yes" if item.get("available") else "no",
            clip(item.get("reason") or item.get("detail") or "usable now", WHY_WIDTH),
        )
        for item in tiers
    ]
    lines = [f"Pins in {document.get('path') or 'config.toml'}",
             table(("tier", "model", "usable now", "why not"), rows, priorities=(2, 1, 2, 0))]
    unavailable = list(document.get("unavailable") or [])
    if unavailable:
        lines.append(f"  {len(unavailable)} pinned model(s) cannot be used now; the ranking fills their place.")
    lines.append(_next("`agimaestro models pin TIER=REF --position N` moves a pin; `models unpin` removes one."))
    return "\n".join(lines)


# --- the Engine, its schedules and its maintenance -------------------------------------------------------------------

def format_legacy_schedule_status(document: Mapping[str, Any]) -> str:
    """`schedule status`: the old weekly Windows task, which the Engine's schedules replaced."""
    if not document.get("installed"):
        lines = ["The old weekly Windows task is not installed.",
                 "  the Engine's own schedules run now: `agimaestro schedule list` shows them."]
        if document.get("manual"):
            lines.append(f"  on this platform: {document['manual']}")
        lines.append(_next("`agimaestro engine install` registers the Engine at login."))
        return "\n".join(lines)
    lines = [
        "The old weekly Windows task is installed:",
        _line("state", document.get("state")),
        _line("last run", document.get("last_run") or "never"),
        _line("last result", _task_result(document.get("last_result"))),
        _line("next run", document.get("next_run") or "not scheduled"),
        _line("marker", "the Engine runs this data directory's schedules" if document.get("marker")
              else "the Engine does not run this data directory"),
        _next("`agimaestro schedule uninstall` removes the task; `agimaestro schedule list` shows the Engine's."),
    ]
    return "\n".join(lines)


def _task_result(code: Any) -> str:
    """A Task Scheduler result code in words, with the number in brackets (`osplatform.task_result_text`)."""
    from agi_maestro import osplatform

    return osplatform.task_result_text(code)


def format_verifier_status(document: Mapping[str, Any]) -> str:
    """`verifier-status`: the queue, or one run's verification, depending on the question that was asked."""
    if "audit_run_id" in document:
        dispatch = document.get("dispatch_info") or {}
        lines = [
            f"Verification of run {document.get('audit_run_id') or MISSING} "
            f"(verification run {document.get('verification_run_id') or MISSING})",
            _line("audit status", document.get("audit_status")),
            _line("verification", document.get("verification_lifecycle_state")),
            _line("candidates", f"{text_of(document.get('candidate_count'))} "
                                f"(confirmed {text_of(document.get('confirmed_count'))}, partially "
                                f"{text_of(document.get('partially_confirmed_count'))}, rejected "
                                f"{text_of(document.get('rejected_count'))}, unverifiable "
                                f"{text_of(document.get('unverifiable_count'))})"),
            _line("advisories", document.get("advisory_count")),
            _line("unresolved", document.get("unresolved_count")),
            _line("evidence", document.get("evidence_validation_status")),
            _line("queue", f"{text_of(dispatch.get('queue_status'))} (attempt "
                           f"{text_of(dispatch.get('dispatch_attempt'))}/{text_of(dispatch.get('max_attempts'))})"),
        ]
        if dispatch.get("last_error_message"):
            lines.append(_line("last error", f"{dispatch.get('last_error_code') or MISSING}: "
                                             f"{dispatch['last_error_message']}"))
        lines.append(_next(f"`agimaestro generate-verification-prompt --run-id {document.get('audit_run_id')}` "
                           "prints the second pass."))
        return "\n".join(lines)
    counts = document.get("queue_counts") or {}
    rows = [(str(state), str(count)) for state, count in counts.items() if count]
    lines = [f"Projects with a verifier: {len(document.get('projects') or [])}"]
    if rows:
        lines.append(table(("queue state", "jobs"), rows))
    else:
        lines.append("  queue: empty")
    jobs = list(document.get("jobs") or [])
    if jobs:
        rows = [(str(item.get("job_id") or MISSING), str(item.get("project_key") or MISSING),
                 str(item.get("status") or MISSING), str(item.get("lease_owner") or MISSING),
                 local_time(item.get("created_at"))) for item in jobs[:10]]
        lines += ["", table(("job", "project", "state", "lease", "created"), rows, priorities=(2, 1, 2, 0, 0))]
    lines.append(_next("`agimaestro verifier-worker --once` processes one queued verification."))
    return "\n".join(lines)


def format_integrity(document: Mapping[str, Any]) -> str:
    """`integrity-check`: whether the database passes SQLite's own checks, and what failed."""
    ok = bool(document.get("ok"))
    lines = ["Database integrity: " + ("ok" if ok else "FAILED")]
    if document.get("error"):
        lines.append(_line("error", document["error"]))
    messages = [str(item) for item in document.get("integrity_check") or []]
    if messages and messages != ["ok"]:
        lines.append(_line("integrity_check", "; ".join(messages)))
    violations = list(document.get("foreign_key_violations") or [])
    if violations:
        lines.append(_line("foreign_key_check", f"{len(violations)} violation(s)"))
    lines.append(_next("`agimaestro backup` writes a verified copy before you change anything else."
                       if not ok else "`agimaestro backup` keeps a verified copy of this database."))
    return "\n".join(lines)


def format_backup(document: Mapping[str, Any]) -> str:
    """`backup` and `verify-backup`: the verified copy, where it is and what it holds."""
    counts = document.get("table_counts") or {}
    lines = [
        "Backup " + ("verified" if document.get("verified") else "not verified"),
        _line("file", document.get("backup_path")),
    ]
    if document.get("restored_to"):
        lines.append(_line("restored to", document["restored_to"]))
    if counts:
        biggest = sorted(counts.items(), key=lambda item: (-int(item[1] or 0), str(item[0])))[:5]
        lines.append(_line("rows", f"{len(counts)} table(s); " +
                           ", ".join(f"{name} {value}" for name, value in biggest)))
    lines.append(_next("`agimaestro verify-backup --file <path>` checks the same file again later."))
    return "\n".join(lines)


def format_restore(document: Mapping[str, Any]) -> str:
    """`restore`: the backup that is the database now, and where the file it replaced is kept."""
    lines = [
        "The backup is the database now." if document.get("restored") else "Nothing was restored.",
        _line("from", document.get("backup")),
        _line("old file kept", document.get("damaged")),
        _next("`agimaestro engine start` starts the Engine again."),
    ]
    return "\n".join(lines)


def format_recovery(document: Mapping[str, Any]) -> str:
    """`recover`: the disk, the integrity, the backup, what was released and which repository needs attention."""
    disk = document.get("disk") or {}
    integrity = document.get("integrity") or {}
    stale = document.get("stale_recovery") or {}
    repos = document.get("repositories") or []
    lines = ["Health and recovery"]
    if disk:
        lines.append(_line("disk", f"{text_of(disk.get('free_mb'))} MB free of {text_of(disk.get('total_mb'))} MB "
                                    f"at {text_of(disk.get('path'))}"))
    if integrity:
        lines.append(_line("integrity", "ok" if integrity.get("ok")
                            else f"FAILED: {integrity.get('error') or 'the check did not pass'}"))
    if "backup" in document:
        backup = document.get("backup") or None
        lines.append(_line("backup", f"{text_of(backup.get('backup_path'))} (verified "
                                     f"{text_of(backup.get('verified'))})" if backup
                            else "not created (`--no-backup`)"))
    if stale:
        audits = list(stale.get("recovered_audit_runs") or [])
        executions = list(stale.get("recovered_execution_runs") or [])
        lines.append(_line("stale audits", f"{len(audits)} released"
                            + (f": {', '.join(audits[:5])}" if audits else "")))
        lines.append(_line("stale executions", f"{len(executions)} released"
                            + (f": {', '.join(executions[:5])}" if executions else "")))
    if isinstance(repos, list) and repos:
        moved = [item for item in repos if str(item.get("status") or "") != "HEALTHY"]
        lines.append(_line("repositories", f"{len(repos)} checked, {len(moved)} need attention"))
        for item in moved[:5]:
            lines.append(f"  {item.get('project_key') or MISSING}: {item.get('status') or MISSING} "
                         f"({clip(item.get('reason'), WHY_WIDTH)})")
    lines.append(_next("`agimaestro status` shows the projects and the last run of each."))
    return "\n".join(lines)


def format_audit(document: Mapping[str, Any]) -> str:
    """`audit-now` and `scheduled-audit`: how far the pipeline got and what it produced."""
    primary = document.get("primary") or {}
    verification = document.get("verification") or {}
    finalize = document.get("finalize") or {}
    lines = [
        f"Audit of '{document.get('project_key') or MISSING}': {document.get('result') or 'STARTED'}",
        _line("started", local_time(document.get("started_at"))),
    ]
    if document.get("run_id"):
        lines.append(_line("run", document["run_id"]))
    if document.get("model_catalog"):
        lines.append(_line("catalogue", document["model_catalog"]))
    if primary:
        lines.append(_line("primary", f"{text_of(primary.get('status'))}"
                                      + (f": {primary['error']}" if primary.get("error") else "")))
    if isinstance(verification, dict) and verification:
        lines.append(_line("verification", f"{text_of(verification.get('status'))}"
                                            + (f", {text_of(verification.get('submitted'))} submitted"
                                               if verification.get("submitted") is not None else "")))
    elif isinstance(verification, (list, tuple)) and verification:
        # The pipeline records the verification jobs it enqueued as a list, not as one status document.
        lines.append(_line("verification", f"{len(verification)} job(s) queued"))
    if finalize:
        lines.append(_line("finalize", f"{text_of(finalize.get('status'))}"
                                       + (f": {finalize['error']}" if finalize.get("error") else "")))
    if document.get("finalize_error"):
        lines.append(_line("finalize error", document["finalize_error"]))
    if document.get("retry_at"):
        lines.append(_line("retry", f"at {local_time(document['retry_at'])} (provider quota)"))
    result = str(document.get("result") or "")
    if result == "FINALIZED":
        lines.append(_next("`agimaestro findings` lists what the run found; `agimaestro approve` authorizes fixes."))
    elif result.startswith("SKIPPED"):
        lines.append(_next("`agimaestro audit-now --force` audits the whole repository anyway."))
    elif result == "PRIMARY_FAILED" and not document.get("run_id"):
        # Nothing ran, so there is no run for `status` to show: the error above is the whole story.
        lines.append(_next("No run was started; fix the cause above and run `agimaestro audit-now` again."))
    else:
        lines.append(_next("`agimaestro status` shows the run and its last event."))
    return "\n".join(lines)


def format_schedules(documents: Sequence[Mapping[str, Any]]) -> str:
    """`schedule list`: when each schedule runs in words first and its cron line second, and the state of its last job.

    A disabled schedule has no next run: the stored ``next_run_at`` belongs to the moment it was disabled, so printing
    it would name a time in the past that nothing will run. Times are the machine's own, with the UTC offset, instead
    of the raw UTC microseconds the database keeps (docs/cli.md). The words come before the expression because that is
    what a person reads; the expression stays next to them because that is what they copy. A cut expression or job id
    is worth nothing, so a terminal the table does not fit in gets one block per schedule instead.
    """
    if not documents:
        return "\n".join(["No schedules yet.",
                          _next("`agimaestro register` adds a project, and its audit schedule with it.")])
    rows = [
        (
            str(item.get("schedule_id") or MISSING),
            str(item.get("description") or MISSING),
            str(item.get("cron") or MISSING),
            "enabled" if item.get("enabled") else "disabled",
            local_time(item.get("next_run_at")) if item.get("enabled") else "disabled",
            local_time(item.get("last_run_at")),
            str(item.get("last_job_id") or MISSING) + " (" + str(item.get("last_job_state") or MISSING) + ")",
        )
        for item in documents
    ]
    headers = ("schedule", "when", "cron", "state", "next", "last", "last job")
    if fits(headers, rows):
        shown = table(headers, rows)
    else:
        shown = "\n".join(
            f"{schedule} ({state})\n  when: {words} (`{cron}`)\n  next: {upcoming}\n  last: {last}, {job}"
            for schedule, words, cron, state, upcoming, last, job in rows
        )
    lines = [
        shown,
        _next("`agimaestro schedule set --project <key> --daily --at 04:00` changes one; `run-now` runs it at once."),
    ]
    return "\n".join(lines)
