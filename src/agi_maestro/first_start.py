"""`agimaestro setup`: the first start in one command.

A new installation walks six visible steps (plus silent matching setup):

1. find the agent CLIs (step 1),
2. choose the advisor, one recommendation and Enter (step 2),
3. build the routing table in the background (step 3),
4. start the Engine (step 4),
5. offer to start the Engine at login (step 5),
6. open the GUI's first-visit link and print its address (step 6).

Matching of findings is settled silently in the background of the walk, recorded in ``--json`` and shown as one line
in the summary. Projects and the first audit are left for after setup, when the owner is ready in the GUI or terminal.

Three rules hold the wizard together:

- **A step that fails never ends the first start.** It is recorded ``FAILED`` with its reason and the next step
  runs. Only the first step stops the wizard: without an agent CLI there is nothing to set the program up with, so it
  names the CLIs that exist and exits 3.
- **Nothing already saved is lost.** Ctrl+C prints what is set and the one command for each step still to do, then
  exits 130.
- **Every question follows one form:** what it is about, what each answer does, ``(recommended)``, and Enter takes the
  recommendation. ``--yes`` takes every recommendation without asking, except the login entry and MCP registration.

Nothing here reads the machine itself. Discovery, the advisor, the autostart, the Engine and the browser are the
program's own functions, called at the moment each step runs, so a test replaces them where they live. The prompts
are ``cli``'s own, so ``--json`` keeps stdout to the one document.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tomllib
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from agi_maestro import cli_exit, cli_text

# What a step did. `ALREADY` is the step that was done before and says so, `FAILED` one that did not work and let the
# others go on, `SKIPPED` one the user passed or the one nothing was found for.
DONE = "DONE"
ALREADY = "ALREADY"
SKIPPED = "SKIPPED"
FAILED = "FAILED"

# The exit code a wizard the user stopped with Ctrl+C reports: the shell's own for an interrupted command.
CANCELLED = 130

# The one command that does each step by hand, in the summary and in README's "The same by hand".
STEP_COMMANDS: dict[str, str] = {
    "agents": "agimaestro agents --refresh",
    "advisor": "agimaestro advisor set",
    "table": "agimaestro models setup",
    "matching": "agimaestro embeddings set",
    "engine": "agimaestro engine start",
    "autostart": "agimaestro engine install",
    "gui": "agimaestro gui",
}

# The visible walk: step number, key, and heading. Matching runs silently between table and engine.
WALK: tuple[tuple[int, str, str], ...] = (
    (1, "agents", "AGENT CLIs"),
    (2, "advisor", "ADVISOR"),
    (3, "table", "ROUTING TABLE"),
    (4, "engine", "ENGINE"),
    (5, "autostart", "START AT LOGIN"),
    (6, "gui", "GUI"),
)


@dataclass(frozen=True)
class CliGuide:
    """One agent CLI as step 1 names it when nothing is installed: what it is, where it comes from, how to log in."""

    what: str
    where: str
    login: str = ""


# The agent CLIs, in the order the program knows them.
CLI_GUIDES: dict[str, CliGuide] = {
    "agy": CliGuide("agy (Antigravity CLI)", "https://antigravity.google"),
    "claude": CliGuide("claude (Claude Code)", "https://claude.com/claude-code", "claude, then /login"),
    "codex": CliGuide("codex (OpenAI Codex CLI)", "https://github.com/openai/codex", "codex login"),
    "vibe": CliGuide("vibe (Mistral Vibe CLI)", "https://docs.mistral.ai"),
}


# --- the outside, and the one place a test replaces it ---------------------------------------------------------------

def open_browser(url: str) -> bool:
    """Open ``url`` in the default browser, and say whether the system took it (ADR 0018 §1: `gui` opens it)."""
    try:
        return bool(webbrowser.open(url))
    except Exception:  # noqa: BLE001 - a browser that refuses is a line, never a failed first start
        return False


def read_answer() -> str:
    """One answer from the terminal; the tests answer through ``builtins.input``, as every prompt in this program."""
    return input()


# --- the step -------------------------------------------------------------------------------------------------------

@dataclass
class Step:
    """One step of the first start: what it did, and the one command that does the same by hand."""

    number: int
    key: str
    title: str
    command: str = ""
    status: str = SKIPPED
    detail: str = ""
    silent: bool = False

    def line(self) -> str:
        """The summary's line for this step: its number, its name, what happened, and how to do it by hand."""
        detail = f": {self.detail}" if self.detail else ""
        if self.silent:
            return f"  Matching of findings: {self.detail or self.status.lower()}"
        text = f"  {self.number}  {self.title:<18} {self.status.lower()}{detail}"
        if self.status not in (DONE, ALREADY) and self.command:
            text += f"\n     to do it: {self.command}"
        return text

    def document(self) -> dict[str, Any]:
        return {"step": self.number, "name": self.title, "status": self.status, "detail": self.detail,
                "command": self.command}


class StopWizard(Exception):
    """A step that ends the wizard instead of letting the others go on: step 1 with no CLI at all (exit 3)."""

    def __init__(self, error: BaseException) -> None:
        super().__init__(str(error))
        self.error = error


# --- the recommendations --------------------------------------------------------------------------------------------

def _is_free_plan(plan: str | None) -> bool:
    """Whether ``plan`` names a free tier (never recommended while another candidate exists)."""
    return re.search(r"\bfree\b", plan or "", re.IGNORECASE) is not None


def _tightest_quota(readings: Sequence[Any]) -> Any:
    """The tightest known :class:`QuotaReading`, or ``None`` when no percentage is known."""
    known = [reading for reading in readings if reading.percent_left is not None]
    if not known:
        return None
    return min(known, key=lambda reading: float(reading.percent_left))


def _format_plan_cell(plan: str | None) -> str:
    """Short plan text for step 1's table, e.g. ``'Pro'`` or ``'-'``."""
    text = (plan or "").strip()
    if not text:
        return "-"
    return text[0].upper() + text[1:] if text.islower() else text


def recommended(candidates: Sequence[Any]) -> tuple[Any, str]:
    """The advisor to recommend, and one sentence saying why.

    Order of preference:
    1. Never a free plan and never less than 10% left in the tightest window while another candidate exists.
    2. A CLI that attaches its MCP server per run (``McpAttach.FLAG``) before one that needs a registration.
    3. Signed-in over unknown login state.
    4. More quota left in the tightest window (known over unknown).
    5. Alphabetical by backend name.
    """
    from agi_maestro.advisor import _format_plan, _window_phrase
    from agi_maestro.backends.base import McpAttach

    def rank(candidate: Any) -> tuple[int, int, int, int, int, int, float, str]:
        free = _is_free_plan(getattr(candidate, "plan", None))
        tightest = _tightest_quota(candidate.quota)
        low = tightest is not None and float(tightest.percent_left) < 10.0
        disqualified = free or low
        return (
            1 if disqualified else 0,
            1 if free else 0,
            1 if low else 0,
            0 if candidate.mcp_attach is McpAttach.FLAG else 1,
            0 if candidate.logged_in is True else 1,
            0 if tightest is not None else 1,
            -(float(tightest.percent_left) if tightest is not None else 0.0),
            str(candidate.backend).strip().lower(),
        )

    winner = min(candidates, key=rank)
    reasons: list[str] = []
    plan_text = _format_plan(getattr(winner, "plan", None))
    if winner.logged_in is True:
        reasons.append(f"signed in, {plan_text}" if plan_text else "signed in")
    elif plan_text:
        reasons.append(plan_text)
    if winner.mcp_attach is McpAttach.FLAG:
        reasons.append("needs no change to its own settings")
    else:
        reasons.append("needs an entry in its own settings")
    tightest = _tightest_quota(winner.quota)
    if tightest is not None:
        reasons.append(f"{float(tightest.percent_left):g} % {_window_phrase(tightest.window)}")
    else:
        reasons.append("quota unknown")
    return winner, f"{winner.backend}: {', '.join(reasons)}"


def _reason(exc: BaseException) -> str:
    """One line for a failure: the exception's own sentence, or its type when it carries none."""
    text = str(exc).strip()
    return text.splitlines()[0] if text else type(exc).__name__


def _normalized(path: str | Path) -> str:
    """A path as it is compared here: resolved when it can be, and case-folded on Windows."""
    try:
        return os.path.normcase(str(Path(path).resolve()))
    except (OSError, ValueError):
        return os.path.normcase(str(path))


# --- the wizard -----------------------------------------------------------------------------------------------------

@dataclass
class FirstStart:
    """The first start, one step after the other (see the module docstring).

    ``ensure`` is the Engine's start (``engine.runner.ensure_engine``, which `engine start` and `gui` call too): it is
    the one seam a caller passes in, because a test must never start a process. ``auto`` is ``--yes``: every
    recommendation is taken without a question, except the login entry and MCP registration.
    """

    home: Path
    db_path: Path
    ensure: Callable[..., Any] | None = None
    auto: bool = False
    json_output: bool = False
    steps: list[Step] = field(default_factory=list)
    snapshot: Any = None
    supports: dict[str, Any] = field(default_factory=dict)
    advisor_table: dict[str, Any] = field(default_factory=dict)
    advisor_path: str | None = None
    registration: dict[str, Any] | None = None
    matching: dict[str, Any] = field(default_factory=dict)
    projects: list[str] = field(default_factory=list)
    engine: dict[str, Any] = field(default_factory=dict)

    # -- saying things -----------------------------------------------------------------------------------------------

    def say(self, message: str = "", *, error: bool = False) -> None:
        """One line to the person: ``cli._progress`` keeps it on stderr under ``--json``."""
        from agi_maestro import cli

        message = cli_text.wrap(message)
        if error:
            cli.LOGGER.console(message, error=True)
            return
        cli._progress(message)

    def ask(self, prompt: str) -> str:
        """One line of text, asked the way every prompt of this program is (the question on stderr)."""
        from agi_maestro import cli

        cli._ask(prompt)
        return read_answer()

    def confirm_choice(
        self,
        question: str,
        *,
        yes_text: str,
        no_text: str,
        default: bool = True,
        recommendation: bool = True,
    ) -> bool:
        """One yes/no question in the wizard's standard form: what each answer does, and ``(recommended)``.

        ``recommendation=False`` marks questions ``--yes`` must never answer for the user (the login entry).
        """
        from agi_maestro import cli

        yes_label = f"{yes_text} (recommended)" if default else yes_text
        no_label = f"{no_text} (recommended)" if not default else no_text
        self.say(question)
        self.say(f"  yes  {yes_label}")
        self.say(f"  no   {no_label}")
        if self.auto and recommendation:
            self.say(f"Choice [{'Y/n' if default else 'y/N'}]: {'yes' if default else 'no'} (--yes)")
            return bool(default)
        return cli._ask_yes_no("Choice", default=default)

    # -- the walk ----------------------------------------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        """Walk the six visible steps (plus silent matching) and print the summary."""
        self.say(f"Setting up AGI Maestro in {self.home}.")
        try:
            self._walk()
        except StopWizard as stop:
            self.say("")
            self._print_summary(what_now=False)
            raise stop.error from None
        except KeyboardInterrupt:
            # Everything the steps already wrote is on disk: say what it is before the interpreter stops.
            self.say("")
            self.say("Stopped. What is already saved is kept:")
            self._print_summary(remaining=True, what_now=False)
            raise SystemExit(CANCELLED) from None
        self._print_summary(what_now=True)
        return self.document()

    def _walk(self) -> None:
        self._run_step(1, "agents", "AGENT CLIs", self.step_agents)
        self._run_step(2, "advisor", "ADVISOR", self.step_advisor)
        self._run_step(3, "table", "ROUTING TABLE", self.step_table)
        self._run_silent_step(0, "matching", "MATCHING OF FINDINGS", self.step_matching)
        self._run_step(4, "engine", "ENGINE", self.step_engine)
        self._run_step(5, "autostart", "START AT LOGIN", self.step_autostart)
        self._run_step(6, "gui", "GUI", self.step_gui)

    def _run_step(self, number: int, key: str, title: str, work: Callable[[Step], None]) -> None:
        """Run one visible step under its own heading: a failure is recorded and the next step runs."""
        step = Step(number=number, key=key, title=title, command=STEP_COMMANDS.get(key, ""))
        self.steps.append(step)
        self.say("")
        self.say(f"{number} {title}")
        try:
            work(step)
        except (StopWizard, KeyboardInterrupt):
            raise
        except (Exception, cli_exit.CliExit) as exc:  # noqa: BLE001 - a step never raises at the person
            step.status = FAILED
            step.detail = _reason(exc)
            self.say(f"Not done: {step.detail}", error=True)
            self.say("The other steps go on.")

    def _run_silent_step(self, number: int, key: str, title: str, work: Callable[[Step], None]) -> None:
        """Run one silent step: recorded in ``self.steps`` for ``--json`` and the summary, no walk output."""
        step = Step(number=number, key=key, title=title, command=STEP_COMMANDS.get(key, ""), silent=True)
        self.steps.append(step)
        try:
            work(step)
        except (StopWizard, KeyboardInterrupt):
            raise
        except (Exception, cli_exit.CliExit) as exc:  # noqa: BLE001 - a silent step never breaks the walk
            step.status = FAILED
            step.detail = _reason(exc)

    def _print_summary(self, *, remaining: bool = False, what_now: bool = True) -> None:
        """The last screen: what was set up, remaining steps on Ctrl+C, and 'What now' on completion."""
        self.say("")
        self.say("SETUP SUMMARY")
        for step in self.steps:
            for line in step.line().splitlines():
                self.say(line)
        if remaining:
            started = {step.key for step in self.steps}
            for number, key, title in WALK:
                if key not in started:
                    self.say(f"  {number}  {title:<18} not started -- to do it: {STEP_COMMANDS.get(key, '')}")
        if what_now:
            self.say("")
            self.say("What now:")
            self.say("  1. Choose a password in the browser window that just opened.")
            self.say("  2. Open Projects > Add project to add a repository.")
            self.say("  3. Start the first audit.")
            self.say("")
            self.say("From a terminal:")
            self.say("  agimaestro register   (inside the project's folder)")
            self.say("  agimaestro audit-now")

    def document(self) -> dict[str, Any]:
        """The one document ``setup --json`` prints: what each step did, and what the wizard wrote."""
        return {
            "steps": [step.document() for step in self.steps],
            "advisor": self.advisor_table,
            "path": self.advisor_path,
            "mcp_registration": self.registration,
            "embeddings": self.matching,
            "projects": list(self.projects),
            "engine": self.engine,
        }

    # -- step 1: the agent CLIs --------------------------------------------------------------------------------------

    def step_agents(self, step: Step) -> None:
        """Find the agent CLIs: installed, version, signed in or not, and plan when known. Fits in 80 columns."""
        from agi_maestro import discovery

        backends = _agent_backends()
        snapshot = discovery.collect(backends=backends, db_path=self.db_path)
        discovery.save_snapshot(self.db_path, snapshot)
        self.snapshot = snapshot
        self.supports = _supports(backends)
        found = {str(item.backend).strip().lower(): item for item in snapshot.discoveries}
        rows: list[tuple[str, ...]] = []
        for name in self._cli_names():
            item = found.get(name)
            if item is None or not item.installed:
                rows.append((name, "-", "not installed", "-"))
                continue
            if item.logged_in is True:
                state = "signed in"
            elif item.logged_in is False:
                state = "not signed in"
            else:
                state = "found"
            rows.append((name, item.version or "-", state, _format_plan_cell(item.plan)))
        self.say("")
        self.say(cli_text.table(("cli", "version", "status", "plan"), rows, priorities=(2, 1, 2, 1)))
        installed = [name for name in self._cli_names() if (found.get(name) is not None and found[name].installed)]
        if not installed:
            self.say("")
            for name in self._cli_names():
                guide = CLI_GUIDES.get(name)
                if guide is not None:
                    self.say(f"  {guide.what}: {guide.where}")
                else:
                    self.say(f"  {name}")
            raise StopWizard(cli_exit.NeedsHuman(
                "No agent CLI was found: AGI Maestro drives the agents you already have and has no model of its own. "
                "Install one of the CLIs above, sign in, and run `agimaestro setup` again."
            ))
        step.status = DONE
        step.detail = ", ".join(
            f"{name} {found[name].version or ''}".strip() for name in sorted(installed)
        )
        for name in sorted(installed):
            item = found[name]
            if item.logged_in is False:
                self.say(f"{name} is not signed in: sign in with `{_login_command(name)}` first, then run "
                         "`agimaestro setup` again.")

    def _cli_names(self) -> list[str]:
        """The agent CLIs this program knows: the ones that can be the advisor, or the guides when none is built."""
        names = set(self.supports) or set(CLI_GUIDES)
        if self.snapshot is not None:
            for item in self.snapshot.discoveries:
                names.add(str(item.backend).strip().lower())
        return sorted(names)

    # -- step 2: the advisor -----------------------------------------------------------------------------------------

    def step_advisor(self, step: Step) -> None:
        """Choose the advisor: numbered candidate list, recommendation, model, immediate save, optional MCP."""
        from agi_maestro import advisor, cli
        from agi_maestro.advisor_settings import AdvisorSettings

        self.say("The advisor is the AI model that chooses which model does which work, answers your questions "
                 "and writes the weekly summary.")
        if self.snapshot is None:
            step.detail = "the agent check did not finish"
            self.say("No discovery snapshot, so no advisor can be offered.")
            return
        candidates = advisor.advisor_candidates(self.snapshot, supports=self.supports)
        if not candidates:
            step.detail = "no backend can be the advisor: none is installed, signed in and offering a model"
            self.say("No backend can be the advisor: none is installed, signed in and offering a model.")
            self.say("Sign in to one of the CLIs above, then run `agimaestro setup` again.")
            return
        kept = self._kept_advisor(candidates)
        if kept is not None:
            current = _current_advisor()
            label = kept.backend + (f" ({current.model})" if current.model else "")
            self.say(f"Advisor is already set to {label}.")
            if not self.confirm_choice(
                "Change it?",
                yes_text="choose a different advisor CLI or model",
                no_text=f"keep {label}",
                default=False,
            ):
                step.status = ALREADY
                step.detail = label
                self.advisor_table = current.to_table()
                self.say(f"Keeping {label}. Change it later in GUI: Settings > Advisor, or `agimaestro advisor set`.")
                return
            # Until a new advisor is written, the on-disk advisor stays what step 3 talks about.
            self.advisor_table = current.to_table()
        winner, why = recommended(candidates)
        row = candidates.index(winner) + 1
        self.say("")
        for line in advisor.candidate_lines(candidates):
            self.say(line)
        self.say("")
        self.say(f"Recommended: {row} ({why}).")
        picked = self._pick_advisor(candidates, row)
        if picked is None:
            step.detail = "no advisor chosen; config.toml was not changed"
            self.say("No advisor chosen; config.toml was not changed.")
            return
        candidate = candidates[picked - 1]
        model = None if self.auto else _advisor_model(candidate)
        settings = AdvisorSettings(backend=candidate.backend, model=model)
        path = cli.write_advisor_table(settings)
        self.advisor_table = settings.to_table()
        self.advisor_path = str(path)
        step.status = DONE
        step.detail = settings.backend + (f" ({settings.model})" if settings.model else "")
        self.say(f"Saved advisor: {step.detail} ({path}).")
        self.say("Change it later in GUI: Settings > Advisor, or `agimaestro advisor set`.")
        self._register_mcp_server(step, candidate)

    def _register_mcp_server(self, step: Step, candidate: Any) -> None:
        """Offer MCP registration for ``agy`` and ``vibe``, naming the settings file and checking conflicts."""
        from agi_maestro import cli
        from agi_maestro.backends.base import McpAttach

        if candidate.mcp_attach is not McpAttach.REGISTRATION:
            return
        backend = str(candidate.backend)
        by_hand = f"agimaestro mcp register --client {backend}"
        if self.auto:
            self.say(f"The MCP server is not registered by `--yes`: `{by_hand}` registers it.")
            step.detail = f"{step.detail}; MCP server not registered yet: `{by_hand}`"
            return
        settings_file = _mcp_settings_path(backend)
        settings_label = str(settings_file) if settings_file is not None else f"{backend}'s settings file"
        other_home = _existing_mcp_home(backend, self.home)
        if other_home:
            self.say(f"{backend} already has an AGI Maestro entry for another installation ({other_home}).")
            self.say(f"Registering this installation would replace it in {settings_label}.")
            proceed = self.confirm_choice(
                f"Register the AGI Maestro MCP server with {backend}?",
                yes_text=f"replace the existing entry in {settings_label} so the advisor sees this program's data",
                no_text="keep the other installation's entry; the advisor answers without it",
                default=False,
            )
        else:
            proceed = self.confirm_choice(
                f"Register the AGI Maestro MCP server with {backend}?",
                yes_text=f"the advisor can see this program's data; writes an entry to {settings_label}",
                no_text="the advisor answers without seeing this program's data",
                default=True,
            )
        if not proceed:
            step.detail = f"{step.detail}; MCP server not registered: `{by_hand}`"
            self.say(f"Nothing registered; the advisor is saved. `{by_hand}` registers the MCP server later.")
            return
        try:
            self.registration = cli.mcp_register_command(
                backend, backend, json_output=self.json_output, emit=not self.json_output)
        except (Exception, cli_exit.CliExit) as exc:  # noqa: BLE001 - the advisor is saved either way
            step.detail = f"{step.detail}; MCP server not registered: {_reason(exc)} -- `{by_hand}` retries it"
            self.say(f"The MCP server was not registered: {_reason(exc)}", error=True)
            self.say(f"The advisor is saved. `{by_hand}` registers the MCP server.")

    def _kept_advisor(self, candidates: Sequence[Any]) -> Any:
        """The candidate `config.toml` already names, or ``None`` when no advisor is set or it is gone."""
        current = _current_advisor()
        backend = (current.backend or "").strip().lower()
        if not backend:
            return None
        return next((candidate for candidate in candidates
                     if str(candidate.backend).strip().lower() == backend), None)

    def _pick_advisor(self, candidates: Sequence[Any], default: int) -> int | None:
        """The number of the chosen advisor: Enter takes the recommendation, ``none`` sets nobody."""
        count = len(candidates)
        if self.auto:
            self.say(f"Advisor: {default} ({candidates[default - 1].backend}) (--yes).")
            return default
        self.say("Which CLI should be the advisor?")
        if count == 1:
            self.say(f"  1     use {candidates[0].backend} (recommended)")
        else:
            self.say(f"  1-{count}  use that CLI (Enter takes {default}, recommended)")
        self.say("  none  skip the advisor for now; the program uses published rankings instead")
        while True:
            answer = self.ask(f"Choice [1-{count}, Enter for {default}]: ").strip()
            if not answer:
                return default
            if answer.lower() in ("none", "-", "skip", "no"):
                return None
            if answer.isdigit() and 1 <= int(answer) <= count:
                return int(answer)
            self.say(f"Enter a number between 1 and {count}, 'none', or press Enter for {default}.")

    # -- step 3: the routing table -----------------------------------------------------------------------------------

    def step_table(self, step: Step) -> None:
        """Start the routing table in the background without asking."""
        from agi_maestro import cli

        launched = cli._launch_models_setup(ensure=self.ensure)
        step.status = ALREADY if launched.get("deduplicated") else DONE
        step.detail = f"job {launched['job_id']}"
        if launched.get("deduplicated"):
            self.say(f"Routing table job is already running in the background (job {launched['job_id']}).")
        elif self.advisor_table:
            self.say(f"Building the routing table in the background (job {launched['job_id']}): "
                     "one short turn of the advisor, about 5,000 tokens.")
        else:
            self.say(f"Building the routing table in the background from the published ranking "
                     f"(job {launched['job_id']}).")
        self.say(f"Log: {launched['log_path']}. Check progress with `agimaestro models progress`.")
        if launched.get("hint"):
            self.say(launched["hint"])

    # -- silent step: matching of findings ---------------------------------------------------------------------------

    def step_matching(self, step: Step) -> None:
        """Settle how findings are matched silently: local model when ready, deterministic default otherwise."""
        from agi_maestro.db import connect
        from agi_maestro import embedding_settings

        with connect(self.db_path) as conn:
            answered = embedding_settings.choice_document(conn)
            if answered["answered"]:
                self.matching = answered
                step.status = ALREADY
                step.detail = f"{answered['choice']} ({answered['provider']})"
                return
            provider, _reason_text = _local_provider(conn)
            if provider is None:
                step.status = ALREADY
                step.detail = "deterministic (no local model ready)"
                return
            embedding_settings.write_choice(conn, _local_choice())
            conn.commit()
            self.matching = embedding_settings.choice_document(conn)
        step.status = DONE
        step.detail = f"local model {provider.model}"

    # -- step 4: the Engine ------------------------------------------------------------------------------------------

    def step_engine(self, step: Step) -> None:
        """Start the Engine and say in one sentence what it is."""
        from agi_maestro.tray import core as tray_core
        from agi_maestro.tray import launch as tray_launch

        self.say("The Engine is the background service that runs scheduled audits, the job queue and the web GUI.")
        info = self._ensure_engine()
        self.engine = info
        # Step 3 starts it for its job, so "already running" would only puzzle a person who has just begun.
        step.status = DONE
        step.detail = f"running, pid {info.get('pid')}"
        self.say(f"It is running (pid {info.get('pid')}, version {info.get('version')}).")
        if tray_core.tray_supported() and tray_launch.tray_enabled():
            self.say(
                "Its icon is next to the clock (Windows may keep it behind the ^ arrow): "
                "click it to open the GUI, right-click it to stop or start the Engine."
            )

    def _ensure_engine(self) -> dict[str, Any]:
        """The Engine, started through the caller's own seam (`engine start`'s ``ensure_engine``)."""
        ensure = self.ensure
        if ensure is None:
            from agi_maestro.engine import runner

            ensure = runner.ensure_engine
        info = ensure(Path(self.home), db_path=Path(self.db_path))
        return dict(info or {})

    # -- step 5: start at login --------------------------------------------------------------------------------------

    def step_autostart(self, step: Step) -> None:
        """Offer the login entry; default yes, or no when an entry for another installation already exists."""
        from agi_maestro import cli, osplatform

        if not self.engine:
            step.detail = "the Engine is not running"
            self.say("The login entry needs a running Engine: `agimaestro engine install` sets it up later.")
            return
        cli._require_human_terminal("Installing the Engine")
        redirected = cli._data_dir_redirect(self.home)
        if redirected is not None:
            step.detail = "the data directory is redirected"
            self.say(cli._redirected_data_dir_warning(str(self.home), redirected), error=True)
            raise RuntimeError("The data directory is redirected, so a login entry would not see it; "
                               "run AGI Maestro from a normal terminal.")
        entry = cli._engine_autostart_entry(self.home)
        plan = osplatform.autostart_plan(entry)
        installed, other_home = _autostart_state(self.home, entry, plan)
        if installed and other_home is None:
            entry_name = str(plan.get("entry") or "installed")
            step.status = ALREADY
            step.detail = entry_name
            self.say(f"Start at login is already set ({entry_name}).")
            return
        if other_home is not None:
            self.say(f"This computer's login entry belongs to another installation ({other_home}).")
            self.say(f"Choosing yes would replace it with this installation ({self.home}).")
            proceed = self.confirm_choice(
                "Start the Engine at login?",
                yes_text="replace the existing login entry so this installation starts at sign-in",
                no_text="keep the other installation's login entry",
                default=False,
                recommendation=False,
            )
        else:
            proceed = self.confirm_choice(
                "Start the Engine at login?",
                yes_text="the Engine starts when you sign in to this computer; scheduled audits and updates just run",
                no_text="nothing runs until you start it: agimaestro gui, or agimaestro engine start",
                default=True,
                recommendation=False,
            )
        if not proceed:
            step.detail = "not set"
            self.say("Not set. `agimaestro engine install` does it later.")
            return
        self.say(f"Login entry: {plan.get('entry')} on {plan.get('platform')}.")
        document = cli.install_engine_autostart(
            entry, plan, home=self.home, db_path=self.db_path,
            create_launcher=False, ensure=self.ensure,
        )
        if document.get("status") == "UNSUPPORTED":
            step.detail = "unsupported on this platform"
            raise RuntimeError(
                f"This platform cannot register a login entry: {document['autostart'].get('reason')}"
            )
        entry_name = str((document.get("autostart") or {}).get("entry") or plan.get("entry"))
        step.status = DONE
        step.detail = entry_name
        self.say(f"Installed {entry_name}.")

    # -- step 6: the GUI ---------------------------------------------------------------------------------------------

    def step_gui(self, step: Step) -> None:
        """Open the GUI's first-visit link without asking, and print its address."""
        if not self.engine:
            step.detail = "the Engine is not running"
            self.say("The GUI is served by the Engine: `agimaestro gui` starts it and opens the link.")
            return
        try:
            port = int(self.engine.get("api_port") or 0)
        except (TypeError, ValueError):
            port = 0
        if port <= 0:
            step.detail = "the Engine's local API is off"
            self.say("The Engine's local HTTP API is off, so the GUI is not served: set `[engine] api = true` "
                     "in config.toml, then run `agimaestro gui`.")
            return
        url = f"http://127.0.0.1:{port}/ui/"
        token = _setup_token(self.home)
        if token:
            # The fragment is never sent to the server: it proves the first visit is the owner's (ADR 0018 §1).
            url = f"{url}#setup={token}"
        opened = open_browser(url)
        step.status = DONE
        step.detail = "opened" if opened else "the link is printed"
        self.say(url)
        if opened:
            self.say("Opened in your browser.")
        else:
            self.say("Open this address in your browser; it did not open automatically.")


# --- the program's own functions, one small wrapper each, so the wizard reads as the steps do -----------------------

def _agent_backends() -> list[Any]:
    """Every agent CLI this installation knows, built with its settings and starting nothing (ADR 0013 §2)."""
    from agi_maestro.backends.registry import default_backends

    return list(default_backends())


def _supports(backends: Iterable[Any]) -> dict[str, Any]:
    """The advisor support of each backend, by name; one that raises is simply not an advisor candidate."""
    supports: dict[str, Any] = {}
    for backend in backends:
        try:
            support = backend.advisor_support()
        except Exception:  # noqa: BLE001 - a backend that cannot say is not a candidate
            continue
        if support is not None:
            supports[str(backend.name).strip().lower()] = support
    return supports


def _current_advisor() -> Any:
    """The ``[advisor]`` table `config.toml` holds now, validated (`advisor_settings` reads the file)."""
    from agi_maestro import cli

    return cli.advisor_settings()


def _advisor_model(candidate: Any) -> str | None:
    """The advisor's model: ``cli``'s own model picker, so the wizard and `setup` ask it the same way."""
    from agi_maestro import cli

    return cli._pick_advisor_model(candidate)


def _login_command(name: str) -> str:
    """How to sign in to one CLI: its own command, or the login its interface offers when it names no command."""
    guide = CLI_GUIDES.get(name)
    if guide is not None and guide.login:
        return guide.login
    return f"{name} (sign in when it starts)"


def _mcp_settings_path(backend: str) -> Path | None:
    """The settings file where ``agy`` or ``vibe`` stores its MCP server entries."""
    from agi_maestro import paths

    name = (backend or "").strip().lower()
    if name == "agy":
        primary = paths.gemini_home() / "config" / "mcp_config.json"
        if primary.is_file():
            return primary
        alt = paths.gemini_home() / "antigravity-cli" / "mcp_config.json"
        return alt if alt.is_file() else primary
    if name == "vibe":
        return paths.vibe_home() / "config.toml"
    return None


def _existing_mcp_home(backend: str, current_home: Path) -> str | None:
    """Another installation's ``AGI_MAESTRO_HOME`` in ``backend``'s MCP settings, or ``None`` if absent/same."""
    from agi_maestro import mcp_auth, paths

    settings_path = _mcp_settings_path(backend)
    if settings_path is None or not settings_path.is_file():
        return None
    server_name = mcp_auth.DEFAULT_CLIENT_NAME
    found_home: str | None = None
    try:
        if settings_path.suffix == ".json":
            doc = json.loads(settings_path.read_text(encoding="utf-8"))
            servers = doc.get("mcpServers") if isinstance(doc, dict) else None
            entry = servers.get(server_name) if isinstance(servers, dict) else None
            env = entry.get("env") if isinstance(entry, dict) else None
            if isinstance(env, dict) and env.get(paths.ENV_HOME):
                found_home = str(env[paths.ENV_HOME])
        elif settings_path.suffix == ".toml":
            doc = tomllib.loads(settings_path.read_text(encoding="utf-8"))
            servers = doc.get("mcp_servers") if isinstance(doc, dict) else None
            if isinstance(servers, list):
                for item in servers:
                    if isinstance(item, dict) and item.get("name") == server_name:
                        env = item.get("env")
                        if isinstance(env, dict) and env.get(paths.ENV_HOME):
                            found_home = str(env[paths.ENV_HOME])
                            break
            elif isinstance(servers, dict):
                entry = servers.get(server_name)
                env = entry.get("env") if isinstance(entry, dict) else None
                if isinstance(env, dict) and env.get(paths.ENV_HOME):
                    found_home = str(env[paths.ENV_HOME])
    except (OSError, ValueError):
        return None
    if found_home and _normalized(found_home) != _normalized(current_home):
        return found_home
    return None


def _autostart_status(entry: Any) -> dict[str, Any]:
    """Query the platform's login entry status without raising."""
    from agi_maestro import osplatform

    try:
        return dict(osplatform.autostart_status(entry) or {})
    except Exception:  # noqa: BLE001 - a probe that fails is treated as not installed
        return {"installed": False}


def _autostart_state(current_home: Path, entry: Any, plan: dict[str, Any]) -> tuple[bool, str | None]:
    """Return ``(installed, other_home)`` for the computer's login entry.

    ``other_home`` is non-``None`` when a login entry already exists and starts another installation's data directory
    (``osplatform.autostart_status`` works out whose it is).
    """
    status = _autostart_status(entry)
    if not status.get("installed"):
        return False, None
    return True, (str(status.get("home")) if status.get("other_installation") else None)


def _local_provider(conn: Any) -> tuple[Any, str]:
    """The local model provider when Ollama answers and its model is pulled, else ``(None, reason)``."""
    from agi_maestro import local_models

    provider, reason = local_models.local_provider(conn=conn)
    return provider, reason


def _local_choice() -> str:
    """The stored answer that selects the local model (``similarity.PROVIDER_LOCAL``)."""
    from agi_maestro import similarity

    return similarity.PROVIDER_LOCAL


def _setup_token(home: Path) -> str | None:
    """The one-time token the GUI's first visit needs, or ``None`` when a password is already set (ADR 0018 §1)."""
    from agi_maestro import gui_auth

    try:
        return gui_auth.ensure_setup_token(home)
    except Exception:  # noqa: BLE001 - a token that cannot be written prints the plain address instead
        return None


def run(
    *,
    home: Path | str,
    db_path: Path | str,
    ensure: Callable[..., Any] | None = None,
    auto: bool = False,
    json_output: bool = False,
) -> dict[str, Any]:
    """Walk the first start and return its one document (``setup --json``)."""
    wizard = FirstStart(
        home=Path(home),
        db_path=Path(db_path),
        ensure=ensure,
        auto=bool(auto),
        json_output=bool(json_output),
    )
    return wizard.run()
