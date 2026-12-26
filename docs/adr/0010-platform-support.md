# ADR 0010: Platform support

Status: accepted (2026-11-27)

## Context

v1 runs only on Windows:

- the PowerShell installer;
- Windows Task Scheduler;
- Win32 process checks (`OpenProcess`, `GetProcessTimes`) and `msvcrt` file locks;
- `CREATE_NO_WINDOW` process flags;
- `%LOCALAPPDATA%` paths;
- an optional Windows Hello confirmation (part of the B4 stack).

AGI Maestro is a general program: the same experience on every common desktop operating system.

## Decision

- **Supported platforms:** Windows 10/11, Linux and macOS, on Python 3.11 or newer (ADR 0002). No feature may depend on one
  operating system.
- **Windows Hello and every other OS-specific security feature are removed.** This includes the whole B4 stack:
  Windows Hello / WebAuthn user presence, TCB, CNG key custody and the Windows service / named-pipe broker. Human
  approval happens in the program's own CLI and GUI on every platform ([ADR 0007](0007-trust-model.md)).
- **Platform-specific code lives in one place,** `agi_maestro.osplatform` (not `platform`, which would shadow the standard library module when a file is run directly). It covers:
  - process identity (is this pid still the same process: its start time);
  - exclusive file locks;
  - detached background processes without a console window;
  - opening files and URLs (with the GUI, phase 7);
  - autostart and scheduling (with the background service, phase 5);
  - desktop notifications (phase 5).

  Every function has a Windows and a POSIX implementation. Linux and macOS share POSIX where possible and differ
  only where they must, for example the process start time (`/proc` on Linux, `sysctl` or `ps` on macOS). No other
  module checks `os.name` or `sys.platform`.
- **Paths:** platform defaults are defined in [ADR 0004](0004-paths-and-configuration.md).
- **Scheduling:**
  - Phase 1 keeps the existing Windows scheduled task for v1 parity.
  - The phase 5 background service brings its own scheduler, so the platform layer only has to start that service at
    login: a Task Scheduler entry on Windows, a systemd user unit on Linux, a launchd agent on macOS.
- **Installation:** the PowerShell installer is replaced by standard Python packaging (`uv tool install`, `pipx`) and
  an `agimaestro setup` command that works the same on every platform.
- **CI:** the test suite runs on Windows and Linux for every pull request. macOS runs on a schedule and before
  releases, because its runners are the most expensive.
- **Tests:** platform-dependent tests are marked, and every platform implementation has its own tests. No test
  assumes a drive letter, a path separator or a Windows-only executable.

## Consequences

- The modules that use Win32 primitives today get a platform layer before they move into the package:
  `audit_launcher`, `weekly_scheduler`, `ci_check`, `agy_adapter`, `model_registry`, `model_quota`, `executor`,
  `verification`.
- Agent CLIs differ per platform in install location and name. Backend discovery ([ADR 0006](0006-agent-backends-and-routing.md))
  searches `PATH` plus each platform's known install locations.
