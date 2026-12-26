# Contributing

## Development setup

```
git clone https://github.com/PaxHadesTR/agi-maestro.git
cd agi-maestro
python -m venv .venv
.venv\Scripts\activate           # Windows
source .venv/bin/activate        # Linux and macOS
python -m pip install -r requirements-dev.txt
python -m pip install -e .       # optional: the agimaestro command in this environment
```

Python 3.11 or newer. The package itself has no runtime dependencies; `requirements-dev.txt` has the test tools.

## Running the tests

```
python -m pytest -q -n auto    # on every core (pytest-xdist); drop -n auto to run serially
```

The full suite is long. While you work, run one file:

```
python -m pytest -q tests/test_backend_base.py
```

or one test:

```
python -m pytest -q tests/test_backend_base.py::test_canonical_line
```

Tests always run against a throw-away data directory: `tests/conftest.py` points `AGI_MAESTRO_HOME`,
`AGI_MAESTRO_CONFIG` and the other `AGI_MAESTRO_*` variables at a temporary directory, so no test can touch a real
installation. It also switches the real agent CLIs, Docker, the tool binaries and the quota readers off; a test that
needs one injects a fake.

## What a change must keep

- **The tests never start a real agent, Docker or the network.** They inject fakes through the seams the modules
  already have. A test that reaches a real CLI, a container or a socket is a bug.
- **Never commit secrets, personal paths or real audit data.** No tokens, no API keys, no absolute paths from your
  own machine, no report or database from a real repository. The tests build their own fixtures.
- **Repository content is English.** Code, comments, docstrings, documentation and commit messages.
- **Commit messages are imperative and short.** `Add the retention pass`, not `Added` or `Fixes stuff`. The body
  says why when the subject cannot.

## The workflow

[ADR 0009](docs/adr/0009-development-workflow.md) describes it:

- **One step, one pull request.** A pull request says what changed, why, and how it was verified.
- **The suite stays green.** CI runs it on Windows and Linux (macOS on the weekly run), and a red suite is not
  merged.
- **A review by a model of another family.** That is how the maintainer works: every pull request is reviewed
  read-only by a model from another family than its author, and the findings are fixed or answered before merge.
  An external contributor does not need to arrange that review; a clear description of the change and of how it was
  verified is enough.

## Releasing

For the maintainer. An installation compares its version with the newest `vX.Y.Z` tag
([docs/updates.md](docs/updates.md)), so a release is a tag:

1. Raise `version` in `pyproject.toml` and `__version__` in `src/agi_maestro/__init__.py`; a test keeps them equal.
2. Merge it with CI green. A manual run of the workflow (`workflow_dispatch`) adds macOS.
3. Tag the merge commit `vX.Y.Z`, push the tag, and say what changed in the GitHub release.

## Where to start

- [`docs/adr`](docs/adr/README.md) has the decisions behind the design; a new decision gets the next number.
- [`docs/roadmap.md`](docs/roadmap.md) says how the program came to be and what may come next.
- [`docs/cli.md`](docs/cli.md) documents the command line, and [`docs/api.md`](docs/api.md) the local HTTP API.
