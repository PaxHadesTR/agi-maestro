"""Run a GUI behaviour test under Node.js with the small DOM of `gui_fake_dom.mjs` (no browser, no Engine)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

TESTS_ROOT = Path(__file__).resolve().parent
UI_ROOT = TESTS_ROOT.parent / "src" / "agi_maestro" / "ui"

_PRELUDE = """
import { installDom, settle, byText } from __HELPER__;
const requests = [];
const routes = __ROUTES__;
installDom((url, init) => {
  requests.push({ url, method: init.method || "GET", body: init.body ? JSON.parse(init.body) : null });
  return routes(url, init);
});
const load = (name) => import(new URL(name, __UI__).href);
const i18n = await load("i18n.js");
await i18n.setLocale(__LOCALE__);
const { t } = i18n;
"""


def run_dom(script: str, *, routes: str = "() => undefined", locale: str = "en") -> Any:
    """Run `script` with the DOM installed and return what it passed to `emit()`.

    The script imports UI modules with `await load("screens/x.js")`, answers the API with `routes` (a JS function of
    path and request), and has `requests`, `settle`, `byText` and `t` at hand.
    """
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    prelude = (
        _PRELUDE.replace("__HELPER__", json.dumps((TESTS_ROOT / "gui_fake_dom.mjs").as_uri()))
        .replace("__ROUTES__", routes)
        .replace("__UI__", json.dumps(UI_ROOT.as_uri() + "/"))
        .replace("__LOCALE__", json.dumps(locale))
    )
    emit = "const emit = (value) => process.stdout.write(JSON.stringify(value), () => process.exit(0));\n"
    completed = subprocess.run(
        [node, "--input-type=module", "-"],  # on stdin: Windows refuses a command line as long as some of these
        input=prelude + emit + script,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=60,
    )
    assert completed.returncode == 0, f"node exited with {completed.returncode}:\n{completed.stderr}"
    assert completed.stdout, f"the script emitted nothing:\n{completed.stderr}"
    return json.loads(completed.stdout)
