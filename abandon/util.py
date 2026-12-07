"""Shared helpers: external-tool resolution and JSON subprocess calls."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys


def resolve_tool(name: str) -> list[str] | None:
    """Return an argv prefix to invoke an external tool, or None if unavailable.

    Resolution order:
      1. $ABANDON_<NAME>_CMD env override (shell-split)  e.g. "python3 -m silentsaml.cli"
      2. a console script on PATH                        e.g. "decrumb"
      3. an importable module run via `-m`               (decrumb, silentsaml.cli)
    """
    env = os.environ.get(f"ABANDON_{name.upper()}_CMD")
    if env:
        return env.split()
    on_path = shutil.which(name)
    if on_path:
        return [on_path]
    module = {"decrumb": "decrumb", "silentsaml": "silentsaml.cli"}.get(name)
    if module:
        probe = subprocess.run(  # noqa: S603
            [sys.executable, "-c", f"import {module.split('.')[0]}"],
            capture_output=True)
        if probe.returncode == 0:
            return [sys.executable, "-m", module]
    return None


def run_json(argv: list[str], timeout: int = 60) -> dict | list | None:
    """Run a command and parse its stdout as JSON. None on failure/non-JSON."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = proc.stdout.strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        # some tools emit log lines before the JSON object/array
        for i, ch in enumerate(out):
            if ch in "{[":
                try:
                    return json.loads(out[i:])
                except json.JSONDecodeError:
                    break
        return None
