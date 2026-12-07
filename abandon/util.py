"""Shared helpers: external-tool resolution and JSON subprocess calls."""
from __future__ import annotations

import json
import os
import shutil
import ssl
import subprocess
import sys
import urllib.error
import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects — a target could 302 us to an out-of-scope/internal host
    we never validated. We read the Location header instead of chasing it."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_probe(url: str, timeout: int = 8):
    """Single lenient-TLS GET that does NOT follow redirects. Returns
    (status, set_cookie_list, headers) or (None, [], {})."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx), _NoRedirect())
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    try:
        with opener.open(req, timeout=timeout) as r:  # noqa: S310
            return r.status, (r.headers.get_all("Set-Cookie") or []), r.headers
    except urllib.error.HTTPError as e:   # 3xx/4xx/5xx — headers still usable
        return e.code, (e.headers.get_all("Set-Cookie") or []), e.headers
    except Exception:  # noqa: BLE001
        return None, [], {}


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
