"""Shared helpers: external-tool resolution and JSON subprocess calls."""
from __future__ import annotations

import json
import os
import random
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

# --- politeness: rate-limit + proxy + UA, configured once per run from the CLI ---
_PROXY: str | None = None
_UA: str = "Mozilla/5.0"


class _Pacer:
    def __init__(self, rps: float, jitter: float):
        self.interval = 1.0 / rps if rps and rps > 0 else 0.0
        self.jitter = max(0.0, jitter or 0.0)
        self._last = 0.0

    def wait(self):
        if self.interval <= 0 and self.jitter <= 0:
            return
        gap = self.interval - (time.monotonic() - self._last)
        if gap > 0:
            time.sleep(gap)
        if self.jitter:
            time.sleep(random.uniform(0, self.jitter))
        self._last = time.monotonic()


_PACER: _Pacer | None = None


def configure(rps: float = 0.0, jitter: float = 0.0,
              proxy: str | None = None, user_agent: str | None = None) -> None:
    """Set run-wide politeness controls (rate limit, proxy, UA)."""
    global _PACER, _PROXY, _UA
    _PACER = _Pacer(rps, jitter) if (rps or jitter) else None
    _PROXY = proxy or None
    if user_agent:
        _UA = user_agent


def pace() -> None:
    if _PACER:
        _PACER.wait()


def proxy_env() -> dict:
    """Proxy env vars so urllib-based subprocess tools (decrumb/silentsaml) honour --proxy."""
    if not _PROXY:
        return {}
    return {"HTTP_PROXY": _PROXY, "HTTPS_PROXY": _PROXY,
            "http_proxy": _PROXY, "https_proxy": _PROXY}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects — a target could 302 us to an out-of-scope/internal host
    we never validated. We read the Location header instead of chasing it."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener():
    """A no-redirect, lenient-TLS opener honouring the run-wide proxy. Shared by the
    probing helpers so they all refuse to chase a target's 302 into an unvalidated host."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    handlers = [urllib.request.HTTPSHandler(context=ctx), _NoRedirect()]
    if _PROXY:
        handlers.append(urllib.request.ProxyHandler({"http": _PROXY, "https": _PROXY}))
    return urllib.request.build_opener(*handlers)


def http_probe(url: str, timeout: int = 8):
    """Single lenient-TLS GET that does NOT follow redirects. Returns
    (status, set_cookie_list, headers) or (None, [], {})."""
    pace()
    opener = _opener()
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    try:
        with opener.open(req, timeout=timeout) as r:  # noqa: S310
            return r.status, (r.headers.get_all("Set-Cookie") or []), r.headers
    except urllib.error.HTTPError as e:   # 3xx/4xx/5xx — headers still usable
        return e.code, (e.headers.get_all("Set-Cookie") or []), e.headers
    except Exception:  # noqa: BLE001
        return None, [], {}


def http_body(url: str, timeout: int = 8, max_bytes: int = 65536):
    """Like http_probe but also returns a bounded UTF-8 body. Returns
    (status, headers, text) or (None, {}, ''). Body is capped so a hostile endpoint
    can't stream us an unbounded response."""
    pace()
    opener = _opener()
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    try:
        with opener.open(req, timeout=timeout) as r:  # noqa: S310
            return r.status, r.headers, r.read(max_bytes).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, (e.read(max_bytes).decode("utf-8", "replace")
                                   if hasattr(e, "read") else "")
    except Exception:  # noqa: BLE001
        return None, {}, ""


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
    """Run a command and parse its stdout as JSON. None on failure/non-JSON.
    Injects proxy env so urllib-based subprocess tools honour --proxy."""
    env = {**os.environ, **proxy_env()} if _PROXY else None
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,  # noqa: S603
                              timeout=timeout, env=env)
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
