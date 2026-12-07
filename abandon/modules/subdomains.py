"""exposure lens (enumeration) — subdomains via subfinder (passive). No-ops if absent."""
from __future__ import annotations

import shutil
import subprocess

from ..base import Enumerator
from ..models import Asset


class Subfinder(Enumerator):
    name = "subfinder"
    lens = "exposure"
    passive = True

    def available(self) -> bool:
        return shutil.which("subfinder") is not None

    def enumerate(self, domain: str) -> list[Asset]:
        try:
            proc = subprocess.run(["subfinder", "-silent", "-d", domain],  # noqa: S607
                                  capture_output=True, text=True, timeout=180)
        except (OSError, subprocess.TimeoutExpired):
            return []
        return [Asset(domain=domain, host=h.strip())
                for h in proc.stdout.splitlines() if h.strip()]
