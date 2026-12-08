"""exposure lens (enumeration) — subdomains from Certificate Transparency via crt.sh.

A key-free, zero-dependency completeness source: every TLS cert a CA ever issued for
the domain is logged publicly, so CT often surfaces hosts that never resolve in DNS
brute-force or passive-DNS feeds — including decommissioned / forgotten infra (exactly
what `abandon` is for). Purely passive: it reads a public log, never touches the target.
No-ops on any network/parse error so a slow or down crt.sh never breaks a run.
"""
from __future__ import annotations

import json
import urllib.parse
import urllib.request

from ..base import Enumerator
from ..models import Asset

_MAX_HOSTS = 2000   # CT can return huge wildcard sprawl; bound the asset set


def _names_from_rows(rows: list) -> set:
    """Pull every DNS name out of crt.sh rows — common_name plus the newline-delimited
    name_value (Subject Alternative Names) — normalised and de-wildcarded."""
    names: set = set()
    for row in rows:
        blob = f"{row.get('common_name', '')}\n{row.get('name_value', '')}"
        for raw in blob.split("\n"):
            n = raw.strip().lower().rstrip(".")
            if n.startswith("*."):            # wildcard cert -> keep the base name
                n = n[2:]
            if n and "@" not in n and " " not in n:   # drop emails / junk rows
                names.add(n)
    return names


class CrtShSubdomains(Enumerator):
    name = "crtsh"
    lens = "exposure"
    passive = True

    def available(self) -> bool:
        return True                          # no key, no binary — always eligible

    def _fetch(self, domain: str) -> list:
        """One crt.sh query; [] on any failure. crt.sh is notoriously slow/flaky, so the
        caller retries — a silent first-request timeout must not read as 'no CT data'."""
        q = urllib.parse.quote(f"%.{domain}")
        url = f"https://crt.sh/?q={q}&output=json&exclude=expired"
        req = urllib.request.Request(url, headers={"User-Agent": "abandon"})
        try:
            with urllib.request.urlopen(req, timeout=40) as resp:  # noqa: S310
                rows = json.load(resp)
            return rows if isinstance(rows, list) else []
        except Exception:  # noqa: BLE001
            return []

    def enumerate(self, domain: str) -> list[Asset]:
        rows: list = []
        for _ in range(2):                       # retry once; crt.sh often 504s then succeeds
            rows = self._fetch(domain)
            if rows:
                break
        return [Asset(domain=domain, host=h)
                for h in sorted(_names_from_rows(rows))[:_MAX_HOSTS]]
