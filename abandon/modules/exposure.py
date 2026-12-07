"""exposure lens — internet-exposed hosts via Shodan (passive OSINT).

Enumerates assets for the domain and captures each host's Server header and any LB
persistence Set-Cookie from the stored banner, feeding the stack/topology modules.
Needs SHODAN_API_KEY; no-ops without one. Uses urllib (keeps abandon zero-dependency).
"""
from __future__ import annotations

import json
import os
import re
import urllib.parse
import urllib.request

from ..base import Enumerator
from ..models import Asset

_LB_COOKIE = re.compile(
    r"(NSC_[^=;,\s]+|BIGipServer[^=;,\s]*|sto-id[^=;,\s]*|SERVERID)=([^;,\s]+)", re.IGNORECASE)


def _first_lb_cookie(banner: str) -> str:
    m = _LB_COOKIE.search(banner or "")
    return f"{m.group(1)}={m.group(2)}" if m else ""


class ShodanExposure(Enumerator):
    name = "shodan"
    lens = "exposure"
    passive = True

    def available(self) -> bool:
        return bool(os.environ.get("SHODAN_API_KEY"))

    def enumerate(self, domain: str) -> list[Asset]:
        key = os.environ.get("SHODAN_API_KEY")
        if not key:
            return []
        q = urllib.parse.quote(f"hostname:{domain}")
        url = f"https://api.shodan.io/shodan/host/search?key={key}&query={q}"
        try:
            with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310
                data = json.load(resp)
        except Exception:  # noqa: BLE001
            return []
        assets = []
        for m in data.get("matches", []):
            host = (m.get("hostnames") or [domain])[0]
            a = Asset(domain=domain, host=host, ip=m.get("ip_str", ""),
                      port=m.get("port", 443))
            ck = _first_lb_cookie(m.get("data", ""))
            if ck:
                a.tags["set_cookie"] = ck
            server = (m.get("http") or {}).get("server") or m.get("product") or ""
            if server:
                a.tags["server"] = server
            assets.append(a)
        return assets
