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


def _lb_vendor(banner: str) -> str:
    b = banner or ""
    if "NS-CACHE" in b.upper() or re.search(r"\bNSC_", b) or "/logon/LogonPoint" in b:
        return "netscaler"
    if re.search(r"\bBIGipServer", b):
        return "f5"
    if re.search(r"\bsto-id", b):
        return "a10"
    return ""


def load_shodan_key() -> str:
    """Resolve the Shodan key securely, without it ever being on a command line:
      1. $SHODAN_API_KEY
      2. $ABANDON_SHODAN_KEY_FILE, else ~/.config/abandon/shodan.key (mode 0600)
    """
    k = os.environ.get("SHODAN_API_KEY")
    if k:
        return k.strip()
    path = os.environ.get("ABANDON_SHODAN_KEY_FILE") or \
        os.path.expanduser("~/.config/abandon/shodan.key")
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


class ShodanExposure(Enumerator):
    name = "shodan"
    lens = "exposure"
    passive = True

    def available(self) -> bool:
        return bool(load_shodan_key())

    def enumerate(self, domain: str) -> list[Asset]:
        key = load_shodan_key()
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
            vendor = _lb_vendor(m.get("data", ""))
            if vendor:
                a.tags["lb"] = vendor
            assets.append(a)
        return assets
