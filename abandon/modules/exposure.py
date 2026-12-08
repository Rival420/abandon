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


def _cert_hostnames(m: dict, domain: str) -> list[str]:
    """Mine hostnames from a match's TLS cert — subject CN + Subject Alternative Names —
    keeping only those under the target domain. Catches hosts Shodan has no PTR/hostname
    for: the cert itself names the service even when DNS doesn't."""
    cert = ((m.get("ssl") or {}).get("cert") or {})
    cands: list[str] = []
    cn = ((cert.get("subject") or {}).get("CN") or "")
    if cn:
        cands.append(cn)
    # SANs live under extensions[].data as "DNS:a, DNS:b" on the subjectAltName ext
    for ext in (cert.get("extensions") or []):
        if (ext.get("name") or "").lower() == "subjectaltname":
            cands += re.findall(r"DNS:([^,\s]+)", ext.get("data", "") or "")
    out = []
    d = domain.lower().rstrip(".")
    for c in cands:
        h = c.strip().lower().rstrip(".").lstrip("*.")
        if h and (h == d or h.endswith("." + d)):
            out.append(h)
    return out


class ShodanExposure(Enumerator):
    name = "shodan"
    lens = "exposure"
    passive = True

    # Two complementary queries: hostname: finds hosts Shodan resolved to the domain;
    # ssl.cert.subject.cn: finds hosts *presenting a cert* for the domain even on bare
    # IPs with no PTR — the forgotten/shadow infra that DNS enumeration misses.
    _QUERIES = ("hostname:{d}", "ssl.cert.subject.cn:{d}")
    _MAX_PAGES = 1            # 100 results/query; bound the request budget

    def available(self) -> bool:
        return bool(load_shodan_key())

    def _search(self, key: str, query: str) -> list:
        q = urllib.parse.quote(query)
        url = f"https://api.shodan.io/shodan/host/search?key={key}&query={q}"
        try:
            with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310
                return json.load(resp).get("matches", [])
        except Exception:  # noqa: BLE001
            return []

    def _asset_from_match(self, m: dict, domain: str, host: str) -> Asset:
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
        return a

    def enumerate(self, domain: str) -> list[Asset]:
        key = load_shodan_key()
        if not key:
            return []
        assets: list[Asset] = []
        seen: set = set()

        def _add(a: Asset) -> None:
            if a.key not in seen:
                seen.add(a.key)
                assets.append(a)

        for tmpl in self._QUERIES:
            for m in self._search(key, tmpl.format(d=domain)):
                # Banner evidence (Server / LB cookie / vendor) belongs to the service
                # actually scanned on this IP, i.e. the names that RESOLVE to it
                # (`hostnames`). Only those carry the match's tags.
                resolved = list(m.get("hostnames") or [])
                for host in resolved:
                    _add(self._asset_from_match(m, domain, host))
                # Cert CN/SANs merely prove a cert naming the domain was seen on this IP;
                # on a wildcard/multi-SAN cert most of those hosts do NOT run here. Emit
                # them for inventory coverage, but WITHOUT this service's banner — else a
                # cookie/Server from one VIP would be misattributed, fabricating findings.
                # A later live probe attaches their real evidence.
                for host in _cert_hostnames(m, domain):
                    if host not in resolved:
                        a = Asset(domain=domain, host=host)
                        a.tags["provenance"] = "shodan-cert"   # evidence unverified for this host
                        _add(a)
        return assets
