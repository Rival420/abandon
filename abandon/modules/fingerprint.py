"""stack/edge lens — light single-request load-balancer fingerprint.

One GET per host identifies a NetScaler / F5 / A10 edge and the Server header, then
TAGS the asset (`lb=<vendor>`) so the active topology lens knows exactly which hosts
are worth a decrumb probe. This is the autonomous bridge: detect the LB, then let
decrumb go after the internal-backend leak only where it can pay off.
"""
from __future__ import annotations

import re

from ..base import Analyzer
from ..models import Asset, Finding
from ..util import http_probe


def detect_lb(server: str, via: str, location: str, set_cookie: str) -> str | None:
    """Classify the fronting load balancer from response signals. None if not an LB."""
    s = (server or "").lower()
    v = (via or "").upper()
    loc = (location or "").lower()
    ck = set_cookie or ""
    if ("NS-CACHE" in v or "netscaler" in s or "/logon/logonpoint" in loc
            or "/vpn/" in loc or re.search(r"\bNSC_", ck)):
        return "netscaler"
    if "bigip" in s or "big-ip" in s or re.search(r"\bBIGipServer", ck):
        return "f5"
    if re.search(r"\bsto-id", ck):
        return "a10"
    return None


class LbFingerprint(Analyzer):
    name = "lbdetect"
    lens = "stack"
    scope = "asset"
    passive = False   # makes a live GET to the host -> active tier: gated by --authorize + in-scope

    def run(self, asset: Asset, ctx: dict) -> list[Finding]:
        status, cookies, headers = http_probe(asset.url)
        if status is None:
            return []
        server = headers.get("Server") or ""
        if server:
            asset.tags.setdefault("server", server)
        vendor = detect_lb(server, headers.get("Via") or "",
                           headers.get("Location") or "", " ".join(cookies))
        if not vendor:
            return []
        asset.tags["lb"] = vendor          # the signal the active topology lens keys on
        return [Finding(asset=asset.host, lens="stack", severity="info",
                        title=f"Load balancer / edge: {vendor}",
                        attacker_value=f"{vendor} edge — candidate for an internal-backend "
                                       "cookie leak (decrumb will probe it).",
                        module="lbdetect", passive=True,
                        evidence={"product": vendor, "server": server})]
